"""Owner-authorized Windows-only diagnostics; not part of the acceptance gate."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from stage2_live_support import child_env, notepad, require
from test_stage1_desktop_touch import Live as Stage1, POWERSHELL, ROOT, scratch, window_pid
from test_stage2_aggregator import Live as Stage2


def event_log(start=None):
    # Only numeric record IDs and fixed labels leave PowerShell. Do not print
    # Event Log messages, executable paths, or unrelated event metadata.
    before = start or {}
    script = '$ErrorActionPreference="Stop"; $r=@{}; foreach($log in "System","Application") {'
    script += '$end=(Get-WinEvent -LogName $log -MaxEvents 1).RecordId; $r[$log]=$end;'
    if before:
        script += (f'$start=if($log -eq "System"){{{before["System"]}}}else{{{before["Application"]}}};'
                   'if($end -lt $start){throw "Event Log record boundary moved backwards"};'
                   '$q="*[System[Provider[@Name=\'Application Popup\'] and EventID=26 and EventRecordID > $start and EventRecordID <= $end]]";'
                   '$events=@(Get-WinEvent -LogName $log -FilterXPath $q -ErrorAction SilentlyContinue -ErrorVariable errors);'
                   'if(@($errors | Where-Object FullyQualifiedErrorId -NotLike "NoMatchingEventsFound,*").Count){throw "Event query failed"};'
                   '$r["${log}_event26"]=@($events | ForEach-Object { $_.RecordId });'
                   '$r["${log}_notepad_null_read"]=@($events | Where-Object {'
                   r'$_.Message -match "(?is)Notepad\.exe.*referenced memory at 0x0+\b.*could not be read"} | ForEach-Object {$_.RecordId});')
    script += '}; $r | ConvertTo-Json -Compress'
    result = subprocess.run([POWERSHELL, '-NoProfile', '-NonInteractive', '-Command', script],
                            capture_output=True, timeout=8, check=True, creationflags=subprocess.CREATE_NO_WINDOW)
    return json.loads(result.stdout)


class PasteTrial(Stage2):
    target = 'notepad'
    settle = 200

    def aggregator_command(self):
        if self.settle == 200:
            return None
        # Only this disposable server changes the settle duration, not the
        # production code, clipboard calls, or actual SendInput implementation.
        script = '''import sys, time, runpy
from rustpilot_mcp import store
class DiagnosticClock:
    def __getattr__(self, name):
        return getattr(time, name)
    def sleep(self, seconds):
        if seconds == .2 and sys._getframe(1).f_code.co_name == 'vault_paste_into_focused':
            seconds = .475
        time.sleep(seconds)
store.time = DiagnosticClock()
runpy.run_module('rustpilot_mcp.server', run_name='__main__')
'''
        return [sys.executable, '-u', '-B', '-c', script]

    @contextmanager
    def paste_fixture(self):
        if self.target == 'notepad':
            with notepad(self.directory) as fixture:
                yield fixture
        else:
            with scratch() as (hwnd, editor, _):
                yield hwnd, editor, window_pid(hwnd)


def paste_trials():
    require(os.environ.get('RUSTPILOT_STAGE2_LIVE') == '1', 'Explicit Stage 2 opt-in required')
    for target, settle in [('winforms', 200), ('notepad', 200), ('notepad', 475)]:
        PasteTrial.target, PasteTrial.settle = target, settle
        start = event_log()
        try:
            result = unittest.TextTestRunner(verbosity=1).run(PasteTrial('test_T12_paste'))
        finally:
            end = event_log(start)
            print(json.dumps(dict(target=target, settle_ms=settle, start=start, end=end)), flush=True)
        if not result.wasSuccessful() or result.skipped:
            return 1
    return 0


def t3():
    require(os.environ.get('RUSTPILOT_STAGE1_LIVE') == '1', 'Explicit Stage 1 opt-in required')
    with tempfile.TemporaryDirectory(prefix='rp-t3-diagnostic-') as work:
        env = child_env(Path(work) / 'state.json')
        runner = [POWERSHELL, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
                  '-File', 'scripts/start_desktop_touch.ps1', '-Stage1LabOnly', '-Action']

        def action(name):
            result = subprocess.run([*runner, name], cwd=ROOT, env=env, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=25, creationflags=subprocess.CREATE_NO_WINDOW)
            print(f'T3 lab {name.lower()} exit={result.returncode}', flush=True)
            return result.returncode

        try:
            if action('Start'):
                return 1
            case = Stage1('test_T3_terminal')
            case.report_terminal_tuple = True
            result = unittest.TextTestRunner(verbosity=1).run(case)
        finally:
            require(action('Stop') == 0, 'T3 runner did not cleanly stop')
    return int(not result.wasSuccessful() or bool(result.skipped))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('diagnostic', choices=['t12-event26', 't3-in-t14'])
    args = parser.parse_args()
    raise SystemExit(paste_trials() if args.diagnostic == 't12-event26' else t3())
