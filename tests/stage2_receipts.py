"""Payload-free Windows observations for the opt-in local gate."""
import json
import os
import time
import unittest
import subprocess
from contextlib import contextmanager
from pathlib import Path

from test_stage1_desktop_touch import POWERSHELL, SYSTEM32


RECEIPT_ENV = 'RUSTPILOT_GATE_RECEIPT'


def record(kind, **fields):
    path = os.environ.get(RECEIPT_ENV)
    if path:
        with open(path, 'a', encoding='utf-8') as stream:
            stream.write(json.dumps({'kind': kind, **fields}, separators=(',', ':')) + '\n')
            stream.flush()


class TimedResult(unittest.TextTestResult):
    def startTest(self, test):
        super().startTest(test)
        self.started = time.monotonic()
        record('test_start', case=test._testMethodName, tick=self.started)

    def stopTest(self, test):
        record('test_end', case=test._testMethodName, wall_ms=round(1000 * (time.monotonic() - self.started)))
        super().stopTest(test)


def event_log(start=None):
    script = '$ErrorActionPreference="Stop"; $r=@{}; foreach($log in "System","Application") {'
    script += '$end=(Get-WinEvent -LogName $log -MaxEvents 1).RecordId; $r[$log]=$end;'
    if start is not None:
        system, application = int(start['System']), int(start['Application'])
        script += (f'$start=if($log -eq "System"){{{system}}}else{{{application}}};'
                   'if($end -lt $start){throw "Event Log record boundary moved backwards"};'
                   '$q="*[System[Provider[@Name=\'Application Popup\'] and EventID=26 and EventRecordID > $start and EventRecordID <= $end]]";'
                   '$events=@(Get-WinEvent -LogName $log -FilterXPath $q -ErrorAction SilentlyContinue -ErrorVariable errors);'
                   'if(@($errors | Where-Object FullyQualifiedErrorId -NotLike "NoMatchingEventsFound,*").Count){throw "Event query failed"};'
                   '$r["${log}_event26"]=@($events | ForEach-Object { $_.RecordId });')
    script += '}; $r | ConvertTo-Json -Compress'
    result = subprocess.run([POWERSHELL, '-NoProfile', '-NonInteractive', '-Command', script],
                            capture_output=True, timeout=8, check=True, creationflags=subprocess.CREATE_NO_WINDOW)
    return json.loads(result.stdout)


@contextmanager
def event_window(label):
    start = event_log()
    record('event_start', scope=label, **start)
    try:
        yield
    finally:
        end = event_log(start)
        record('event_end', scope=label, System=end['System'], Application=end['Application'],
               system_event26=len(end['System_event26']), application_event26=len(end['Application_event26']))
        print(f'{label} event26 ' + json.dumps({'start': start, 'end': end}, separators=(',', ':')), flush=True)
        if end['System_event26'] or end['Application_event26']:
            raise AssertionError('New Application Popup Event 26 in the pinned window')


def listeners(ports):
    output = subprocess.run([str(Path(SYSTEM32) / 'netstat.exe'), '-ano'],
                            capture_output=True, timeout=5, check=True, creationflags=subprocess.CREATE_NO_WINDOW)
    matches = []
    for line in output.stdout.decode('ascii', errors='replace').splitlines():
        fields = line.split()
        if len(fields) == 5 and fields[0] == 'TCP' and fields[3] == 'LISTENING' and fields[1].rsplit(':', 1)[-1] in ports:
            matches.append(fields[1])
    return sorted(matches)
