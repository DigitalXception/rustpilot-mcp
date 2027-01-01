"""Run the opt-in Windows Stage 2 gate, without emitting MCP bodies."""
import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from stage2_live_support import AuditFailure, child_env, clipboard_format_count, require, safe_test_error
from stage2_receipts import RECEIPT_ENV, UNVERIFIED, event_window, listeners, observed_revision, record, utc_now
from stage2_owned_job import JobAudit, owned_job
from test_stage1_desktop_touch import ROOT, SYSTEM32

PORTS = {'23847', '23848'}
ROLES = ('notepad.exe', 'helium.exe', 'chrome.exe', 'python.exe', 'pythonw.exe', 'node.exe')
CHECK = '''import sys, unittest
sys.path.insert(0, 'tests')
from stage2_receipts import TimedResult
name, n = sys.argv[1], int(sys.argv[2])
loader = unittest.TestLoader()
suite = loader.loadTestsFromName(name)
if loader.errors or suite.countTestCases() != n:
    sys.exit('Unexpected test selection')
r = unittest.TextTestRunner(verbosity=2, resultclass=TimedResult).run(suite)
print(f'{name}: total={r.testsRun} failures={len(r.failures)} errors={len(r.errors)} skips={len(r.skipped)}', flush=True)
sys.exit(int(r.testsRun != n or not r.wasSuccessful() or bool(r.skipped or r.expectedFailures)))
'''


def processes():
    result = subprocess.run([str(Path(SYSTEM32) / 'tasklist.exe'), '/fo', 'csv', '/nh'],
                            capture_output=True, text=True, errors='replace', timeout=8, check=True)
    return {(row[0].casefold(), row[1]) for row in csv.reader(result.stdout.splitlines())
            if len(row) >= 2 and row[0].casefold() in ROLES and row[1].isdecimal()}


def phase(name, count, env, deadline, ownership, **mode):
    start = time.monotonic()
    utc_start = utc_now()
    remaining = deadline - start
    require(remaining > 0, 'Gate time budget exhausted')
    path = Path(env[RECEIPT_ENV])
    offset = path.stat().st_size
    audit = JobAudit()
    ownership[name] = audit.summary
    try:
        with owned_job([sys.executable, '-u', '-B', '-c', CHECK, name, str(count)],
                       audit=audit, cwd=ROOT, env={**env, **mode}) as child:
            try:
                while child.poll() is None:
                    audit.sample()
                    now = time.monotonic()
                    require(now < deadline, 'Gate time budget exhausted')
                    active = {}
                    for line in path.read_bytes()[offset:].splitlines(keepends=True):
                        if not line.endswith(b'\n'):
                            break
                        row = json.loads(line)
                        if row['kind'] == 'test_start':
                            active[row['case']] = row['tick']
                        elif row['kind'] == 'test_end':
                            active.pop(row['case'], None)
                    require(all(now - tick < 90 for tick in active.values()), 'Individual test exceeded 90 seconds')
                    time.sleep(.1)
            finally:
                if child.poll() is None:
                    record('interrupted', phase=name, utc_start=utc_start, utc_end=utc_now())
    finally:
        record('phase_ownership', phase=name, **audit.summary)
    require(clean_ownership(audit.summary), 'Phase ownership teardown unverified or forced')
    record('phase_end', phase=name, exit=child.returncode, utc_start=utc_start, utc_end=utc_now(),
           wall_ms=round(1000 * (time.monotonic() - start)))
    require(child.returncode == 0, 'Gate phase failed')


def clean_ownership(summary):
    return (summary.get('owned_alive') == 0 and summary.get('owned_windows') == 0
            and summary.get('forced_cleanup') is False)


def main():
    require(sys.platform == 'win32' and sys.argv[1:] == ['--live'], 'Explicit Windows live opt-in required')
    import tempfile

    deadline = time.monotonic() + 300
    receipt_dir = Path(tempfile.mkdtemp(prefix='rp-stage2-receipt-'))
    receipt = receipt_dir / 'timings.jsonl'
    os.environ[RECEIPT_ENV] = str(receipt)
    print('Runtime timing ledger created in the private temporary directory; not a reviewer summary', flush=True)
    revision, tracked_tree = observed_revision(ROOT)
    record('gate_start', utc_start=utc_now(), revision=revision, tracked_tree=tracked_tree,
           python=sys.version.split()[0],
           command='stage2-local-gate')
    try:
        addresses = listeners(PORTS)
    except (AuditFailure, OSError, subprocess.SubprocessError):
        record('preflight', listener_count=UNVERIFIED, listener_addresses=UNVERIFIED,
               clipboard_formats=UNVERIFIED)
        raise AuditFailure('Preflight listener sample unverified; no test started') from None
    require(not addresses, 'Gate port conflict; no test started')
    baseline = processes()
    require(not any(name == 'notepad.exe' for name, _ in baseline), 'Close existing Notepad before the gate')
    require(clipboard_format_count() == 0, 'Clipboard must be empty before the gate; no clipboard changes made')
    record('preflight', listener_count=0, listener_addresses=[], clipboard_formats=0)
    ownership = {}
    directory = None
    with event_window('Gate'):
        try:
            with tempfile.TemporaryDirectory(prefix='rp-stage2-gate-') as directory:
                env = child_env(Path(directory) / 'state.json')
                env[RECEIPT_ENV] = str(receipt)
                env['PATH'] = str(Path(sys.executable).parent) + os.pathsep + env.get('PATH', '')
                env['RUSTPILOT_DESKTOP_TOUCH_RELEASE'] = str(ROOT / 'tmp/desktop-touch/releases/v2.4.6')
                phase('test_stage2_gate', 4, env, deadline, ownership)
                phase('test_stage2_boundary.Boundary.test_real_backend_and_uia_on_exclusive_test_desktop',
                      1, env, deadline, ownership, RUSTPILOT_BOUNDARY_REAL='1')
                phase('test_stage2_aggregator', 7, env, deadline, ownership, RUSTPILOT_STAGE2_LIVE='1')
        finally:
            teardown = {
                'sampled_process_roles': UNVERIFIED, 'listener_count': UNVERIFIED,
                'listener_addresses': UNVERIFIED, 'clipboard_formats': UNVERIFIED,
                'fixture_removed': UNVERIFIED, 'owned_phases': ownership,
                'owned_alive': UNVERIFIED, 'owned_windows': UNVERIFIED,
            }
            try:
                current = processes() - baseline
            except (OSError, subprocess.SubprocessError):
                pass
            else:
                teardown['sampled_process_roles'] = {role: sum(name == role for name, _ in current) for role in ROLES}
            try:
                addresses = listeners(PORTS)
            except (AuditFailure, OSError, subprocess.SubprocessError):
                pass
            else:
                teardown['listener_count'] = len(addresses)
                approved = {f'{host}:{port}' for host in ('127.0.0.1', '[::1]') for port in PORTS}
                teardown['listener_addresses'] = [address if address in approved else UNVERIFIED
                                                 for address in addresses]
            try:
                teardown['clipboard_formats'] = clipboard_format_count()
            except (AuditFailure, OSError, AttributeError):
                pass
            if directory is not None:
                try:
                    Path(directory).stat()
                except FileNotFoundError:
                    teardown['fixture_removed'] = True
                except OSError:
                    pass
                else:
                    teardown['fixture_removed'] = False
            for field in ('owned_alive', 'owned_windows'):
                counts = [summary.get(field) for summary in ownership.values()]
                if len(counts) == 3 and all(type(count) is int for count in counts):
                    teardown[field] = sum(counts)
            record('teardown', utc_end=utc_now(), **teardown)
            print('Teardown: ' + json.dumps(teardown, separators=(',', ':')), flush=True)
            require(len(ownership) == 3 and all(map(clean_ownership, ownership.values()))
                    and teardown['listener_count'] == 0 and teardown['clipboard_formats'] == 0
                    and teardown['fixture_removed'] is True,
                    'Live gate teardown unverified or not clean')


if __name__ == '__main__':
    try:
        main()
    except Exception:
        _, failure, _ = safe_test_error(sys.exc_info())
        sys.exit(str(failure))
