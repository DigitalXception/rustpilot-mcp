"""Offline partial-start and watchdog regressions using disposable Python children."""
import ctypes as c
from ctypes import wintypes as w
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from stage2_owned_job import JobAudit, _api, owned_job


@unittest.skipUnless(sys.platform == 'win32', 'Windows Job Objects required')
class OwnedJobTests(unittest.TestCase):
    def test_partial_start_and_watchdog_reap_owned_descendant(self):
        open_process = _api('OpenProcess', w.HANDLE, w.DWORD, w.BOOL, w.DWORD)
        wait = _api('WaitForSingleObject', w.DWORD, w.HANDLE, w.DWORD)
        close = _api('CloseHandle', w.BOOL, w.HANDLE)
        hold = 'import os,pathlib,sys,time; p=pathlib.Path(sys.argv[1]); p.write_text(str(os.getpid())); time.sleep(60)'
        launch = 'import subprocess,sys,time; subprocess.Popen(sys.argv[1:]); time.sleep(60)'
        nested = ('import sys,time; sys.path.insert(0,sys.argv[1]); from stage2_owned_job import owned_job\n'
                  'with owned_job(sys.argv[2:]): time.sleep(60)')
        for watchdog in (False, True):
            with self.subTest(watchdog=watchdog), tempfile.TemporaryDirectory() as directory:
                ready = Path(directory) / 'descendant.pid'
                command = [sys.executable, '-u', '-B', '-c', hold, str(ready)]
                leader = ([sys.executable, '-u', '-B', '-c', nested, str(Path(__file__).resolve().parent)]
                          if watchdog else [sys.executable, '-u', '-B', '-c', launch])
                handle = None
                try:
                    with self.assertRaisesRegex(TimeoutError, 'injected'), owned_job(
                            [*leader, *command], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL):
                        deadline = time.monotonic() + 5
                        while time.monotonic() < deadline:
                            if ready.exists() and (pid := ready.read_text()).isdecimal():
                                handle = open_process(0x100000, False, int(pid))  # SYNCHRONIZE only
                                if handle:
                                    break
                            time.sleep(0.01)
                        self.assertTrue(handle, 'Disposable descendant never started')
                        self.assertEqual(wait(handle, 0), 258)  # WAIT_TIMEOUT: still alive
                        raise TimeoutError('injected before readiness' if not watchdog else 'injected watchdog timeout')
                    self.assertEqual(wait(handle, 3000), 0)
                finally:
                    if handle:
                        close(handle)

    def test_nested_inventory_and_forced_cleanup_exclude_unrelated_pid(self):
        with tempfile.TemporaryDirectory() as directory:
            ready = Path(directory) / 'pid'
            sleeper = [sys.executable, '-I', '-S', '-c', 'import time; time.sleep(60)']
            audit = JobAudit(grace=0)
            nested = ('import pathlib,subprocess,sys,time; sys.path.insert(0,sys.argv[1]); '
                      'from stage2_owned_job import owned_job\n'
                      'with owned_job(sys.argv[3:]) as child:\n'
                      ' pathlib.Path(sys.argv[2]).write_text(str(child.pid)); time.sleep(60)')
            unrelated = subprocess.Popen(sleeper, creationflags=subprocess.CREATE_NO_WINDOW)
            try:
                with owned_job([sys.executable, '-I', '-S', '-c', nested,
                                str(Path(__file__).resolve().parent), str(ready), *sleeper],
                               audit=audit, creationflags=subprocess.CREATE_NO_WINDOW):
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline:
                        if ready.exists() and (pid := ready.read_text()).isdecimal():
                            break
                        time.sleep(.01)
                    else:
                        self.fail('Nested bootstrap did not reach readiness')
                    self.assertTrue(audit.owns_live(int(pid)))
                    self.assertFalse(audit.owns_live(unrelated.pid))
                self.assertIsNone(unrelated.poll())
                self.assertTrue(audit.summary['forced_cleanup'])
                self.assertEqual(audit.summary['owned_alive'], 0)
                self.assertEqual(audit.summary['owned_windows'], 0)
                self.assertGreaterEqual(audit.summary['retained_identities'], 3)
            finally:
                unrelated.kill()
                unrelated.wait(timeout=5)

    def test_breakaway_request_cannot_escape_and_natural_drain_passes(self):
        # Nested job configurations can ignore a requested breakaway rather
        # than rejecting CreateProcess. If creation succeeds, prove membership.
        attempt = (
            'import pathlib,subprocess,sys,time\n'
            'ready,stop=map(pathlib.Path,sys.argv[1:])\n'
            'try:\n'
            ' child=subprocess.Popen([sys.executable,"-I","-S","-c","import time; time.sleep(10)"], '
            'creationflags=0x01000000)\n'
            'except OSError as e:\n'
            ' if e.winerror!=5: raise\n'
            ' ready.write_text("denied"); sys.exit(0)\n'
            'try:\n'
            ' ready.write_text(str(child.pid))\n'
            ' deadline=time.monotonic()+5\n'
            ' while not stop.exists() and time.monotonic()<deadline: time.sleep(.01)\n'
            'finally:\n'
            ' child.terminate(); child.wait()')
        audit = JobAudit()
        with tempfile.TemporaryDirectory() as directory:
            ready, stop = (Path(directory) / name for name in ('ready', 'stop'))
            with owned_job([sys._base_executable, '-I', '-S', '-c', attempt, str(ready), str(stop)], audit=audit,
                           creationflags=subprocess.CREATE_NO_WINDOW) as child:
                try:
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline:
                        if ready.exists() and (outcome := ready.read_text()):
                            break
                        time.sleep(.01)
                    else:
                        self.fail('Breakaway probe did not report a result')
                    if outcome != 'denied':
                        self.assertTrue(audit.owns_live(int(outcome)), 'Child escaped the owned job')
                finally:
                    stop.touch()
                self.assertEqual(child.wait(timeout=5), 0)
        self.assertFalse(audit.summary['forced_cleanup'])
        self.assertEqual(audit.summary['owned_alive'], 0)
        self.assertEqual(audit.summary['owned_windows'], 0)

    def test_nested_assignment_failure_does_not_release_command(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / 'started'
            nested = ('import pathlib,sys; from unittest.mock import patch; '
                      'sys.path.insert(0,sys.argv[1]); import stage2_owned_job as jobs\n'
                      'api=jobs._api\n'
                      'def fail_assignment(name, *args):\n'
                      ' return (lambda *_: False) if name=="AssignProcessToJobObject" else api(name,*args)\n'
                      'with patch.object(jobs,"_api",fail_assignment):\n'
                      ' try:\n'
                      '  with jobs.owned_job(sys.argv[2:]): sys.exit(2)\n'
                      ' except OSError: sys.exit(0)\n')
            audit = JobAudit()
            with owned_job([sys._base_executable, '-I', '-S', '-c', nested, str(Path(__file__).resolve().parent),
                            sys.executable, '-I', '-S', '-c',
                            'import pathlib,sys; pathlib.Path(sys.argv[1]).touch()', str(marker)],
                           audit=audit, creationflags=subprocess.CREATE_NO_WINDOW) as child:
                self.assertEqual(child.wait(timeout=5), 0)
            self.assertFalse(marker.exists())
            self.assertFalse(audit.summary['forced_cleanup'])
            self.assertGreaterEqual(audit.summary['total_job_processes'], 2)

    def test_window_enumeration_counts_only_retained_pids(self):
        from unittest.mock import patch
        from stage2_owned_job import _windows

        def enumerate_windows(callback, arg):
            return all(callback(hwnd, arg) for hwnd in (1, 2, 3))

        def owner(hwnd, pid):
            pid._obj.value = {1: 42, 2: 99, 3: 42}[hwnd]
            return 1

        callbacks = {'EnumWindows': enumerate_windows, 'GetWindowThreadProcessId': owner, 'IsWindow': bool}
        with patch('stage2_owned_job._bind', side_effect=lambda dll, name, *args: callbacks[name]):
            self.assertEqual(_windows({42}), 2)
            self.assertEqual(_windows({100}), 0)
