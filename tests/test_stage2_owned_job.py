"""Offline partial-start and watchdog regressions using disposable Python children."""
import ctypes as c
from ctypes import wintypes as w
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from stage2_owned_job import _api, owned_job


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
