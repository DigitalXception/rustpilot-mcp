"""Windows live-gate process ownership; no PID lookup or tree discovery."""
import ctypes as c
from ctypes import wintypes as w
from contextlib import contextmanager
import subprocess
import sys


class _Basic(c.Structure):
    _fields_ = [('times', c.c_int64 * 2), ('flags', w.DWORD),
                ('working_set', c.c_size_t * 2), ('limit', w.DWORD),
                ('affinity', c.c_size_t), ('priorities', w.DWORD * 2)]


class _Extended(c.Structure):
    _fields_ = [('basic', _Basic), ('io', c.c_uint64 * 6), ('memory', c.c_size_t * 4)]


def _api(name, result, *args):
    fn = getattr(c.WinDLL('kernel32', use_last_error=True), name)
    fn.restype, fn.argtypes = result, args
    return fn


@contextmanager
def owned_job(command, **kwargs):
    """Admit the retained child handle before its bootstrap can spawn anything."""
    create = _api('CreateJobObjectW', w.HANDLE, c.c_void_p, w.LPCWSTR)
    set_info = _api('SetInformationJobObject', w.BOOL, w.HANDLE, c.c_int, c.c_void_p, w.DWORD)
    assign = _api('AssignProcessToJobObject', w.BOOL, w.HANDLE, w.HANDLE)
    close = _api('CloseHandle', w.BOOL, w.HANDLE)
    job = create(None, None)  # unnamed and non-inheritable
    if not job:
        raise c.WinError(c.get_last_error())
    child = None
    admitted = False
    try:
        limits = _Extended()
        limits.basic.flags = 0x2000  # KILL_ON_JOB_CLOSE; no breakaway
        if not set_info(job, 9, c.byref(limits), c.sizeof(limits)):
            raise c.WinError(c.get_last_error())
        bootstrap = ('import subprocess,sys; '
                     'sys.exit(subprocess.call(sys.argv[1:], stdin=subprocess.DEVNULL) '
                     'if sys.stdin.buffer.read(1) == b"!" else 125)')
        child = subprocess.Popen([sys.executable, '-u', '-B', '-c', bootstrap, *command],
                                 stdin=subprocess.PIPE, **kwargs)
        if not assign(job, int(child._handle)):
            raise c.WinError(c.get_last_error())
        admitted = True
        with child.stdin:
            child.stdin.write(b'!')
        child.stdin = None
        yield child
    finally:
        closed = close(job)  # also kills the nested job's still-running descendants
        if child is not None:
            if (not admitted or not closed) and child.poll() is None:
                child.kill()  # retained Popen handle, never a PID lookup
            try:
                child.wait(timeout=10)
            finally:
                for stream in (child.stdin, child.stdout, child.stderr):
                    if stream is not None:
                        stream.close()
        if not closed:
            raise c.WinError(c.get_last_error())
