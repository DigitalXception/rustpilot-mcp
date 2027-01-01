"""Windows owned jobs; kernel membership, never image names or guessed trees."""
import ctypes as c
from ctypes import wintypes as w
from contextlib import ExitStack, contextmanager
import os
import subprocess
import sys
import time

_CREATE_SUSPENDED = 0x4
_CREATE_BREAKAWAY_FROM_JOB = 0x01000000


class _Basic(c.Structure):
    _fields_ = [('times', c.c_int64 * 2), ('flags', w.DWORD),
                ('working_set', c.c_size_t * 2), ('limit', w.DWORD),
                ('affinity', c.c_size_t), ('priorities', w.DWORD * 2)]


class _Extended(c.Structure):
    _fields_ = [('basic', _Basic), ('io', c.c_uint64 * 6), ('memory', c.c_size_t * 4)]


class _Accounting(c.Structure):
    _fields_ = [('times', c.c_int64 * 4), ('faults', w.DWORD), ('total', w.DWORD),
                ('active', w.DWORD), ('terminated_by_limits', w.DWORD)]


def _bind(dll, name, result, *args):
    fn = getattr(c.WinDLL(dll, use_last_error=True), name)
    fn.restype, fn.argtypes = result, args
    return fn


def _api(name, result, *args):
    return _bind('kernel32', name, result, *args)


def _checked(ok):
    if not ok:
        raise c.WinError(c.get_last_error())


def _windows(pids):
    """Count top-level windows on the calling desktop; no window content."""
    callback = c.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)
    enum = _bind('user32', 'EnumWindows', w.BOOL, callback, w.LPARAM)
    owner = _bind('user32', 'GetWindowThreadProcessId', w.DWORD, w.HWND, c.POINTER(w.DWORD))
    is_window = _bind('user32', 'IsWindow', w.BOOL, w.HWND)
    count = 0
    unreadable = False

    @callback
    def visit(hwnd, _):
        nonlocal count, unreadable
        pid = w.DWORD()
        if owner(hwnd, c.byref(pid)) and pid.value:
            count += pid.value in pids
        elif is_window(hwnd):
            unreadable = True
        return True

    _checked(enum(visit, 0))
    if unreadable:
        raise OSError('Window ownership query incomplete')
    return count


class JobAudit:
    """Retain sampled process objects until after the final window enumeration.

    A PID can disappear between the list and OpenProcess. Revalidate the actual
    opened handle against the job before keeping it. The retained process object
    keeps the PID reserved. Short-lived members can evade polling; kernel job
    accounting (including nested members), not sample coverage, proves drain.
    """
    def __init__(self, grace=1):
        self.grace = grace
        self.summary = {}
        self.job = None
        self.handles = {}

    def _query(self, kind, data):
        query = _api('QueryInformationJobObject', w.BOOL, w.HANDLE, c.c_int,
                     c.c_void_p, w.DWORD, c.c_void_p)
        return query(self.job, kind, c.byref(data), c.sizeof(data), None)

    def _pids(self):
        size = 32
        while size <= 65536:
            class ProcessList(c.Structure):
                _fields_ = [('assigned', w.DWORD), ('listed', w.DWORD), ('pids', c.c_size_t * size)]

            data = ProcessList()
            if self._query(3, data):
                if data.assigned == data.listed <= size:
                    return set(data.pids[:data.listed])
            elif c.get_last_error() != 234:  # ERROR_MORE_DATA
                _checked(False)
            size = max(size * 2, data.assigned)
        raise OSError('Job membership list incomplete')

    def sample(self):
        open_process = _api('OpenProcess', w.HANDLE, w.DWORD, w.BOOL, w.DWORD)
        member = _api('IsProcessInJob', w.BOOL, w.HANDLE, w.HANDLE, c.POINTER(w.BOOL))
        close = _api('CloseHandle', w.BOOL, w.HANDLE)
        unresolved = set()
        for pid in self._pids() - self.handles.keys():
            handle = open_process(0x101000, False, pid)  # SYNCHRONIZE | QUERY_LIMITED_INFORMATION
            if handle:
                belongs = w.BOOL()
                if member(handle, self.job, c.byref(belongs)) and belongs.value:
                    self.handles[pid] = handle
                    continue
                _checked(close(handle))
            unresolved.add(pid)
        if unresolved and unresolved & self._pids():
            raise OSError('Live job member identity unverified')

    def owns_live(self, pid):
        self.sample()
        return pid in self.handles and self._wait(self.handles[pid]) == 258

    @staticmethod
    def _wait(handle):
        wait = _api('WaitForSingleObject', w.DWORD, w.HANDLE, w.DWORD)(handle, 0)
        if wait not in (0, 258):
            _checked(False)
        return wait

    def _drain(self, seconds):
        deadline = time.monotonic() + seconds
        while True:
            self.sample()
            accounting = _Accounting()
            _checked(self._query(1, accounting))
            if (accounting.active == 0 and not self._pids()
                    and all(self._wait(h) == 0 for h in self.handles.values())):
                if not accounting.total or accounting.total < len(self.handles):
                    raise OSError('Job process accounting inconsistent')
                return accounting.total
            if time.monotonic() >= deadline:
                return None
            time.sleep(.025)

    def teardown(self):
        self.summary.update(forced_cleanup=False, owned_alive='unverified', owned_windows='unverified')
        try:
            total = self._drain(self.grace)
        except OSError:
            self.summary['membership_sample_failed'] = True
            total = None
        if total is None:
            self.summary['forced_cleanup'] = True
            terminate = _api('TerminateJobObject', w.BOOL, w.HANDLE, w.UINT)
            _checked(terminate(self.job, 1))
            total = self._drain(5)
        if total is None:
            raise OSError('Owned job did not drain')
        self.summary.update(owned_alive=0, total_job_processes=total, retained_identities=len(self.handles))
        self.summary['owned_windows'] = _windows(self.handles.keys())


class _Root:
    def __init__(self, api, handle, pid, command):
        self.api, self.handle, self.pid, self.command = api, handle, pid, command
        self.returncode = None

    def wait(self, timeout=None):
        if self.returncode is None:
            api = self.api
            ticks = api.INFINITE if timeout is None else int(timeout * 1000)
            result = api.WaitForSingleObject(self.handle, ticks)
            if result == api.WAIT_TIMEOUT:
                raise subprocess.TimeoutExpired(self.command, timeout)
            if result != api.WAIT_OBJECT_0:
                _checked(False)
            self.returncode = api.GetExitCodeProcess(self.handle)
        return self.returncode

    def poll(self):
        try:
            return self.wait(0)
        except subprocess.TimeoutExpired:
            return None


def _suspended(api, command, cwd, env, stdout, stderr, flags):
    import msvcrt

    args = subprocess.list2cmdline(command)
    info = subprocess.STARTUPINFO(dwFlags=subprocess.STARTF_USESTDHANDLES)
    current = api.GetCurrentProcess()
    with ExitStack() as resources:
        handles = []
        for index, (target, mode) in enumerate(((subprocess.DEVNULL, 'rb'), (stdout, 'wb'), (stderr, 'wb'))):
            if target not in (None, subprocess.DEVNULL):
                raise ValueError('Owned jobs support only inherited standard streams or DEVNULL')
            source = api.GetStdHandle(-10 - index) if target is None else None
            if source in (None, 0, -1, c.c_size_t(-1).value):
                stream = resources.enter_context(open(os.devnull, mode))
                source = msvcrt.get_osfhandle(stream.fileno())
            copy = api.DuplicateHandle(current, source, current, 0, True, api.DUPLICATE_SAME_ACCESS)
            resources.callback(api.CloseHandle, copy)
            handles.append(copy)
        info.hStdInput, info.hStdOutput, info.hStdError = handles
        # Legacy console pseudo-handles cannot be put in the handle list.
        info.lpAttributeList = {'handle_list': [h for h in handles if h & 3 != 3
                                                or api.GetFileType(h) != api.FILE_TYPE_CHAR]}
        directory = os.fsdecode(cwd) if cwd is not None else None
        sys.audit('subprocess.Popen', None, args, directory, env)
        return api.CreateProcess(None, args, None, None, True, flags | _CREATE_SUSPENDED, env, directory, info)


@contextmanager
def owned_job(command, *, audit=None, lifetime_audit=None, cwd=None, env=None, stdout=None, stderr=None,
              creationflags=0):
    """Admit the suspended native root before any image code can run.

    Without audit this is an intentional lifetime job (e.g. the T14 lab).
    With audit, force only as fallback and expose that outcome to the caller.
    """
    import _winapi as api

    if audit is not None and lifetime_audit is not None:
        raise ValueError('Select exactly one job audit lifetime')
    retained_audit = audit if audit is not None else lifetime_audit
    if creationflags & _CREATE_BREAKAWAY_FROM_JOB:
        raise ValueError('Owned roots cannot request CREATE_BREAKAWAY_FROM_JOB')
    create = _api('CreateJobObjectW', w.HANDLE, c.c_void_p, w.LPCWSTR)
    set_info = _api('SetInformationJobObject', w.BOOL, w.HANDLE, c.c_int, c.c_void_p, w.DWORD)
    assign = _api('AssignProcessToJobObject', w.BOOL, w.HANDLE, w.HANDLE)
    resume = _api('ResumeThread', w.DWORD, w.HANDLE)
    member = _api('IsProcessInJob', w.BOOL, w.HANDLE, w.HANDLE, c.POINTER(w.BOOL))
    close = _api('CloseHandle', w.BOOL, w.HANDLE)
    job = create(None, None)  # unnamed and non-inheritable
    _checked(job)
    child = None
    admitted = False
    try:
        limits = _Extended()
        limits.basic.flags = 0x2000  # KILL_ON_JOB_CLOSE; neither breakaway flag
        _checked(set_info(job, 9, c.byref(limits), c.sizeof(limits)))
        handle, thread, pid, _ = _suspended(api, command, cwd, env, stdout, stderr, creationflags)
        child = _Root(api, handle, pid, command)
        try:
            _checked(assign(job, handle))
            admitted = True
            belongs = w.BOOL()
            _checked(member(handle, job, c.byref(belongs)))
            if not belongs.value:
                raise OSError('Suspended root job admission unverified')
            if retained_audit is not None:
                retained_audit.job = job
                retained_audit.sample()
                if pid not in retained_audit.handles:
                    raise OSError('Suspended root identity unverified')
            result = resume(thread)
            _checked(result != 0xffffffff)
            if result != 1:
                raise OSError('Unexpected root suspend count')
        finally:
            api.CloseHandle(thread)
        try:
            yield child
        finally:
            if audit is not None:
                audit.teardown()
    finally:
        closed = close(job)  # crash/partial-start fallback; no PID-based termination
        close_error = c.get_last_error() if not closed else 0
        if not closed and admitted:
            _api('TerminateJobObject', w.BOOL, w.HANDLE, w.UINT)(job, 1)
        if retained_audit is not None:
            retained_audit.job = None
            for retained in retained_audit.handles.values():
                close(retained)
            retained_audit.handles.clear()
        if child is not None:
            try:
                if not admitted and child.poll() is None:
                    api.TerminateProcess(child.handle, 1)
                child.wait(timeout=10)
            finally:
                api.CloseHandle(child.handle)
        if not closed:
            raise c.WinError(close_error)
