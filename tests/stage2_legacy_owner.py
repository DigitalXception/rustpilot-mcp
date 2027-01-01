"""Private T14 listener identity. Never serialize process or connection metadata."""
import ctypes as c
from ctypes import wintypes as w
import os
import shutil

from stage2_owned_job import _api, _bind, _checked


def _require(ok):
    if not ok:
        from stage2_live_support import AuditFailure
        raise AuditFailure('T14 owned legacy listener identity unverified')


def _path(value):
    return os.path.normcase(os.path.abspath(value)) if os.path.isabs(value) else None


def _identity(handle):
    class Basic(c.Structure):
        _fields_ = [('reserved', c.c_void_p * 5), ('parent', c.c_size_t)]

    class Unicode(c.Structure):
        _fields_ = [('length', w.USHORT), ('capacity', w.USHORT), ('buffer', c.c_void_p)]

    query = _bind('ntdll', 'NtQueryInformationProcess', c.c_long, w.HANDLE, w.ULONG,
                  c.c_void_p, w.ULONG, c.POINTER(w.ULONG))
    basic = Basic()
    _require(query(handle, 0, c.byref(basic), c.sizeof(basic), None) == 0)
    data = c.create_string_buffer(65536 + c.sizeof(Unicode))
    size = w.ULONG()
    _require(query(handle, 60, data, c.sizeof(data), c.byref(size)) == 0)
    text = Unicode.from_buffer(data)
    base = c.addressof(data)
    _require(text.buffer and text.length and text.length % 2 == 0 and text.length <= text.capacity
             and base + c.sizeof(Unicode) <= text.buffer <= text.buffer + text.length <= base + size.value
             <= base + c.sizeof(data))
    split = _bind('shell32', 'CommandLineToArgvW', c.POINTER(w.LPWSTR), w.LPCWSTR, c.POINTER(c.c_int))
    argc = c.c_int()
    argv = split(c.wstring_at(text.buffer, text.length // 2), c.byref(argc))
    _require(bool(argv))
    try:
        args = tuple(argv[i] for i in range(argc.value))
    finally:
        _api('LocalFree', c.c_void_p, c.c_void_p)(argv)
    image = c.create_unicode_buffer(32768)
    count = w.DWORD(len(image))
    _checked(_api('QueryFullProcessImageNameW', w.BOOL, w.HANDLE, w.DWORD, w.LPWSTR,
                  c.POINTER(w.DWORD))(handle, 0, image, c.byref(count)))
    return basic.parent, _path(image.value), args


_HOST = '127.0.0.1:23847'


def listener_pid(rows):
    bound = [(local, pid) for local, _, state, pid in rows
             if state == 'LISTENING' and local.rsplit(':', 1)[1] == '23847']
    _require(len(bound) == 1 and bound[0][0] == _HOST and bound[0][1] > 0)
    return bound[0][1]


def verify_connection(rows, pid, local_port):
    _require(listener_pid(rows) == pid)
    peer = f'127.0.0.1:{local_port}'
    established = [owner for local, remote, state, owner in rows
                   if local == _HOST and remote == peer and state == 'ESTABLISHED']
    _require(established == [pid])


class LegacyOwner:
    def __init__(self, job, root_pid, repo, powershell, env, *, identity=_identity):
        self.job, self.root_pid, self.identity = job, root_pid, identity
        self.powershell = _path(powershell)
        self.node = _path(shutil.which('node.exe', path=env.get('PATH')) or '')
        _require(self.node is not None)
        self.runner = _path(str(repo / 'scripts/start_desktop_touch.ps1'))
        self.launcher = _path(str(repo / 'node_modules/@harusame64/desktop-touch-mcp/bin/launcher.js'))
        self.runtime = _path(str(repo / 'tmp/desktop-touch/releases/v2.4.6/dist/index.js'))
        self._pin = None

    def verify(self, rows):
        pid = listener_pid(rows)

        def owned(pid):
            _require(self.job.owns_live(pid))
            handle = self.job.handles[pid]
            return handle, self.identity(handle)

        runtime_handle, (launcher_pid, image, argv) = owned(pid)
        _require(image == self.node and len(argv) == 5 and _path(argv[0]) == self.node
                 and _path(argv[1]) == self.runtime and argv[2:] == ('--http', '--port', '23847'))
        launcher_handle, (worker_pid, image, argv) = owned(launcher_pid)
        _require(image == self.node and len(argv) == 5 and _path(argv[0]) == self.node
                 and _path(argv[1]) == self.launcher and argv[2:] == ('--http', '--port', '23847'))
        worker_handle, (parent, image, argv) = owned(worker_pid)
        _require(parent == self.root_pid and self.root_pid in self.job.handles and image == self.powershell
                 and len(argv) == 8 and argv[1:4] == ('-NoProfile', '-NonInteractive', '-File')
                 and _path(argv[4]) == self.runner and argv[5:] == ('-Action', 'Worker', '-Stage1LabOnly'))
        pin = (pid, runtime_handle, launcher_pid, launcher_handle, worker_pid, worker_handle)
        _require(self._pin is None or self._pin == pin)
        self._pin = pin
        return pid

    @staticmethod
    def before_send(conn, pid):
        from stage2_receipts import tcp_rows

        conn.connect()  # Check the exact already-connected socket before writing any HTTP bytes.
        addr, port = conn.sock.getsockname()
        _require(addr == '127.0.0.1' and conn.sock.getpeername() == ('127.0.0.1', 23847))
        verify_connection(tcp_rows(), pid, port)

    @staticmethod
    def after_reply(pid):
        from stage2_receipts import tcp_rows

        # The response may legitimately close its connection. Verify the same
        # exclusive bind; the parent retains the process until after this sample.
        _require(listener_pid(tcp_rows()) == pid)
