"""Test-only dispatch receipt channel. Never forward MCP streams to this pipe."""
import json
from multiprocessing.connection import Pipe
import os
from pathlib import Path
import secrets
import subprocess
import sys
from dataclasses import asdict
from threading import Condition, Thread
import time

from rustpilot_mcp import dispatch_audit as audit


_MAX_ROWS = 4096
_MAX_RECORD = 1024
_BOOTSTRAP = str(Path(__file__).resolve())


def _require(valid):
    if not valid:
        from stage2_live_support import AuditFailure
        raise AuditFailure('Private dispatch evidence unverified')


def _bootstrap(handle, argv):
    from multiprocessing.connection import PipeConnection

    # Child owns only the inherited write endpoint. Do not let desktop children
    # inherit it. Neither the join key nor a ledger path is passed on argv.
    os.set_handle_inheritable(handle, False)
    with PipeConnection(handle, readable=False, writable=True) as pipe:
        key = secrets.token_bytes(32)
        pipe.send_bytes(key)

        def sink(record):
            pipe.send_bytes(json.dumps(asdict(record), separators=(',', ':')).encode('ascii'))

        sys.argv = ['rustpilot_mcp.server', *argv[2:]]
        with audit.capture(sink, key=key):
            if argv[:2] == ['-m', 'rustpilot_mcp.server']:
                from rustpilot_mcp.server import main
                main()
            elif argv == [str(Path(__file__).with_name('stage2_gate_driver.py'))]:
                import runpy

                sys.argv = argv
                runpy.run_path(argv[0], run_name='__main__')
            elif len(argv) >= 2 and argv[0] == '-c':
                exec(compile(argv[1], '<boundary-fixture>', 'exec'), {'__name__': '__main__'})
            else:
                raise SystemExit('Invalid audit bootstrap target')


def validate(rows, tool):
    """Validate a finished exchange, returning only allowlisted projection."""
    _require(bool(rows))
    first, end = rows[0], rows[-1]
    _require(end.route is audit.Route.NONE and end.operation == 'none' and end.dispatch is None
             and end.outcome in (audit.Outcome.COMPLETE, audit.Outcome.DENIED, audit.Outcome.NO_DISPATCH)
             and all(r.exchange == first.exchange and r.wire_label == first.wire_label
                     and r.ingress_tool == tool and r.role == audit._ROLE[r.route] for r in rows)
             and all(a.monotonic_ns <= b.monotonic_ns for a, b in zip(rows, rows[1:])))
    entries = []
    current = []
    for r in rows[:-1]:
        _require(r.route in audit._BACKEND_TOOLS and r.operation in audit._BACKEND_TOOLS[r.route])
        if r.outcome is audit.Outcome.ATTEMPT:
            _require(not current and type(r.dispatch) is int and r.dispatch == len(entries) + 1)
        else:
            _require(bool(current) and (r.dispatch, r.route, r.operation) ==
                     (current[0].dispatch, current[0].route, current[0].operation))
        current.append(r)
        if r.outcome in (audit.Outcome.SEND_FAILED, audit.Outcome.REPLY_FAILED, audit.Outcome.ACK, audit.Outcome.ACK_ERROR):
            wanted = ([audit.Outcome.ATTEMPT] if r.outcome is audit.Outcome.SEND_FAILED else
                      [audit.Outcome.ATTEMPT, audit.Outcome.SENT])
            _require([v.outcome for v in current[:-1]] == wanted)
            entries.append((r.route, r.operation, r.outcome))
            current = []
    _require(not current and bool(entries) == (end.outcome is audit.Outcome.COMPLETE))
    return end.outcome, tuple(entries)


class Capture:
    def __init__(self):
        self._ready = Condition()
        self._groups = {}
        self._observed = set()
        self._failed = False
        self._eof = False
        self._key = None
        self._thread = None
        self.matches = {}

    def spawn(self, command, **kwargs):
        _require(sys.platform == 'win32' and self._thread is None and command[0] == sys.executable
                 and 'startupinfo' not in kwargs and kwargs.get('close_fds', True))
        reader, writer = Pipe(duplex=False)
        started = False
        try:
            handle = writer.fileno()
            startup = subprocess.STARTUPINFO(lpAttributeList={'handle_list': [handle]})
            os.set_handle_inheritable(handle, True)
            try:
                proc = subprocess.Popen([command[0], '-B', _BOOTSTRAP, str(handle), *command[1:]],
                                        startupinfo=startup, **kwargs)
            finally:
                os.set_handle_inheritable(handle, False)
            started = True
        finally:
            writer.close()
            if not started:
                reader.close()
        self._thread = Thread(target=self._read, args=(reader,), daemon=True)
        self._thread.start()
        return proc

    def _read(self, pipe):
        try:
            key = pipe.recv_bytes(32)
            _require(len(key) == 32)
            for _ in range(_MAX_ROWS):
                data = json.loads(pipe.recv_bytes(_MAX_RECORD))
                data['route'] = audit.Route(data['route'])
                data['outcome'] = audit.Outcome(data['outcome'])
                row = audit.DispatchRecord(**data)
                _require(type(row.exchange) is int and row.exchange > 0 and type(row.monotonic_ns) is int
                         and row.monotonic_ns > 0 and type(row.wire_label) is str and len(row.wire_label) == 64
                         and all(c in '0123456789abcdef' for c in row.wire_label)
                         and row.route is not audit.Route.LEGACY)
                with self._ready:
                    self._key = key
                    _require(row.wire_label not in self._observed)
                    group = self._groups.setdefault(row.wire_label, [])
                    _require(not group or group[-1].route is not audit.Route.NONE)
                    group.append(row)
                    self._ready.notify_all()
            _require(False)
        except EOFError:
            pass
        except Exception:
            with self._ready:
                self._failed = True
        finally:
            pipe.close()
            with self._ready:
                self._eof = True
                self._ready.notify_all()

    def observe(self, wire_id, case, correlation, operation, outcome):
        # Call only after transport response/ID validation. Unknown user-facing
        # names collapse to the same symbolic value as the child instrumentation.
        tool = operation if operation in audit._INGRESS_TOOLS else 'other'
        deadline = time.monotonic() + 5
        with self._ready:
            while True:
                label = audit.wire_label(self._key, wire_id) if self._key is not None else None
                group = self._groups.get(label)
                _require(not self._failed)
                if group and group[-1].route is audit.Route.NONE:
                    del self._groups[label]
                    self._observed.add(label)
                    break
                delay = deadline - time.monotonic()
                _require(not self._eof and delay > 0)
                self._ready.wait(delay)
        result = validate(group, tool)
        _require((case, correlation) not in self.matches)
        self.matches[case, correlation] = result
        from stage2_receipts import dispatch_rows, record
        dispatch_rows(case, correlation, tool, outcome, group)
        disposition, legs = result
        routes = {route for route, _, _ in legs}
        if routes:
            local = bool(routes & {audit.Route.DPAPI, audit.Route.INPUT, audit.Route.CONTROL})
            child = bool(routes & {audit.Route.DESKTOP_STDIO, audit.Route.NATIVE_STDIO})
            category = 'mixed-dispatch' if local and child else 'local-backend-dispatch' if local else 'child-dispatch'
        elif disposition is audit.Outcome.DENIED:
            category = 'policy-denied'
        elif tool in {'blind_mode_enter', 'blind_mode_exit', 'blind_mode_status'}:
            category = 'local-control-no-audited-dispatch'
        else:
            category = 'no-audited-dispatch'
        record('backend_exchange', case=case, correlation=correlation, ingress_tool=tool,
               backend=category, wire_outcome=outcome, dispatch_count=len(legs))
        return result

    def close(self):
        if self._thread is not None:
            self._thread.join(5)
            _require(not self._thread.is_alive() and self._eof and not self._failed and not self._groups)


if __name__ == '__main__':
    _bootstrap(int(sys.argv[1]), sys.argv[2:])
