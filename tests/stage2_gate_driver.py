"""Instrumentation for an owned stdio test process only; no control RPC or socket.

Run the real CLI, SDK handler, serializer, client and private children. The script
is fixed before launch. Never infer contention from scheduling or reply order.
"""
from contextlib import asynccontextmanager, contextmanager
import sys

import anyio

from rustpilot_mcp import server, upstream


def mark(event):
    print('GATE:' + event, file=sys.stderr, flush=True)


def run(scenario):
    # Only these initial tools/call requests participate. No arguments, request
    # data, release configuration or test commands cross the observation pipe.
    scripts = {
        'race': ('batch', 'enter', 'exit', 'enter', 'batch'),
        'timeout': ('batch', 'enter'),
        'restart': (),
    }
    script = iter(scripts[scenario])
    gate = server.gate
    lock, serialized = gate._lock, gate.serialized
    send, reply = upstream._StdioSession.send, upstream._StdioSession.reply
    contended = None
    children = {}

    class ObservedLock:
        def acquire(self, *args, **kwargs):
            acquired = lock.acquire(*args, **kwargs)
            if not acquired and contended is not None and not contended.is_set():
                mark('contended')
                contended.set()
            return acquired

        def release(self):
            lock.release()

    @asynccontextmanager
    async def observe_gate():
        nonlocal contended
        role = next(script, None)
        async with serialized():
            if role:
                mark('acquired-' + role)
            if role == 'enter' and contended is None:
                # The second race: hold the serializer before mutating state.
                contended = anyio.Event()
                with anyio.fail_after(15):
                    await contended.wait()
            yield
            if role:
                state = 'uncertain' if gate.desktop_uncertain else 'blind' if gate.active else 'open'
                mark('leaving-' + role + '-' + state)
            if role == 'exit':
                contended = None

    async def observe_send(session, method, args, **kwargs):
        nonlocal contended
        children[session] = session.proc
        seq = await send(session, method, args, **kwargs)
        if method == 'tools/call':
            routes = {upstream.NATIVE_TOOL: 'write-native', 'screenshot': 'write-capture'}
            mark(routes.get(args['name'], 'write-other'))
            if contended is None and scenario != 'restart':
                contended = anyio.Event()
                # The first race: real bytes already written. Don't deliver the
                # reply until another request failed to acquire this same lock.
                with anyio.fail_after(15):
                    await contended.wait()
        return seq

    class TimedTransport:
        """Expire the actual AnyIO call scope on an event, not a short timer."""
        def __getattr__(self, name):
            return getattr(anyio, name)

        @contextmanager
        def fail_after(self, delay):
            try:
                with anyio.fail_after(delay) as scope:
                    if delay == upstream._CALL_TIMEOUT:
                        self.scope = scope
                    yield scope
            except TimeoutError:
                if delay == upstream._CALL_TIMEOUT:
                    mark('timeout')
                raise

    async def observe_reply(session, seq, *, tool_reply=False):
        result = await reply(session, seq, tool_reply=tool_reply)
        if tool_reply:
            mark('matched')
            if scenario == 'timeout':
                # Inert only: withhold delivery of a matched child reply; the
                # enclosing DesktopClient deadline must actually cancel us.
                upstream.anyio.scope.deadline = float('-inf')
                await anyio.lowlevel.checkpoint()
                raise AssertionError('Expired scope did not cancel')
        return result

    gate._lock = ObservedLock()
    gate.serialized = observe_gate
    upstream._StdioSession.send = observe_send
    upstream._StdioSession.reply = observe_reply
    if scenario == 'timeout':
        upstream.anyio = TimedTransport()
    server.main()
    if (lock.locked() or server.upstream._sessions or any(proc.returncode is None or session.proc is not None
            or session.pending or session.home is not None for session, proc in children.items())):
        raise SystemExit(3)
    mark('closed')


if __name__ == '__main__':
    run('race')  # Actual port reservation, unmodified live deadlines.
