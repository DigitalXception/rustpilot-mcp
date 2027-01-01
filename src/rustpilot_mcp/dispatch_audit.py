"""Private, opt-in Stage 2 harness capture. No transport, logger or file sink."""

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from enum import Enum
import hmac
from itertools import count
import time


class Route(str, Enum):
    NONE = "none"
    DESKTOP_STDIO = "desktop-stdio"
    NATIVE_STDIO = "native-uia-stdio"
    DPAPI = "local-dpapi"
    INPUT = "local-send-input"
    CONTROL = "local-aggregator-handler"
    LEGACY = "legacy-lab-http-client"


class Outcome(str, Enum):
    ATTEMPT = "attempt"
    SENT = "sent"
    ACK = "ack"
    ACK_ERROR = "ack-error"
    SEND_FAILED = "send-failed"
    REPLY_FAILED = "reply-failed"
    DENIED = "denied"
    NO_DISPATCH = "no-dispatch"
    COMPLETE = "complete"


_ROLE = {
    Route.NONE: "none", Route.DESKTOP_STDIO: "desktop-child",
    Route.NATIVE_STDIO: "native-uia-child", Route.DPAPI: "aggregator",
    Route.INPUT: "aggregator", Route.CONTROL: "aggregator", Route.LEGACY: "legacy-listener",
}
_DESKTOP_TOOLS = frozenset({"screenshot", "run_macro", "click_element", "keyboard", "scroll",
                            "focus_window", "desktop_state", "window_dock", "terminal"})
_BACKEND_TOOLS = {
    Route.DESKTOP_STDIO: _DESKTOP_TOOLS,
    Route.NATIVE_STDIO: frozenset({"native_uia_observe", "native_windows"}),
    Route.DPAPI: frozenset({"protect", "unprotect"}),
    Route.INPUT: frozenset({"send_input"}),
    Route.CONTROL: frozenset({"blind_mode_enter", "tools/list"}),
    Route.LEGACY: _DESKTOP_TOOLS | {"initialize", "notifications/initialized", "tools/list", "session-close"},
}
_INGRESS_TOOLS = frozenset({
    "desktop_observe", "desktop_batch", "desktop_action", "desktop_terminal", "desktop_windows",
    "blind_mode_enter", "blind_mode_exit", "blind_mode_status", "vault_capture_from_clipboard",
    "vault_list", "vault_copy_to_clipboard", "vault_paste_into_focused", "vault_write_env", "vault_delete", "tools/list",
})


@dataclass(frozen=True, slots=True)
class DispatchRecord:
    exchange: int
    wire_label: str
    ingress_tool: str
    dispatch: int | None
    route: Route
    role: str
    operation: str
    monotonic_ns: int
    outcome: Outcome


def wire_label(key: bytes, wire_id: int | str) -> str:
    """Join against the exact observed integer/string JSON-RPC ID, offline.

    Use a fresh private key per capture/client scope. Labels alone are not
    unique when a peer reuses an ID; use the exchange ordinal too.
    """
    if type(key) is not bytes or len(key) != 32:
        raise ValueError("Invalid capture key")
    if type(wire_id) is int:
        encoded = b"i:" + str(wire_id).encode("ascii")
    elif type(wire_id) is str:
        encoded = b"s:" + wire_id.encode("utf-8", errors="surrogatepass")
    else:
        raise ValueError("Invalid wire ID type")
    return hmac.digest(key, b"rustpilot-dispatch-v1\0" + encoded, "sha256").hex()


class _Capture:
    def __init__(self, sink, key, legacy_lab):
        self.sink = sink
        self.key = key
        self.legacy_lab = legacy_lab
        self.exchanges = count(1)


_capture = ContextVar("dispatch_capture", default=None)
_current = ContextVar("dispatch_exchange", default=None)


@contextmanager
def capture(sink, *, key: bytes, legacy_lab: bool = False):
    """Install a synchronous private callback in the harness-owned context.

    Use a nonblocking sink that retains records, not exceptions. The harness
    must reject missing/incomplete records. A sink exception cannot change
    the operation's outcome; it disables capture for this run.
    """
    if not callable(sink) or type(key) is not bytes or len(key) != 32 or _capture.get() is not None:
        raise ValueError("Invalid dispatch capture configuration")
    state = _Capture(sink, key, legacy_lab is True)
    token = _capture.set(state)
    try:
        yield
    finally:
        state.sink = None
        _capture.reset(token)


def enabled() -> bool:
    state = _capture.get()
    return state is not None and state.sink is not None


class _Exchange:
    def __init__(self, state, label, ingress):
        self.state = state
        self.label = label
        self.ingress = ingress
        self.ordinal = next(state.exchanges)
        self.dispatched = 0
        self.denied = False
        self.active = True

    def emit(self, route, operation, dispatch, outcome):
        if not self.active or (sink := self.state.sink) is None:
            return
        try:
            sink(DispatchRecord(self.ordinal, self.label, self.ingress, dispatch, route,
                                _ROLE[route], operation, time.monotonic_ns(), outcome))
        except Exception:
            self.state.sink = None


@contextmanager
def exchange(wire_id, ingress_tool):
    state = _capture.get()
    if not enabled() or type(wire_id) not in (str, int):
        yield None
        return
    allowed = _BACKEND_TOOLS[Route.LEGACY] if state.legacy_lab else _INGRESS_TOOLS
    ingress = ingress_tool if type(ingress_tool) is str and ingress_tool in allowed else "other"
    try:
        label = wire_label(state.key, wire_id)
    except (ValueError, OverflowError):
        # An unlabelable ID cannot be useful as evidence or change dispatch.
        label = None
    if label is None:
        yield None
        return
    ctx = _Exchange(state, label, ingress)
    token = _current.set(ctx)
    try:
        yield ctx
    finally:
        disposition = (Outcome.COMPLETE if ctx.dispatched else
                       Outcome.DENIED if ctx.denied else Outcome.NO_DISPATCH)
        ctx.emit(Route.NONE, "none", None, disposition)
        ctx.active = False
        _current.reset(token)


def denied():
    if (ctx := _current.get()) is not None:
        ctx.denied = True


class _Attempt:
    def __init__(self, ctx, route, operation):
        self.ctx = ctx
        self.route = route
        self.operation = operation
        ctx.dispatched += 1
        self.ordinal = ctx.dispatched
        self.sent_ok = False
        self.completed = False
        self._emit(Outcome.ATTEMPT)

    def _emit(self, outcome):
        self.ctx.emit(self.route, self.operation, self.ordinal, outcome)

    def sent(self):
        if not self.sent_ok and not self.completed:
            self.sent_ok = True
            self._emit(Outcome.SENT)

    def ack(self, *, error=False):
        if self.sent_ok and not self.completed:
            self.completed = True
            self._emit(Outcome.ACK_ERROR if error else Outcome.ACK)

    def finish(self):
        if not self.completed:
            self.completed = True
            self._emit(Outcome.REPLY_FAILED if self.sent_ok else Outcome.SEND_FAILED)


def begin(route: Route, operation: str):
    ctx = _current.get()
    if (ctx is None or not ctx.active or not enabled() or type(route) is not Route
            or (route is Route.LEGACY) != ctx.state.legacy_lab
            or type(operation) is not str or operation not in _BACKEND_TOOLS.get(route, ())):
        return None
    return _Attempt(ctx, route, operation)


@contextmanager
def dispatch(route: Route, operation: str):
    """Wrap an actual local/legacy invocation, not a route prediction."""
    attempt = begin(route, operation)
    try:
        yield attempt
    finally:
        if attempt is not None:
            attempt.finish()
