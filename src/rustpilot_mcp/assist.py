"""In-process owner-assist sequencing; no UI, credential or authorization I/O.

A trusted, serialized caller supplies live context on every event and explicitly
reports focus loss. It must obtain owner decisions and action acknowledgments
itself: this object records permissions, not proof of who typed or clicked.
The injected clock returns nonnegative monotonic integer ticks (e.g. ns).
"""

from dataclasses import dataclass
from enum import Enum
from typing import Callable


class Handle:
    """An identity capability. Its representation never includes its identity."""

    __slots__ = ()

    def __repr__(self) -> str:
        return '<opaque>'


@dataclass(frozen=True, slots=True, repr=False)
class Context:
    session: Handle
    window: Handle
    flow: Handle


class Phase(str, Enum):
    CREDENTIAL_CONFIRMATION = 'credential_confirmation'
    OWNER_ENTRY = 'owner_entry'
    FINAL_CONFIRMATION = 'final_confirmation'
    OWNER_CLICK = 'owner_click'
    COMPLETE = 'complete'
    ABORTED = 'aborted'


class Event(str, Enum):
    CONFIRM_ENTRY = 'confirm_entry'
    ENTRY_COMPLETE = 'entry_complete'
    CONFIRM_CLICK = 'confirm_click'
    CLICK_COMPLETE = 'click_complete'
    CHECK = 'check'
    FOCUS_LOST = 'focus_lost'
    DENY = 'deny'
    CANCEL = 'cancel'


class Code(str, Enum):
    STARTED = 'started'
    ENTRY_CONFIRMED = 'entry_confirmed'
    ENTRY_COMPLETE = 'entry_complete'
    CLICK_CONFIRMED = 'click_confirmed'
    CLICK_COMPLETE = 'click_complete'
    CONTEXT_MISMATCH = 'context_mismatch'
    CLOCK_INVALID = 'clock_invalid'
    CLOCK_ROLLBACK = 'clock_rollback'
    EXPIRED = 'expired'
    FOCUS_LOST = 'focus_lost'
    DENIED = 'denied'
    CANCELLED = 'cancelled'
    OUT_OF_ORDER = 'out_of_order'
    TOKEN_INVALID = 'token_invalid'


@dataclass(frozen=True, slots=True)
class AuditEntry:
    code: Code
    elapsed: int


@dataclass(frozen=True, slots=True)
class State:
    phase: Phase
    audit: tuple[AuditEntry, ...]


def _identities(context: Context) -> tuple[Handle, Handle, Handle] | None:
    if type(context) is not Context:
        return None
    handles = context.session, context.window, context.flow
    if any(type(handle) is not Handle for handle in handles) or len(set(handles)) != 3:
        return None
    return handles


class Assist:
    """One flow; each TTL covers confirmation and the following owner action.

    CHECK validates context and time without extending the deadline or growing
    the audit. At the exact deadline the step is already expired. The caller
    must not act on previously retained snapshots or confirmations.
    """

    __slots__ = ('_binding', '_clock', '_ttl', '_first', '_last', '_deadline', '_token', '_state')

    def __init__(self, context: Context, *, clock: Callable[[], int], ttl: int):
        self._binding = _identities(context)
        self._clock = clock
        self._ttl = ttl
        self._first = self._last = self._deadline = 0
        self._token = None
        self._state = State(Phase.CREDENTIAL_CONFIRMATION, ())
        if self._binding is None:
            self._abort(Code.CONTEXT_MISMATCH)
        elif type(ttl) is not int or ttl <= 0 or (now := self._read_clock()) is None:
            self._abort(Code.CLOCK_INVALID)
        else:
            self._first = self._last = now
            self._issue_confirmation()
            self._record(Phase.CREDENTIAL_CONFIRMATION, Code.STARTED)

    @property
    def state(self) -> State:
        return self._state

    @property
    def pending_confirmation(self) -> Handle | None:
        """Return the current in-process capability, never part of state/audit."""
        return self._token

    def _read_clock(self) -> int | None:
        try:
            now = self._clock()
        except Exception:
            return None
        return now if type(now) is int and now >= 0 else None

    def _record(self, phase: Phase, code: Code) -> State:
        entry = AuditEntry(code, self._last - self._first)
        self._state = State(phase, (*self._state.audit, entry))
        return self._state

    def _abort(self, code: Code) -> State:
        self._token = None
        return self._record(Phase.ABORTED, code)

    def _issue_confirmation(self) -> None:
        self._token = Handle()
        self._deadline = self._last + self._ttl

    def apply(self, event: Event, context: Context, *, confirmation: Handle | None = None) -> State:
        phase = self._state.phase
        if phase in (Phase.ABORTED, Phase.COMPLETE):
            return self._state
        now = self._read_clock()
        if now is None:
            return self._abort(Code.CLOCK_INVALID)
        if now < self._last:
            return self._abort(Code.CLOCK_ROLLBACK)
        self._last = now
        identities = _identities(context)
        if identities is None or any(a is not b for a, b in zip(identities, self._binding)):
            return self._abort(Code.CONTEXT_MISMATCH)
        if now >= self._deadline:
            return self._abort(Code.EXPIRED)
        if event is Event.FOCUS_LOST:
            return self._abort(Code.FOCUS_LOST)
        if event is Event.DENY:
            return self._abort(Code.DENIED)
        if event is Event.CANCEL:
            return self._abort(Code.CANCELLED)
        if event is Event.CHECK:
            return self._state if confirmation is None else self._abort(Code.TOKEN_INVALID)
        if phase is Phase.CREDENTIAL_CONFIRMATION and event is Event.CONFIRM_ENTRY:
            if confirmation is not self._token:
                return self._abort(Code.TOKEN_INVALID)
            self._token = None
            return self._record(Phase.OWNER_ENTRY, Code.ENTRY_CONFIRMED)
        if phase is Phase.OWNER_ENTRY and event is Event.ENTRY_COMPLETE:
            if confirmation is not None:
                return self._abort(Code.TOKEN_INVALID)
            self._issue_confirmation()
            return self._record(Phase.FINAL_CONFIRMATION, Code.ENTRY_COMPLETE)
        if phase is Phase.FINAL_CONFIRMATION and event is Event.CONFIRM_CLICK:
            if confirmation is not self._token:
                return self._abort(Code.TOKEN_INVALID)
            self._token = None
            return self._record(Phase.OWNER_CLICK, Code.CLICK_CONFIRMED)
        if phase is Phase.OWNER_CLICK and event is Event.CLICK_COMPLETE:
            if confirmation is not None:
                return self._abort(Code.TOKEN_INVALID)
            return self._record(Phase.COMPLETE, Code.CLICK_COMPLETE)
        return self._abort(Code.OUT_OF_ORDER)
