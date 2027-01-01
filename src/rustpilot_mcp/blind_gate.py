"""Process-wide blind state and sanitization of model-visible results."""

import ctypes
import json
import math
import os
import re
from collections.abc import Callable
from contextlib import asynccontextmanager, contextmanager
from datetime import UTC, datetime
from threading import Lock
from time import monotonic_ns
from typing import Any, NamedTuple

import anyio

from .assist import Assist, Context, Event, Handle, Phase, State

BLIND_MODE_ACTIVE = (
    "All desktop operations are blocked while handling secrets. "
    "Finish vault capture and call blind_mode_exit first."
)
OWNER_ASSIST_ACTIVE = "Tools are blocked during private owner assistance."
_AssistUpdate = tuple[State, Handle | None]
_OwnerConsent = Callable[[Event, Context, Handle], bool | None]


class _AssistStart(NamedTuple):
    state: State
    confirmation: Handle | None
    release_handle: Handle


class _OwnerAssist(NamedTuple):
    context: Context
    assist: Assist
    release_handle: Handle
    owner_consent: _OwnerConsent | None


class BlindGate:
    def __init__(self) -> None:
        self._lock = Lock()
        self._reason: str | None = None
        self._started_at: str | None = None
        self._owner_assist: _OwnerAssist | None = None
        self.desktop_uncertain = False

    @asynccontextmanager
    async def serialized(self):
        # Shared even across sessions/event loops. Never block an event loop or
        # orphan a lock acquisition in a cancelled thread-pool task.
        while not self._lock.acquire(blocking=False):
            await anyio.sleep(0.01)
        try:
            yield
        finally:
            self._lock.release()

    @property
    def owner_assist_active(self) -> bool:
        return self._owner_assist is not None

    @property
    def active(self) -> bool:
        return self._started_at is not None or self.owner_assist_active

    async def begin_owner_assist(self, context: Context, *, ttl: int,
                                 clock: Callable[[], int] = monotonic_ns,
                                 owner_consent: _OwnerConsent | None = None) -> _AssistStart | None:
        """Acquire before private UI opens.

        The trusted consent check consumes a locally collected decision for the
        exact event, acquisition context and challenge without prompting or blocking.
        """
        async with self.serialized():
            if self.active or self.desktop_uncertain or type(context) is not Context:
                return None
            assist = Assist(context, clock=clock, ttl=ttl)
            release_handle = Handle()
            self._owner_assist = _OwnerAssist(context, assist, release_handle, owner_consent)
            return _AssistStart(assist.state, assist.pending_confirmation, release_handle)

    async def owner_assist_event(self, event: Event, context: Context, *,
                                 release_handle: Handle | None = None,
                                 confirmation: Handle | None = None) -> _AssistUpdate | None:
        """Accept owner reports only for the acquisition that issued the handle."""
        async with self.serialized():
            active = self._owner_assist
            if active is None or release_handle is not active.release_handle:
                return None
            assist = active.assist
            phase = assist.state.phase
            confirming = ((phase is Phase.CREDENTIAL_CONFIRMATION and event is Event.CONFIRM_ENTRY)
                          or (phase is Phase.FINAL_CONFIRMATION and event is Event.CONFIRM_CLICK))
            if confirming and confirmation is not None and confirmation is assist.pending_confirmation:
                state = assist.apply(Event.CHECK, context)
                if state.phase is Phase.ABORTED:
                    return state, None
                consent = active.owner_consent
                try:
                    decision = consent(event, active.context, confirmation) if consent is not None else None
                except Exception:
                    decision = None
                if decision is not True:
                    event = Event.DENY if decision is False else Event.CANCEL
                    confirmation = None
            state = assist.apply(event, context, confirmation=confirmation)
            return state, assist.pending_confirmation

    async def release_owner_assist(self, context: Context, *, release_handle: Handle | None = None,
                                   private_ui_closed: bool = False) -> bool:
        """Require a closure attestation for this acquisition, even if context is reused."""
        async with self.serialized():
            if self._owner_assist is None or private_ui_closed is not True:
                return False
            active = self._owner_assist
            if (context is not active.context or release_handle is not active.release_handle
                    or active.assist.state.phase not in (Phase.COMPLETE, Phase.ABORTED)):
                return False
            self._owner_assist = None
            return True

    def status(self) -> dict[str, Any]:
        return {"active": self.active, "reason": self._reason, "started_at": self._started_at}

    def enter(self, reason: str) -> dict[str, Any]:
        if not self.active:
            self._reason = reason
            self._started_at = datetime.now(UTC).isoformat()
        return self.status()

    def exit(self, clear: Callable[[], bool | None] | None) -> dict[str, Any]:
        if self.owner_assist_active:
            raise RuntimeError(OWNER_ASSIST_ACTIVE)
        if clear is not None:
            if clear() is False:
                raise RuntimeError("Clipboard could not be cleared.")
        self._reason = self._started_at = None
        return self.status()


gate = BlindGate()


class AlreadyRunning(Exception):
    """Another aggregator owns the current Windows session."""


class ShutdownCleanupFailed(Exception):
    """Owned clipboard cleanup could not be verified during CLI shutdown."""


@contextmanager
def own_windows_session():
    """Take exclusive CLI ownership across both transports in this session."""
    if os.name != "nt":
        raise RuntimeError("Windows session ownership is unavailable.")
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateMutexW
    create.argtypes = (ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR)
    create.restype = wintypes.HANDLE
    for name in ("CloseHandle", "ReleaseMutex"):
        operation = getattr(kernel, name)
        operation.argtypes = (wintypes.HANDLE,)
        operation.restype = wintypes.BOOL
    ctypes.set_last_error(0)
    handle = create(None, True, r"Local\rustpilot-mcp-desktop-owner-v1")
    error = ctypes.get_last_error()
    if not handle:
        raise RuntimeError("Could not establish Windows session ownership.")
    if error == 183:  # ERROR_ALREADY_EXISTS; this handle did not acquire ownership.
        kernel.CloseHandle(handle)
        raise AlreadyRunning()
    retain_until_exit = False
    try:
        yield
    except ShutdownCleanupFailed:
        # The store's atexit fallback must not race a new owner. Let Windows
        # close this handle at process termination on this CLI-only path.
        retain_until_exit = True
        raise
    finally:
        if not retain_until_exit:
            try:
                kernel.ReleaseMutex(handle)
            finally:
                kernel.CloseHandle(handle)


class UnsafeOutput(ValueError):
    """Output failed a privacy check. Never attach the original value."""


_OMIT = object()
_JSON_ESCAPE = re.compile(r'\\(?:u[dD][89a-bA-B][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|["\\/bfnrt])')
_IMAGE_REF = re.compile(
    r"(?:screenshot|blob|file)://|\bdata\s*:\s*(?:image|audio|video|application)/|"
    r"\bimage/(?:png|jpe?g|gif|webp|bmp|svg)|"
    r"(?:\biVBORw0KGgo|/9j/4AAQ|\bR0lGOD[dh]|\bUklGR[A-Za-z0-9+/]{16})",
    re.IGNORECASE,
)
_NON_TEXT_TYPES = {"image", "audio", "resource", "resource_link", "embedded_resource"}
_NON_TEXT_KEYS = {
    "annotations", "meta", "mimetype", "blob", "image", "images", "thumbnail", "thumbnails",
    "imagedata", "imagebase64", "imageurl", "imageuri", "inlineimage", "thumbnailurl",
    "captureid", "captureuri", "resource", "resources", "resourcelink", "resourcelinks", "uri",
    "base64", "imagedataurl", "screenshoturl", "screenshoturi", "attachments",
    "error", "readerror", "stack", "stacktrace", "traceback",
}
# These spellings are fixed output fields, never identified by upstream data.
# Unknown keys on the untrusted desktop surface can themselves encode a value.
_DESKTOP_FIELDS = frozenset({
    "ok", "results", "step", "steps_total", "steps_completed", "tool", "text", "output",
    "visibleWindows", "focusedWindow", "windows", "hwnd", "title", "name", "type", "code",
    "reason", "status", "message", "completion", "outputIntegrity", "ocrFallbackFired",
})


def _escape_layers(value: str):
    for _ in range(12):
        yield value
        decoded = _JSON_ESCAPE.sub(lambda m: json.loads('"' + m[0] + '"'), value)
        if decoded == value:
            return
        value = decoded
    raise ValueError("Excessive text escaping.")


def _compact(value: Any, *, ascii_only: bool = False) -> str:
    return json.dumps(value, ensure_ascii=ascii_only, separators=(",", ":"), allow_nan=False)


def _strict_object(pairs):
    value = dict(pairs)
    if len(pairs) != len(value):
        raise ValueError("Duplicate JSON key.")
    return value


def _invalid_number(_):
    raise ValueError("Invalid JSON number.")


def _finite_number(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("Invalid JSON number.")
    return number


STRICT_JSON = json.JSONDecoder(object_pairs_hook=_strict_object, parse_constant=_invalid_number, parse_float=_finite_number)


class ResultScrubber:
    def __init__(self, redact: Callable[[str], str], *, desktop_output: bool = False) -> None:
        self._redact = redact
        self._desktop_output = desktop_output

    def _redact_scalar(self, text: str) -> str:
        result = self._redact(text)
        if not isinstance(result, str) or (text and not result):
            raise UnsafeOutput("Redaction unavailable for this value.")
        return result

    def check(self) -> None:
        """Even a nontext-only result must fail closed on a vault read error."""
        self._redact_scalar("rustpilot-mcp redaction check")

    def verify(self, rendered: str) -> None:
        """Refuse unsafe whole text; never substitute into a rendered envelope."""
        for layer in _escape_layers(rendered):
            if self._redact_scalar(layer) != layer:
                raise UnsafeOutput("Redaction rejected the rendered output.")
        rendered.encode("utf-8")

    def render(self, clean: Any) -> str:
        text = _compact(clean)
        self.verify(text)
        self.verify(_compact(clean, ascii_only=True))
        return text

    def parse_text(self, raw: str, *, json_only: bool = False) -> Any:
        """Check exact wire text before parsing, including JSON/numeric matches."""
        return self._parse_text(raw, json_only=json_only)[0]

    def _parse_text(self, raw: str, *, json_only: bool = False) -> tuple[Any, bool]:
        scrubbed = self._redact_scalar(raw)
        try:
            original = STRICT_JSON.decode(raw)
        except ValueError:
            if json_only:
                raise UnsafeOutput("Invalid JSON output.") from None
            return raw, False
        if scrubbed != raw:
            # If substitutions touched JSON syntax, do not parse the damaged
            # structure or relay a reconstructed version of the original.
            try:
                replacement = STRICT_JSON.decode(scrubbed)
            except ValueError:
                raise UnsafeOutput("Redaction crossed a JSON boundary.") from None
            if type(original) is not type(replacement):
                raise UnsafeOutput("Redaction changed the JSON value type.")
            # Keep the original structure for field-level scrubbing. The
            # redacted parse is a safety check, never an output data source.
        return original, True

    def encode(self, value: Any) -> tuple[Any, str]:
        """Scrub dynamic fields, then verify the complete serialized value."""
        clean = self._value(value, 0)
        if clean is _OMIT:
            clean = None
        return clean, self.render(clean)

    def approved(self, value: Any) -> Any:
        """Scrub the typed projection without dropping fields or changing types.

        Only for fixed-key data assembled by the aggregator. Numeric and
        syntax-spanning matches are checked on the complete outgoing result.
        """
        if isinstance(value, dict):
            return {key: self.approved(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.approved(item) for item in value]
        if isinstance(value, str):
            clean = self._text(value, 0)
            if clean is _OMIT:
                raise UnsafeOutput("Unsafe desktop field.")
            return clean
        return value

    def _text(self, text: str, depth: int, *, key: bool = False) -> str | object:
        # The scalar itself can be the complete stored JSON secret (e.g. a
        # window title). Redact it before considering recursive JSON parsing.
        clean = self._redact_scalar(text)
        if not key and clean == text and text.lstrip().startswith(('{', '[', '"')):
            try:
                value = STRICT_JSON.decode(text)
            except ValueError:
                pass
            else:
                if isinstance(value, (dict, list, str)):
                    item = self._value(value, depth + 1)
                    return _OMIT if item is _OMIT else self.render(item)
        if self._desktop_output:
            # Check original spellings before substitutions can hide a URI,
            # MIME marker or structured binary field name from the filter.
            for layer in _escape_layers(text):
                if _IMAGE_REF.search(layer):
                    return _OMIT
                if key and re.sub(r"[^a-z0-9]", "", layer.casefold()) in _NON_TEXT_KEYS:
                    return _OMIT
        for layer in _escape_layers(clean):
            if self._desktop_output and _IMAGE_REF.search(layer):
                return _OMIT
            if layer != clean and self._redact_scalar(layer) != layer:
                return _OMIT if key else ""
        # Verify only serialized scalar data. Escaping can create a literal
        # sequence that is a stored secret even when the original string isn't.
        for ascii_only in (False, True):
            escaped = _compact(clean, ascii_only=ascii_only)[1:-1]
            if escaped != clean and self._redact_scalar(escaped) != escaped:
                return _OMIT if key else ""
        return clean

    def _value(self, value: Any, depth: int) -> Any:
        if depth > 36:
            return _OMIT
        if isinstance(value, str):
            return self._text(value, depth)
        if isinstance(value, list):
            parts = [self._value(item, depth + 1) for item in value]
            return [item for item in parts if item is not _OMIT]
        if isinstance(value, dict):
            if self._desktop_output:
                kind = value.get("type")
                media = value.get("mimeType", value.get("mime_type"))
                if isinstance(kind, str) and kind.casefold() in _NON_TEXT_TYPES:
                    return _OMIT
                if isinstance(media, str) and not media.casefold().startswith("text/"):
                    return _OMIT
            clean = {}
            for key, item in value.items():
                if not isinstance(key, str):
                    raise ValueError("Invalid result key.")
                if self._desktop_output and key in _DESKTOP_FIELDS:
                    safe_key = key
                else:
                    safe_key = self._text(key, depth, key=True)
                if safe_key is not _OMIT and safe_key not in clean:
                    safe_item = self._value(item, depth + 1)
                    if safe_item is not _OMIT:
                        clean[safe_key] = safe_item
            return clean
        if value is None or isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            rendered = _compact(value)
            safe = self._redact_scalar(rendered)
            return value if safe == rendered else safe
        raise ValueError("Invalid result type.")
