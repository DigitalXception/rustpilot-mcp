"""Bounded MCP over inherited child-process pipes, never a network upstream."""

import errno
import json
import os
import shutil
import socket
import subprocess
import tempfile
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import anyio

from .blind_gate import STRICT_JSON

RELEASE_VERSION = "2.4.6"
NATIVE_TOOL = "native_uia_observe"
LEGACY_PORT = 23847
_PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26")
_MAX_REPLY = 16 * 1024 * 1024
_UPSTREAM_TOOLS = frozenset({
    "screenshot", "run_macro", "click_element", "keyboard", "scroll",
    "focus_window", "desktop_state", "window_dock", "terminal", NATIVE_TOOL,
})


class UpstreamError(Exception):
    """A session or completed request failed. Never include remote details."""


class DispatchUncertain(UpstreamError):
    """A desktop operation might still be running after loss of its reply."""


class _RemoteError(UpstreamError):
    """The upstream acknowledged the request with a JSON-RPC error."""


@dataclass(frozen=True)
class DesktopReply:
    result: dict[str, Any]
    structured_source: str | None = None


@contextmanager
def reserve_legacy_endpoint():
    """Block accidental coexistence with the old Windows runner; do not listen."""
    with ExitStack() as stack:
        for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            try:
                guard = stack.enter_context(socket.socket(family, socket.SOCK_STREAM))
                guard.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                if family == socket.AF_INET6:
                    guard.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                guard.bind((address, LEGACY_PORT))
            except OSError as exc:
                # Some supported Windows installations have no IPv6 stack or
                # no IPv6 loopback address. Never ignore a conflict/ACL failure.
                if family == socket.AF_INET6 and exc.errno in {
                    errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL, 10047, 10049,
                }:
                    continue
                raise UpstreamError("The retired desktop endpoint is not available to reserve.") from None
        yield


def _member_source(source: str, wanted: str) -> str:
    """Return the exact lexical value of a member of an already-validated object."""
    def skip(index: int) -> int:
        while source[index] in " \t\r\n":
            index += 1
        return index

    index = skip(skip(0) + 1)  # Opening brace.
    while source[index] == '"':
        name, end_key = json.decoder.scanstring(source, index + 1)
        start = skip(skip(end_key) + 1)  # Colon.
        _, end = STRICT_JSON.raw_decode(source, start)
        if name == wanted:
            return source[start:end]
        end = skip(end)
        if source[end] != ",":
            break
        index = skip(end + 1)
    raise UpstreamError("Missing desktop reply member.")


def _matched(payload: bytes, request_id: int, *, tool_reply: bool, allow_notification: bool = False) -> DesktopReply | None:
    source = payload.decode("utf-8")
    message = STRICT_JSON.decode(source)
    invalid = "Invalid desktop reply."
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        raise UpstreamError(invalid)
    if allow_notification and "id" not in message and set(message) <= {"jsonrpc", "method", "params"}:
        # SSE can carry a notification before the response; an unmatched
        # success/error, missing ID or server request is not a notification.
        if (isinstance(message.get("method"), str) and message["method"].startswith("notifications/")
                and isinstance(message.get("params", {}), dict)):
            return None
    if type(message.get("id")) is not int or message["id"] != request_id:
        raise UpstreamError(invalid)
    if set(message) == {"jsonrpc", "id", "error"}:
        error = message["error"]
        if (isinstance(error, dict) and set(error) <= {"code", "message", "data"}
                and type(error.get("code")) is int and isinstance(error.get("message"), str)):
            raise _RemoteError("Desktop request failed.")
        raise UpstreamError(invalid)
    if set(message) != {"jsonrpc", "id", "result"} or not isinstance(result := message["result"], dict):
        raise UpstreamError(invalid)
    if not tool_reply:
        return DesktopReply(result)
    blocks = result.get("content")
    if (not isinstance(blocks, list) or type(result.get("isError", False)) is not bool
            or not isinstance(result.get("structuredContent", {}), dict)):
        raise UpstreamError(invalid)
    for block in blocks:
        if not isinstance(block, dict) or not isinstance(block.get("type"), str):
            raise UpstreamError(invalid)
        kind = block["type"]
        fields = {"text": ("text",), "image": ("data", "mimeType"), "audio": ("data", "mimeType"),
                  "resource_link": ("uri", "name")}.get(kind)
        if kind == "resource":
            resource = block.get("resource")
            if (not isinstance(resource, dict) or not isinstance(resource.get("uri"), str)
                    or len({"text", "blob"} & resource.keys()) != 1
                    or not isinstance(resource.get("text", resource.get("blob")), str)):
                raise UpstreamError(invalid)
        elif fields is None or not all(isinstance(block.get(field), str) for field in fields):
            raise UpstreamError(invalid)
    structured_source = None
    if "structuredContent" in result:
        structured_source = _member_source(_member_source(source, "result"), "structuredContent")
    return DesktopReply(result, structured_source)


def _desktop_command(native: bool):
    # This is trusted launch configuration, not an MCP parameter. Do not add an
    # arbitrary command, argument, TCP URL, npm auto-fetch, or shell fallback.
    root = Path(os.environ.get("RUSTPILOT_DESKTOP_TOUCH_RELEASE", ""))
    node = shutil.which("node.exe")
    if not root.is_absolute() or node is None or not Path(node).is_absolute():
        raise UpstreamError("The reviewed desktop runtime is not configured.")
    manifest = STRICT_JSON.decode((root / "package.json").read_text(encoding="utf-8"))
    if (not isinstance(manifest, dict) or manifest.get("name") != "@harusame64/desktop-touch-mcp"
            or manifest.get("version") != RELEASE_VERSION):
        raise UpstreamError("The desktop runtime version is not supported.")
    entry = root / "dist" / "index.js"
    if native:
        module = root / "dist" / "engine" / "native-engine.js"
        command = [node, str(Path(__file__).with_name("native_observe.mjs")), str(module)]
    else:
        command = [node, str(entry)]  # Verified v2.4.6 default: stdio, no HTTP.
    # No Node injection flags, upstream mode/diagnostics switches, app
    # credentials, or aggregator HTTP credential in either child environment.
    allowed = {"SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "COMSPEC", "PATH", "PATHEXT",
               "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)",
               "PROGRAMDATA", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "TEMP", "TMP",
               "DESKTOP_TOUCH_DISABLE_NATIVE_UIA"}
    env = {key: value for key, value in os.environ.items() if key.upper() in allowed}
    # No upstream key-locker subsystem in this deployment; all secret actions
    # belong to the aggregator. Don't persist backend diagnostic frames.
    env.update(DESKTOP_TOUCH_DISABLE_KEY_LOCKER="1", DESKTOP_TOUCH_DIAGNOSTIC_LOG_DISABLE="1")
    return command, root, env


class _StdioSession:
    def __init__(self) -> None:
        self.proc: anyio.abc.Process | None = None
        self.home: tempfile.TemporaryDirectory | None = None
        self.pending = bytearray()
        self.next_id = 0

    async def send(self, method: str, args: dict, *, request: bool = True) -> int:
        self.next_id += 1
        body = {"jsonrpc": "2.0", "method": method, "params": args}
        if request:
            body["id"] = self.next_id
        await self.proc.stdin.send(json.dumps(body, ensure_ascii=True, allow_nan=False).encode() + b"\n")
        return self.next_id

    async def reply(self, request_id: int, *, tool_reply: bool = False) -> DesktopReply:
        while True:
            end = self.pending.find(b"\n")
            if end < 0:
                if len(self.pending) >= _MAX_REPLY:
                    raise UpstreamError("Desktop reply exceeded the size limit.")
                self.pending.extend(await self.proc.stdout.receive(min(65536, _MAX_REPLY - len(self.pending))))
                continue
            payload = bytes(self.pending[:end])
            del self.pending[:end + 1]
            result = _matched(payload, request_id, tool_reply=tool_reply, allow_notification=True)
            if result is not None:
                return result

    async def aclose(self) -> None:
        try:
            await self._close_process()
        finally:
            if self.home is not None:
                self.home.cleanup()
                self.home = None

    async def _close_process(self) -> None:
        proc, self.proc = self.proc, None
        self.pending.clear()
        if proc is None:
            return
        with anyio.CancelScope(shield=True):
            try:
                await proc.stdin.aclose()  # The upstream handles EOF and drains.
            except (anyio.ClosedResourceError, anyio.BrokenResourceError):
                pass
            # Drain, don't log, in case shutdown writes a reply that wasn't consumed.
            with anyio.move_on_after(3):
                try:
                    async for _ in proc.stdout:
                        pass
                except (anyio.ClosedResourceError, anyio.BrokenResourceError):
                    pass
                await proc.wait()
            if proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
            await proc.aclose()


class DesktopClient:
    """Only the serialized aggregator gate can dispatch on these pipe handles."""

    def __init__(self) -> None:
        self._dispatch_count = 0
        self._sessions: dict[bool, _StdioSession] = {}

    @property
    def dispatch_count(self) -> int:
        return self._dispatch_count

    async def _session(self, native: bool) -> _StdioSession:
        if (old := self._sessions.get(native)) is not None:
            return old
        session = _StdioSession()
        try:
            with anyio.fail_after(12):
                command, root, env = _desktop_command(native)
                if not native:
                    session.home = tempfile.TemporaryDirectory(prefix="rustpilot-desktop-", ignore_cleanup_errors=True)
                    env["DESKTOP_TOUCH_MCP_HOME"] = session.home.name
                session.proc = await anyio.open_process(
                    command, cwd=root, env=env, stderr=subprocess.DEVNULL,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )
                req = await session.send("initialize", {
                    "protocolVersion": _PROTOCOLS[0], "capabilities": {},
                    "clientInfo": {"name": "rustpilot-mcp", "version": "0.2.0"},
                })
                reply = (await session.reply(req)).result
                caps = reply.get("capabilities")
                info = reply.get("serverInfo")
                expected = "rustpilot-native-uia" if native else "desktop-touch"
                if (reply.get("protocolVersion") not in _PROTOCOLS or not isinstance(caps, dict)
                        or not isinstance(caps.get("tools"), dict) or not isinstance(info, dict)
                        or info.get("name") != expected or info.get("version") != RELEASE_VERSION
                        or (native and caps["tools"] != {"nativeRead": True})):
                    raise UpstreamError("Incompatible desktop protocol or capability.")
                await session.send("notifications/initialized", {}, request=False)
        except BaseException:
            await session.aclose()
            raise
        self._sessions[native] = session
        return session

    async def call(self, tool: str, params: dict[str, Any]) -> DesktopReply:
        if tool not in _UPSTREAM_TOOLS:
            raise UpstreamError("Unsupported desktop operation.")
        try:
            session = await self._session(tool == NATIVE_TOOL)
        except Exception:
            raise UpstreamError("Desktop service unavailable.") from None
        if session.proc.returncode is not None:
            # Never automatically replace a prior session or replay operations.
            raise UpstreamError("Desktop service unavailable.")
        try:
            with anyio.fail_after(40):
                self._dispatch_count += 1
                req = await session.send("tools/call", {"name": tool, "arguments": params})
                return await session.reply(req, tool_reply=True)
        except _RemoteError:
            raise UpstreamError("Desktop request failed.") from None
        except Exception:
            # A lost or invalid response does not prove the operation stopped.
            raise DispatchUncertain("Desktop operation completion is unknown.") from None

    async def aclose(self) -> None:
        # Attempt both cleanups even if one child closes its pipes unexpectedly.
        sessions, self._sessions = self._sessions, {}
        try:
            if (session := sessions.get(False)) is not None:
                await session.aclose()
        finally:
            if (session := sessions.get(True)) is not None:
                await session.aclose()
