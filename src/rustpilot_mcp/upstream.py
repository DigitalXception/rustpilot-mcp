"""Bounded MCP over inherited child-process pipes, never a network upstream."""

import errno
import json
import os
import shutil
import socket
import stat
import subprocess
import tempfile
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import anyio

from . import dispatch_audit
from .blind_gate import STRICT_JSON

RELEASE_VERSION = "2.4.6"
NATIVE_TOOL = "native_uia_observe"
NATIVE_WINDOWS = "native_windows"
LEGACY_PORT = 23847
_CALL_TIMEOUT = 40
_PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26")
_MAX_REPLY = 16 * 1024 * 1024
_UPSTREAM_TOOLS = frozenset({
    "screenshot", "run_macro", "click_element", "keyboard", "scroll",
    "focus_window", "desktop_state", "window_dock", "terminal", NATIVE_TOOL, NATIVE_WINDOWS,
})


class UpstreamError(Exception):
    """A session or completed request failed. Never include remote details."""


class DispatchUncertain(UpstreamError):
    """A desktop operation might still be running after loss of its reply."""


class _RemoteError(UpstreamError):
    """The upstream acknowledged the request with a JSON-RPC error."""


@dataclass(frozen=True, repr=False)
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
        # All image emitters in the reviewed release import the same disk
        # cache. Disable it before importing index.js, including for macros.
        guard = Path(__file__).with_name("capture_guard.mjs").as_uri()
        command = [node, "--import", guard, str(entry)]  # Default stdio only.
    # No Node injection flags, upstream mode/diagnostics switches, app
    # credentials, or aggregator HTTP credential in either child environment.
    allowed = {"SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "COMSPEC", "PATH", "PATHEXT",
               "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)",
               "PROGRAMDATA", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "TEMP", "TMP",
               "DESKTOP_TOUCH_DISABLE_NATIVE_UIA"}
    env = {key: value for key, value in os.environ.items() if key.upper() in allowed}
    # No upstream key-locker subsystem in this deployment; all secret actions
    # belong to the aggregator. Don't persist backend diagnostic frames.
    env.update(DESKTOP_TOUCH_DISABLE_KEY_LOCKER="1", DESKTOP_TOUCH_DIAGNOSTIC_LOG_DISABLE="1",
               DESKTOP_TOUCH_DISABLE_DIRTY_RECTS="1", DESKTOP_TOUCH_MEMORY_PERSIST="0")
    return command, root, env


class _StdioSession:
    def __init__(self) -> None:
        self.proc: anyio.abc.Process | None = None
        self.home: tuple[Path, os.stat_result] | None = None
        self.pending = bytearray()
        self.next_id = 0

    def _frame(self, method: str, args: dict, *, request: bool = True) -> bytes:
        self.next_id += 1
        body = {"jsonrpc": "2.0", "method": method, "params": args}
        if request:
            body["id"] = self.next_id
        return json.dumps(body, ensure_ascii=True, allow_nan=False).encode() + b"\n"

    async def send(self, method: str, args: dict, *, request: bool = True, audit_call=None) -> int:
        frame = self._frame(method, args, request=request)
        attempt = None
        if audit_call is not None:
            route, attempts = audit_call
            attempt = dispatch_audit.begin(route, args["name"])
            attempts.append(attempt)
        await self.proc.stdin.send(frame)
        if attempt is not None:
            attempt.sent()
        return self.next_id

    async def call_tool(self, tool: str, params: dict, *, native: bool) -> DesktopReply:
        args = {"name": tool, "arguments": params}
        if not dispatch_audit.enabled():
            req = await self.send("tools/call", args)
            return await self.reply(req, tool_reply=True)
        route = dispatch_audit.Route.NATIVE_STDIO if native else dispatch_audit.Route.DESKTOP_STDIO
        attempts = []
        try:
            req = await self.send("tools/call", args, audit_call=(route, attempts))
            reply = await self.reply(req, tool_reply=True)
            for attempt in attempts:
                if attempt is not None:
                    attempt.ack(error=reply.result.get("isError", False))
            return reply
        except _RemoteError:
            for attempt in attempts:
                if attempt is not None:
                    attempt.ack(error=True)
            raise
        finally:
            for attempt in attempts:
                if attempt is not None:
                    attempt.finish()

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
        with anyio.CancelScope(shield=True):
            try:
                await self._close_process()
            finally:
                # Never recursively delete a tree, follow a replacement, or
                # scavenge old directories by name. This home must stay empty.
                if self.home is not None:
                    directory, original = self.home
                    current = directory.lstat()
                    if (not os.path.samestat(original, current) or not stat.S_ISDIR(current.st_mode)
                            or getattr(current, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                        raise UpstreamError("Desktop storage identity changed.")
                    directory.rmdir()
                    self.home = None

    async def _close_process(self) -> None:
        proc, self.proc = self.proc, None
        self.pending.clear()
        if proc is None:
            return
        try:
            # Bound the entire EOF/drain sequence, including closing stdin.
            # Discard unconsumed replies without decoding or logging them.
            with anyio.move_on_after(3):
                try:
                    await proc.stdin.aclose()
                    async for _ in proc.stdout:
                        pass
                except (anyio.ClosedResourceError, anyio.BrokenResourceError, BrokenPipeError, ConnectionResetError):
                    pass
                await proc.wait()
        finally:
            # A pipe error must not strand the capture process.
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

    async def _session(self, native: bool, *, disposable: bool) -> _StdioSession:
        if not disposable and (old := self._sessions.get(native)) is not None:
            return old
        session = _StdioSession()
        try:
            with anyio.fail_after(12):
                command, root, env = _desktop_command(native)
                if not native:
                    directory = Path(tempfile.mkdtemp(prefix="rustpilot-desktop-"))
                    session.home = directory, directory.lstat()
                    env["DESKTOP_TOUCH_MCP_HOME"] = str(directory)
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
            await self._retire(session)
            raise
        if not disposable:
            self._sessions[native] = session
        return session

    @staticmethod
    async def _retire(session: _StdioSession) -> None:
        try:
            await session.aclose()
        except Exception:
            raise DispatchUncertain("Desktop cleanup could not be verified.") from None

    async def call(self, tool: str, params: dict[str, Any]) -> DesktopReply:
        if tool not in _UPSTREAM_TOOLS:
            raise UpstreamError("Unsupported desktop operation.")
        # Explicit image and OCR calls never share a process or retained
        # buffers with the next operation. No retries, even on a lost reply.
        disposable = tool == "screenshot"
        native = tool in {NATIVE_TOOL, NATIVE_WINDOWS}
        try:
            session = await self._session(native, disposable=disposable)
        except DispatchUncertain:
            raise
        except Exception:
            raise UpstreamError("Desktop service unavailable.") from None
        try:
            if session.proc.returncode is not None:
                raise UpstreamError("Desktop service unavailable.")
            with anyio.fail_after(_CALL_TIMEOUT):
                self._dispatch_count += 1
                return await session.call_tool(tool, params, native=native)
        except _RemoteError:
            raise UpstreamError("Desktop request failed.") from None
        except Exception:
            # A lost or invalid response does not prove the operation stopped.
            raise DispatchUncertain("Desktop operation completion is unknown.") from None
        finally:
            if disposable:
                await self._retire(session)

    async def aclose(self) -> None:
        # Attempt both cleanups even if one child closes its pipes unexpectedly.
        sessions, self._sessions = self._sessions, {}
        try:
            if (session := sessions.get(False)) is not None:
                await session.aclose()
        finally:
            if (session := sessions.get(True)) is not None:
                await session.aclose()
