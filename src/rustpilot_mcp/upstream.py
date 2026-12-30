"""Bounded, private Streamable HTTP client for the Stage 1 desktop-touch runner."""

import json
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any

import anyio
import httpx

from .blind_gate import STRICT_JSON

UPSTREAM_URL = "http://127.0.0.1:23847/mcp"
_PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26")
_MAX_REPLY = 16 * 1024 * 1024
_UPSTREAM_TOOLS = frozenset({
    "screenshot", "run_macro", "click_element", "keyboard", "scroll",
    "focus_window", "desktop_state", "window_dock", "terminal",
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


async def _bounded_chunks(response: httpx.Response) -> AsyncIterator[bytes]:
    if response.headers.get("Content-Encoding", "identity").lower().strip() != "identity":
        raise UpstreamError("Unexpected desktop response encoding.")
    remaining = _MAX_REPLY
    async for chunk in response.aiter_bytes():
        remaining -= len(chunk)
        if remaining < 0:
            raise UpstreamError("Desktop reply exceeded the size limit.")
        yield chunk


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


async def _read_reply(response: httpx.Response, request_id: int, *, tool_reply: bool) -> DesktopReply:
    media_type = response.headers.get("Content-Type", "").split(";", 1)[0].lower().strip()
    if media_type == "application/json":
        reply = _matched(b"".join([part async for part in _bounded_chunks(response)]), request_id, tool_reply=tool_reply)
        if reply is not None:
            return reply
    elif media_type == "text/event-stream":
        # Read only up to the matched response; an SSE stream need not close.
        pending = bytearray()
        data: list[bytes] = []
        async for part in _bounded_chunks(response):
            lines = part.split(b"\n")
            if len(lines) == 1:
                pending.extend(part)
                continue
            pending.extend(lines[0])
            for line in (bytes(pending), *lines[1:-1]):
                line = line.removesuffix(b"\r")
                if line.startswith(b"data:"):
                    data.append(line[5:].removeprefix(b" "))
                elif not line and data:
                    body = b"\n".join(data)
                    data.clear()
                    if body and (reply := _matched(body, request_id, tool_reply=tool_reply, allow_notification=True)) is not None:
                        return reply
            pending = bytearray(lines[-1])
    raise UpstreamError("Invalid desktop reply.")


class DesktopClient:
    """One initialized session per operation; no open-ended GET or replay stream."""

    def __init__(self) -> None:
        self._dispatch_count = 0

    @property
    def dispatch_count(self) -> int:
        return self._dispatch_count

    async def call(self, tool: str, params: dict[str, Any]) -> DesktopReply:
        if tool not in _UPSTREAM_TOOLS:
            raise UpstreamError("Unsupported desktop operation.")
        headers = {
            "Accept": "application/json, text/event-stream",
            "Accept-Encoding": "identity",
        }
        async with httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=35.0) as client:
            try:
                with anyio.fail_after(8):
                    info = await self._post(client, headers, "initialize", {
                        "protocolVersion": _PROTOCOLS[0], "capabilities": {},
                        "clientInfo": {"name": "rustpilot-mcp", "version": "0.2.0"},
                    }, request_id=1)
                    initialize = info.result if info is not None else {}
                    version = initialize.get("protocolVersion")
                    capabilities = initialize.get("capabilities")
                    if (version not in _PROTOCOLS or not isinstance(capabilities, dict)
                            or not isinstance(capabilities.get("tools"), dict)):
                        raise UpstreamError("Incompatible desktop protocol.")
                    headers["Mcp-Protocol-Version"] = version
                    await self._post(client, headers, "notifications/initialized", {})
                try:
                    with anyio.fail_after(40):
                        result = await self._post(client, headers, "tools/call", {
                            "name": tool, "arguments": params,
                        }, request_id=2)
                        if result is None:
                            raise UpstreamError("Missing desktop result.")
                        return result
                except _RemoteError:
                    raise UpstreamError("Desktop request failed.") from None
                except Exception:
                    # Do not offer a blind-safe transition after an operation for
                    # which the upstream might have executed but not replied.
                    raise DispatchUncertain("Desktop operation completion is unknown.") from None
            except UpstreamError:
                raise
            except Exception:
                raise UpstreamError("Desktop service unavailable.") from None
            finally:
                if "Mcp-Session-Id" in headers:
                    with anyio.move_on_after(2, shield=True):
                        try:
                            async with client.stream("DELETE", UPSTREAM_URL, headers=headers):
                                pass
                        except Exception:
                            pass  # Session cleanup does not alter the tool verdict.

    async def _post(
        self,
        client: httpx.AsyncClient,
        headers: dict[str, str],
        method: str,
        params: dict[str, Any],
        *,
        request_id: int | None = None,
    ) -> DesktopReply | None:
        request = {"jsonrpc": "2.0", "method": method, "params": params}
        if request_id is not None:
            request["id"] = request_id
        if method == "tools/call":
            # Serialized by the gate. Counts attempted dispatch, even if no
            # reply arrives. Not incremented for session housekeeping.
            self._dispatch_count += 1
        async with client.stream("POST", UPSTREAM_URL, headers=headers, json=request) as response:
            if response.status_code != (202 if request_id is None else 200):
                raise UpstreamError("Unexpected desktop response status.")
            if request_id is None:
                return None
            if method == "initialize" and (session := response.headers.get("Mcp-Session-Id")):
                if len(session) > 256 or not all(33 <= ord(char) <= 126 for char in session):
                    raise UpstreamError("Invalid desktop session.")
                headers["Mcp-Session-Id"] = session
            return await _read_reply(response, request_id, tool_reply=method == "tools/call")
