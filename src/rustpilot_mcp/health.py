"""Non-sensitive probes on the aggregator's existing authenticated HTTP listener.

Readiness exercises result scrubbing on dummy data only. It never accesses
or attests the vault, runs dispatch redaction preflight, or dispatches UI tools.
"""

from collections.abc import Callable
import subprocess

import anyio
from starlette.responses import JSONResponse

from . import upstream
from .blind_gate import BlindGate
from .upstream import DesktopClient, DispatchUncertain, UpstreamError, _StdioSession, _matched

PROBE_PATHS = frozenset({"/healthz", "/readyz"})
_PING_TIMEOUT = 1.0
_MAX_PING_REPLY = 4096
_CATALOG_TIMEOUT = 3.0
_MAX_CATALOG_REPLY = 512 * 1024
# Native routes use the native shim; screenshot always uses a disposable child.
_CACHED_TOOLS = upstream._UPSTREAM_TOOLS - {upstream.NATIVE_TOOL, upstream.NATIVE_WINDOWS, "screenshot"}
_NATIVE_IMPORT_TIMEOUT = 3.0
_WINDOW_MODULE_READY_EXIT = 42
_CHECK_WINDOW_MODULE = f"""
import {{ pathToFileURL }} from 'node:url';
const engine = pathToFileURL(process.argv[1]);
await import(engine);
const windows = await import(new URL('./win32.js', engine));
process.exitCode = typeof windows.enumWindowsInZOrder === 'function' ? {_WINDOW_MODULE_READY_EXIT} : 1;
"""


def _running(session: _StdioSession) -> bool:
    return session.proc is not None and session.proc.returncode is None


async def _probe_result(session: _StdioSession, method: str, *, timeout: float, max_reply: int) -> dict:
    # Unlike tool calls, a probe requires one clean frame. The normal reply
    # loop skips notifications, which would hide unsolicited traffic.
    invalid = "Invalid desktop probe response."
    if session.pending:
        raise UpstreamError(invalid)
    with anyio.fail_after(timeout):
        request_id = await session.send(method, {})
        frame = bytearray()
        while len(frame) < max_reply:
            chunk = await session.proc.stdout.receive(min(65536, max_reply - len(frame)))
            if not chunk:
                break
            start = len(frame)
            frame.extend(chunk)
            if (end := frame.find(b"\n", start)) < 0:
                continue
            if end == len(frame) - 1 and len(frame) <= max_reply:
                reply = _matched(bytes(frame[:end]), request_id, tool_reply=False)
                if reply is not None:
                    return reply.result
            break
        raise UpstreamError(invalid)


async def _ping(session: _StdioSession) -> None:
    if await _probe_result(session, "ping", timeout=_PING_TIMEOUT, max_reply=_MAX_PING_REPLY) != {}:
        raise UpstreamError("Invalid desktop ping response.")


async def _ping_desktop(client: DesktopClient, desktop: _StdioSession) -> None:
    try:
        await _ping(desktop)
    except BaseException:
        # A failed ping can leave an outstanding reply on the pipe.
        await client._retire(client._sessions.pop(False))
        raise


async def _list_tools(session: _StdioSession) -> dict:
    return await _probe_result(session, "tools/list", timeout=_CATALOG_TIMEOUT, max_reply=_MAX_CATALOG_REPLY)


def _advertises_cached_routes(result: dict) -> bool:
    tools = result.get("tools")
    if not isinstance(tools, list) or ("nextCursor" in result and not isinstance(result["nextCursor"], str)):
        return False
    names: set[str] = set()
    for tool in tools:
        if not isinstance(tool, dict):
            return False
        name, schema = tool.get("name"), tool.get("inputSchema")
        if not isinstance(name, str) or not name or name in names:
            return False
        if not isinstance(schema, dict) or schema.get("type") != "object":
            return False
        names.add(name)
    return _CACHED_TOOLS <= names


async def _check_cached_catalog(client: DesktopClient, desktop: _StdioSession) -> None:
    try:
        if not _advertises_cached_routes(await _list_tools(desktop)):
            raise UpstreamError("Invalid or incomplete desktop tool catalog.")
    except BaseException:
        # A failed catalog request may also leave an outstanding reply.
        await client._retire(client._sessions.pop(False))
        raise


async def _native_window_module_ready() -> bool:
    # Check the same import and export the shim needs, without enumerating UI.
    command, root, env = upstream._desktop_command(True)
    with anyio.fail_after(_NATIVE_IMPORT_TIMEOUT):
        check = await anyio.run_process(
            [command[0], "--input-type=module", "--eval", _CHECK_WINDOW_MODULE, "--", command[2]],
            cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW, check=False,
        )
    # A plain zero exit could have happened before the capability was checked.
    return check.returncode == _WINDOW_MODULE_READY_EXIT


async def _clean_exit(session: _StdioSession) -> bool:
    # A successful exit alone does not rule out unsolicited output. Retirement
    # drains any remaining bytes, so check for clean EOF before retiring.
    proc = session.proc
    if proc is None or proc.returncode is not None or session.pending:
        return False
    with anyio.fail_after(_PING_TIMEOUT):
        await proc.stdin.aclose()
        try:
            await proc.stdout.receive(1)
        except anyio.EndOfStream:
            return await proc.wait() == 0
        return False


def _advertises_guarded_capture(result: dict) -> bool:
    tools = result.get("tools")
    if not isinstance(tools, list):
        return False
    capture = [tool for tool in tools if isinstance(tool, dict) and tool.get("name") == "screenshot"]
    if len(capture) != 1:
        return False
    schema = capture[0].get("inputSchema")
    if not isinstance(schema, dict) or schema.get("type") != "object":
        return False
    properties = schema.get("properties")
    detail = properties.get("detail") if isinstance(properties, dict) else None
    if not isinstance(detail, dict) or detail.get("type") != "string":
        return False
    modes = detail.get("enum")
    return isinstance(modes, list) and "image" in modes and "ocr" in modes


async def _guarded_child_ready(client: DesktopClient) -> bool:
    # A fresh guarded process must advertise both capture modes. A ping only
    # tests the protocol loop; listing tools does not capture any UI.
    child = await client._session(False, disposable=True)
    try:
        if not _running(child):
            return False
        await _ping(child)
        result = await _list_tools(child)
        return _advertises_guarded_capture(result) and await _clean_exit(child)
    finally:
        await client._retire(child)


async def _desktop_ready(gate: BlindGate, client: DesktopClient, redaction_ready: Callable[[], bool]) -> bool:
    try:
        with anyio.fail_after(40):
            async with gate.serialized():
                if (gate.active or gate.desktop_uncertain or gate.status()["active"] is not False
                        or redaction_ready() is not True):
                    return False
                try:
                    desktop = await client._session(False, disposable=False)
                    if not _running(desktop):
                        return False
                    await _ping_desktop(client, desktop)

                    if not await _native_window_module_ready():
                        return False

                    cached_native = client._sessions.get(True)
                    if cached_native is not None:
                        if not _running(cached_native):
                            return False
                        await client._retire(client._sessions.pop(True))
                    native = await client._session(True, disposable=True)
                    try:
                        if not _running(desktop) or not await _clean_exit(native):
                            return False
                    finally:
                        await client._retire(native)
                    # A running desktop may have stopped replying during the native probe.
                    await _ping_desktop(client, desktop)
                    if not await _guarded_child_ready(client) or not _running(desktop):
                        return False
                    await _ping_desktop(client, desktop)
                    await _check_cached_catalog(client, desktop)
                    return _running(desktop)
                except DispatchUncertain:
                    gate.desktop_uncertain = True
                    return False
    except Exception:
        return False


async def probe_response(path: str, method: str, gate: BlindGate, client: DesktopClient,
                         redaction_ready: Callable[[], bool]) -> JSONResponse:
    headers = {"Cache-Control": "no-store"}
    if method != "GET":
        return JSONResponse({"error": "Method not allowed."}, status_code=405,
                            headers={**headers, "Allow": "GET"})
    if path == "/healthz":
        return JSONResponse({"ok": True}, headers=headers)
    ready = await _desktop_ready(gate, client, redaction_ready)
    return JSONResponse({"ready": ready}, status_code=200 if ready else 503, headers=headers)
