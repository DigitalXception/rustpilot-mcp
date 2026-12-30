"""The public FastMCP surface. Only this process dispatches to desktop-touch."""

import argparse
import base64
import json
import logging
import os
import re
import secrets
import sys
import warnings
from typing import Any

if __name__ == "__main__":
    logging.disable(sys.maxsize)

import anyio

# Authlib resets its own warning filter during import. Capture dependency
# warnings so a denied second CLI process produces only the refusal line.
with warnings.catch_warnings(record=True):
    from fastmcp import FastMCP
    from fastmcp.tools.tool import ToolResult

from mcp import types
from mcp.shared.version import SUPPORTED_PROTOCOL_VERSIONS
from pydantic import ValidationError
from starlette.middleware import Middleware
from starlette.responses import JSONResponse

from .blind_gate import (BLIND_MODE_ACTIVE, AlreadyRunning, ResultScrubber, ShutdownCleanupFailed,
                         UnsafeOutput, gate, own_windows_session)
from .png import MAX_PNG_BYTES, canonical_png, valid_dimensions
from .upstream import (NATIVE_TOOL, DesktopClient, DesktopReply, DispatchUncertain, UpstreamError,
                       reserve_legacy_endpoint)
from .vault import (ClipboardCleanupPending, EnvRecoveryIncomplete, EnvWriteRolledBack, Vault,
                    clipboard_cleanup_pending)
from .vault import clear_clipboard as _clear_clipboard

INSTRUCTIONS = (
    "Prefer terminal for commands, batch for predictable actions, and HWND-scoped text observation for UI. "
    "Never take screenshots or read UI text while handling secrets. Never put plaintext secrets in tool arguments, "
    "chat, or commands. Call blind_mode_enter BEFORE clicking Create or Reveal API keys; while blind, all desktop "
    "tools are locked, so have the user perform the sensitive UI steps and copy the value for vault capture. "
    "Ask the user to say 'Yes, I approve' before any file/folder deletion, elevation/admin/UAC, purchase, "
    "API-key creation/deletion, or Windows settings change. No action on denial or ambiguity. "
    "Call blind_mode_exit only after the sensitive UI is closed or navigated away from."
)

with warnings.catch_warnings():
    warnings.simplefilter("ignore", DeprecationWarning)
    mcp = FastMCP("rustpilot-mcp", instructions=INSTRUCTIONS, auth=None, mask_error_details=True,
                  include_fastmcp_meta=False, json_response=True, debug=False)
upstream = DesktopClient()
vault: Vault | None = None
_TOOLS = {}
_DESKTOP = frozenset({"desktop_observe", "desktop_screenshot", "desktop_batch", "desktop_action",
                      "desktop_terminal", "desktop_windows"})
_HTTP_PORT = 23848
_ERROR_TEXT = "The operation failed without releasing diagnostic data."
_UNCERTAIN_TEXT = "Desktop completion is unknown. Stop the aggregator and its owned desktop children before restarting."


class _Rejected(Exception):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message


class _Reply(ToolResult):
    def __init__(self, content: list[types.ContentBlock], structured: dict | None, *, error: bool = False):
        super().__init__(content=content, structured_content=structured)
        self.error = error


def _tool(*, read: bool, destructive: bool, repeat: bool, open_world: bool):
    def register(fn):
        tool = mcp.tool(fn, output_schema=None, annotations=types.ToolAnnotations(
            readOnlyHint=read, destructiveHint=destructive,
            idempotentHint=repeat, openWorldHint=open_world,
        ))
        _TOOLS[tool.name] = tool
        return tool
    return register


def _get_vault() -> Vault:
    global vault
    if vault is None:
        vault = Vault()
    return vault


def _scrubber(*, desktop: bool = False) -> ResultScrubber:
    return ResultScrubber(_get_vault().redact_text, desktop_output=desktop)


def _object_result(data: dict, *, error: bool = False) -> _Reply:
    # Fixed errors remain available even when the vault is unreadable. Success
    # results are verified as a whole at the wire handler before release.
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return _Reply([types.TextContent(type="text", text=text)], data, error=error)


def _state_result(*, with_status_details: bool = False) -> _Reply:
    data = gate.status()
    if with_status_details:
        data.update(upstream_dispatch_count=upstream.dispatch_count,
                    clipboard_cleanup_pending=clipboard_cleanup_pending())
    if data["reason"] is not None:
        try:
            data["reason"], _ = _scrubber().encode(data["reason"])
        except Exception:
            data["reason"] = None  # Fail closed without hiding the gate state.
    return _object_result(data)


def _vault_result(data: dict, *, capture: bool = False, listing: bool = False) -> _Reply:
    if data.get("ok") is not True:
        raise _Rejected("VAULT_ERROR", "Vault operation failed.")
    scrub = _scrubber()
    scrub.check()

    def entry(row: dict) -> dict:
        result = {}
        for key in ("name", "service", "length", "last4", "created_at", "updated_at"):
            value = row.get(key)
            if isinstance(value, str):
                result[key], _ = scrub.encode(value)
            elif key == "length" and type(value) is int:
                result[key] = value  # Approved metadata, not arbitrary upstream numbers.
        return result

    clean = {"ok": True}
    if capture:
        clean.update(entry(data))
    elif listing:
        clean["entries"] = [entry(row) for row in data["entries"]]
    return _object_result(clean)


def _error_result(code: str, message: str) -> types.CallToolResult:
    # These codes/messages are constants, never exception text or echoes. The
    # fixed denial remains available even if the local vault cannot be read.
    reply = _object_result({"ok": False, "code": code, "message": message}, error=True)
    return types.CallToolResult(content=reply.content, structuredContent=reply.structured_content, isError=True)


def _invalid() -> _Rejected:
    return _Rejected("INVALID_ARGUMENTS", "Invalid tool arguments. Check the supported actions and parameter names.")


def _quarantined() -> _Rejected:
    return _Rejected("DESKTOP_STATE_UNCERTAIN", _UNCERTAIN_TEXT)


def _png(block: dict, capture: dict, hwnd: str) -> types.ImageContent:
    # Metadata must bind this one inline image to the exact scoped request.
    window = capture.get("window")
    b64 = block.get("data")
    width, height = capture.get("width"), capture.get("height")
    invalid = "Desktop capture could not be verified."
    if (not isinstance(window, dict) or window.get("hwnd") != hwnd
            or capture.get("captureSource") not in ("wgc", "printwindow")
            or capture.get("mimeType") != "image/png" or block.get("mimeType") != "image/png"
            or not valid_dimensions(width, height)
            or not isinstance(b64, str) or len(b64) > 4 * ((MAX_PNG_BYTES + 2) // 3)):
        raise UnsafeOutput(invalid)
    try:
        raw = base64.b64decode(b64, validate=True)
        png = canonical_png(raw, width, height)
    except ValueError:
        raise UnsafeOutput(invalid) from None
    return types.ImageContent(type="image", mimeType="image/png", data=base64.b64encode(png).decode("ascii"))


def _window_listing(data: Any) -> dict:
    if not isinstance(data, dict) or not isinstance(data.get("visibleWindows"), list):
        raise _Rejected("UPSTREAM_OUTPUT_BLOCKED", "Desktop service did not return a window listing.")

    def row(value: dict) -> dict:
        return {key: value[key] for key in ("hwnd", "title", "processName") if key in value}

    clean = {"visibleWindows": [row(value) for value in data["visibleWindows"] if isinstance(value, dict)]}
    if isinstance(data.get("focusedWindow"), dict):
        clean["focusedWindow"] = row(data["focusedWindow"])
    return clean


def _upstream_failed(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    if value.get("ok") is False or value.get("isError") is True:
        return True
    rows = value.get("results")
    return isinstance(rows, list) and any(_upstream_failed(row) for row in rows)


def _upstream_result(reply: DesktopReply, *, image_hwnd: str | None, windows_only: bool = False) -> _Reply:
    raw = reply.result
    if raw.get("isError") is True:
        raise _Rejected("UPSTREAM_ERROR", "Desktop service reported an operation failure.")
    scrub = _scrubber(desktop=True)
    scrub.check()
    structured = None
    sources = []
    if reply.structured_source is not None:
        structured = scrub.parse_text(reply.structured_source, json_only=True)
        sources.append(structured)
    for block in raw["content"]:
        if block["type"] == "text":
            sources.append(scrub.parse_text(block["text"]))
    if any(_upstream_failed(value) for value in sources):
        raise _Rejected("UPSTREAM_ERROR", "Desktop service reported an operation failure.")

    if image_hwnd is not None:
        captures = [value for value in sources if isinstance(value, dict) and "capture" in value]
        blocks = [part for part in raw["content"] if part["type"] == "image"]
        if (len(captures) != 1 or len(blocks) != 1 or not isinstance(capture := captures[0]["capture"], dict)
                or any(isinstance(item, dict) and isinstance(item.get("hints"), dict)
                       and item["hints"].get("captureBlocked") for item in sources)):
            raise UnsafeOutput("Desktop capture could not be verified.")
        image = _png(blocks[0], capture, image_hwnd)
        window = {"hwnd": image_hwnd}
        if isinstance(title := capture["window"].get("title"), str):
            window["title"], _ = scrub.encode(title)
        metadata = {"capture": {"window": window, "width": capture["width"], "height": capture["height"],
                                "mimeType": "image/png", "captureSource": capture["captureSource"]}}
        text = scrub.render(metadata)
        return _Reply([types.TextContent(type="text", text=text), image], None)

    def safe(value: Any) -> tuple[Any, str]:
        if windows_only:
            value = _window_listing(value)
        if isinstance(value, str):
            value = {"text": value}
        return scrub.encode(value)

    content: list[types.ContentBlock] = []
    if structured is not None:
        structured, text = safe(structured)
        if structured is not None:
            content.append(types.TextContent(type="text", text=text))
    for value in sources[1 if reply.structured_source is not None else 0:]:
        if windows_only and (not isinstance(value, dict) or "visibleWindows" not in value):
            continue
        clean, text = safe(value)
        if clean is not None and (not isinstance(clean, (dict, list)) or clean):
            if all(item.text != text for item in content):
                content.append(types.TextContent(type="text", text=text))
    if not content:
        raise UnsafeOutput("Desktop service did not return safe output.")
    return _Reply(content, structured)


async def _desktop(tool: str, params: dict, *, allow_image: bool = False, windows_only: bool = False) -> _Reply:
    # All desktop routes also preflight before argument validation at the MCP boundary.
    if gate.active:
        raise _Rejected("BLIND_MODE_ACTIVE", BLIND_MODE_ACTIVE)
    if gate.desktop_uncertain:
        raise _quarantined()
    _scrubber().check()  # Refuse dispatch if the vault cannot scrub its result.
    try:
        with anyio.CancelScope(shield=True):
            raw = await upstream.call(tool, params)
    except DispatchUncertain:
        gate.desktop_uncertain = True
        raise _quarantined() from None
    except anyio.get_cancelled_exc_class():
        gate.desktop_uncertain = True
        raise
    except UpstreamError:
        raise _Rejected("UPSTREAM_ERROR", "Desktop service could not complete the request.") from None
    if tool == NATIVE_TOOL:
        structured = raw.result.get("structuredContent")
        if (not isinstance(structured, dict) or not isinstance(proof := structured.get("provenance"), dict)
                or proof.get("engine") != "rust-uia" or proof.get("fresh") is not True
                or not isinstance(window := structured.get("window"), dict) or window.get("hwnd") != params["hwnd"]
                or not isinstance(structured.get("elements"), list) or not structured["elements"]
                or raw.result["content"]):
            raise _Rejected("UPSTREAM_ERROR", "Native UIA read could not be verified.")
    return _upstream_result(raw, image_hwnd=params["hwnd"] if allow_image and not gate.active else None,
                            windows_only=windows_only)


def _hwnd(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,20}", value) or not 0 < int(value) < 2**64:
        raise _invalid()
    return value


def _native_params(hwnd: Any) -> dict:
    return {"hwnd": str(int(_hwnd(hwnd)))}


def _string(value: Any, limit: int) -> str:
    if not isinstance(value, str) or len(value) > limit or "\0" in value or not value.strip():
        raise _invalid()
    return value


def _shape(params: dict, allowed: str) -> None:
    if not isinstance(params, dict) or not params.keys() <= set(allowed.split()):
        raise _invalid()


def _target(params: dict) -> dict:
    result = {}
    if "hwnd" in params:
        result["hwnd"] = _hwnd(params["hwnd"])
    if "windowTitle" in params:
        result["windowTitle"] = _string(params["windowTitle"], 200)
    if not result:
        raise _invalid()
    return result


def _integer(value: Any, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise _invalid()
    return value


def _focus(params: dict) -> dict:
    _shape(params, "hwnd title")
    result = _target({"windowTitle" if key == "title" else key: value for key, value in params.items()})
    if "windowTitle" in result:
        result["title"] = result.pop("windowTitle")
    return result


def _keyboard(params: dict) -> dict:
    _shape(params, "action hwnd windowTitle text keys method use_clipboard forceKeystrokes abortOnFocusLoss replaceAll")
    result = _target(params)
    action = params.get("action")
    if action not in ("type", "press") or params.get("method", "foreground") not in ("foreground", "background", "auto"):
        raise _invalid()
    result.update(action=action, method=params.get("method", "foreground"), abortOnFocusLoss=True)
    if (params.get("use_clipboard", False) is not False or params.get("forceKeystrokes", True) is not True
            or params.get("abortOnFocusLoss", True) is not True):
        raise _invalid()
    if action == "type" and "keys" not in params:
        result.update(text=_string(params.get("text"), 10_000), use_clipboard=False, forceKeystrokes=True)
        if "replaceAll" in params:
            if type(params["replaceAll"]) is not bool:
                raise _invalid()
            result["replaceAll"] = params["replaceAll"]
    elif action == "press" and "text" not in params and "replaceAll" not in params:
        keys = _string(params.get("keys"), 80)
        # No general-purpose clipboard keyboard aliases; use the named vault tools.
        *modifiers, key = re.sub(r"\s+", "", keys.casefold()).split("+")
        mods = set(modifiers)
        if ((mods & {"ctrl", "control", "lctrl", "rctrl"} and key in {"c", "v", "x", "insert"})
                or (mods & {"shift", "lshift", "rshift"} and key in {"insert", "delete"})
                or (mods & {"win", "windows", "lwin", "rwin", "meta"} and key == "v")):
            raise _invalid()
        result["keys"] = keys
    else:
        raise _invalid()
    return result


def _click(params: dict) -> dict:
    _shape(params, "hwnd windowTitle name automationId controlType")
    result = _target(params)
    if not any(key in params for key in ("name", "automationId")):
        raise _invalid()
    result.setdefault("windowTitle", "@active")  # Upstream schema requires this; HWND takes precedence.
    for key in ("name", "automationId", "controlType"):
        if key in params:
            result[key] = _string(params[key], 200)
    return result


def _scroll(params: dict) -> dict:
    _shape(params, "action hwnd windowTitle name direction")
    if params.get("action", "to_element") != "to_element" or params.get("direction", "into-view") != "into-view":
        raise _invalid()
    return {**_target(params), "action": "to_element", "direction": "into-view",
            "name": _string(params.get("name"), 200)}


def _dock(params: dict) -> dict:
    _shape(params, "action title corner width height")
    action = params.get("action")
    if action not in ("pin", "unpin", "dock"):
        raise _invalid()
    result = {"action": action, "title": _string(params.get("title"), 200)}
    if action == "dock":
        corner = params.get("corner", "bottom-right")
        if corner not in ("top-left", "top-right", "bottom-left", "bottom-right"):
            raise _invalid()
        result.update(corner=corner, width=_integer(params.get("width", 480), 1, 8192),
                      height=_integer(params.get("height", 360), 1, 8192))
    elif params.keys() & {"corner", "width", "height"}:
        raise _invalid()
    return result


def _text_shot(params: dict) -> dict:
    _shape(params, "hwnd detail ocrFallback")
    if params.get("detail", "text") != "text" or params.get("ocrFallback", "never") != "never":
        raise _invalid()
    return {"hwnd": _hwnd(params.get("hwnd")), "detail": "text", "ocrFallback": "never"}


def _empty(params: dict) -> dict:
    _shape(params, "")
    return {}


def _sleep(params: dict) -> dict:
    _shape(params, "ms")
    return {"ms": _integer(params.get("ms"), 0, 10_000)}


_MACRO = {"focus_window": _focus, "keyboard": _keyboard, "click_element": _click,
          "scroll": _scroll, "screenshot": _text_shot, "desktop_state": _empty,
          "window_dock": _dock, "sleep": _sleep}


@_tool(read=True, destructive=False, repeat=True, open_world=True)
async def desktop_observe(hwnd: str, mode: str = "text") -> _Reply:
    """Observe one decimal HWND. Text requires a fresh Rust UIA read; no cache or fallback. Explicit alternatives: ocr, image."""
    if mode == "text":
        return await _desktop(NATIVE_TOOL, _native_params(hwnd))
    if mode == "ocr":
        return await _desktop("screenshot", {"hwnd": _hwnd(hwnd), "detail": "ocr", "ocrFallback": "never"})
    if mode == "image":
        return await _screenshot(hwnd)
    raise _invalid()


async def _screenshot(hwnd: str) -> _Reply:
    return await _desktop("screenshot", {"hwnd": _hwnd(hwnd), "detail": "image", "mode": "background",
                                         "confirmImage": True}, allow_image=True)


@_tool(read=True, destructive=False, repeat=True, open_world=True)
async def desktop_screenshot(hwnd: str = "") -> _Reply:
    """Explicitly request inline PNG of one decimal HWND. Never use for sensitive UI; provide hwnd."""
    return await _screenshot(hwnd)


@_tool(read=False, destructive=True, repeat=False, open_world=True)
async def desktop_batch(steps: list[dict]) -> _Reply:
    """Run 1–50 ordered stop-on-error steps: focus_window, keyboard, click_element, scroll, screenshot (fresh Rust UIA text only), desktop_state, window_dock, sleep. No nesting."""
    if not 1 <= len(steps) <= 50:
        raise _invalid()
    validated = []
    sleep_ms = 0
    for step in steps:
        if step.keys() != {"tool", "params"} or not isinstance(step["tool"], str) or step["tool"] not in _MACRO:
            raise _invalid()
        tool = step["tool"]
        params = _MACRO[tool](step["params"])
        if tool == "sleep":
            sleep_ms += params["ms"]
            if sleep_ms > 10_000:
                raise _invalid()
        validated.append({"tool": tool, "params": params})
    if not any(step["tool"] == "screenshot" for step in validated):
        return await _desktop("run_macro", {"steps": validated, "stop_on_error": True})

    # A mixed batch cannot forward the text steps into upstream's cached,
    # fallback-enabled screenshot macro. Keep the same serialized gate over
    # the entire batch and stop on the first failed step, without replay.
    rows = []
    size = 0
    for i, step in enumerate(validated):
        tool, params = step["tool"], step["params"]
        if tool == "sleep":
            await anyio.sleep(params["ms"] / 1000)
            data = None
        else:
            if tool == "screenshot":
                reply = await _desktop(NATIVE_TOOL, _native_params(params["hwnd"]))
            else:
                reply = await _desktop(tool, params)
            data = reply.structured_content
            if data is None:
                data = [json.loads(part.text) for part in reply.content]
        row = {"step": i, "tool": tool, "ok": True, "result": data}
        size += len(json.dumps(row, ensure_ascii=True))
        if size > 16 * 1024 * 1024:
            raise UnsafeOutput("Batch result exceeded the output limit.")
        rows.append(row)
    return _object_result({"steps_total": len(rows), "steps_completed": len(rows), "results": rows})


async def _windows(params: dict) -> _Reply:
    _shape(params, "action hwnd title corner width height")
    action = params.get("action", "list")
    rest = {key: value for key, value in params.items() if key != "action"}
    if action == "list":
        return await _desktop("desktop_state", _empty(rest), windows_only=True)
    if action == "focus":
        return await _desktop("focus_window", _focus(rest))
    return await _desktop("window_dock", _dock(params))


@_tool(read=False, destructive=True, repeat=False, open_world=True)
async def desktop_action(action: str, params: dict) -> _Reply:
    """Target a window by hwnd/windowTitle: click (name/automationId), type (text), hotkey (keys), scroll (UIA name), or window (desktop_windows parameters)."""
    if action == "click":
        return await _desktop("click_element", _click(params))
    if action in ("type", "hotkey"):
        if "action" in params:
            raise _invalid()
        return await _desktop("keyboard", _keyboard({**params, "action": "type" if action == "type" else "press"}))
    if action == "scroll":
        return await _desktop("scroll", _scroll(params))
    if action == "window":
        return await _windows(params)
    raise _invalid()


@_tool(read=False, destructive=True, repeat=False, open_world=True)
async def desktop_terminal(command: str, pane_id: str, pattern: str = "RUSTPILOT_DONE") -> _Reply:
    """Run in a classic console (decimal HWND) with background keys and upstream UIA output (may use PowerShell; no OCR output). Emit the completion pattern without its literal appearance in the echoed command."""
    pane = _hwnd(pane_id)
    command = _string(command, 10_000)
    pattern = _string(pattern, 512)
    return await _desktop("terminal", {"action": "run", "paneId": pane, "input": command,
                                       "sendOptions": {"method": "background", "preferClipboard": False},
                                       "readOptions": {"source": "uia"}, "until": {"mode": "pattern", "pattern": pattern},
                                       "timeoutMs": 30_000})


@_tool(read=False, destructive=False, repeat=False, open_world=True)
async def desktop_windows(action: str = "list", hwnd: str = "", title: str = "", corner: str = "",
                          width: int = 0, height: int = 0) -> _Reply:
    """List top-level windows, focus by hwnd/title, or pin/unpin/dock by title. Dock optionally sets corner, width and height."""
    params = {"action": action, **{key: value for key, value in {
        "hwnd": hwnd, "title": title, "corner": corner, "width": width, "height": height,
    }.items() if value}}
    return await _windows(params)


@_tool(read=False, destructive=False, repeat=True, open_world=False)
async def blind_mode_enter(reason: str) -> _Reply:
    """Lock all desktop tools before sensitive UI is opened. Give a non-secret reason."""
    if gate.desktop_uncertain:
        raise _quarantined()
    gate.enter(_string(reason, 500))
    return _state_result()


def _clear_before_unlock() -> None:
    if _clear_clipboard() is False or clipboard_cleanup_pending():
        raise ClipboardCleanupPending()


@_tool(read=False, destructive=True, repeat=False, open_world=False)
async def blind_mode_exit(clear_clipboard: bool = True) -> _Reply:
    """Unlock after sensitive UI closes. A failed or unresolved clipboard cleanup keeps the lock."""
    if not clear_clipboard and clipboard_cleanup_pending():
        raise ClipboardCleanupPending()
    gate.exit(_clear_before_unlock if clear_clipboard else None)
    return _state_result()


@_tool(read=True, destructive=False, repeat=True, open_world=False)
async def blind_mode_status() -> _Reply:
    """Report blind state, upstream dispatch count, and unresolved clipboard cleanup."""
    return _state_result(with_status_details=True)


@_tool(read=False, destructive=True, repeat=False, open_world=False)
async def vault_capture_from_clipboard(name: str, service: str = "", clear_clipboard: bool = True) -> _Reply:
    """Capture a user-copied secret into the local vault; normally clear the clipboard. Return metadata only."""
    return _vault_result(_get_vault().vault_capture_from_clipboard(name, service, clear_clipboard), capture=True)


@_tool(read=True, destructive=False, repeat=True, open_world=False)
async def vault_list() -> _Reply:
    """List vault entry metadata without plaintext values."""
    return _vault_result(_get_vault().vault_list(), listing=True)


@_tool(read=False, destructive=True, repeat=False, open_world=False)
async def vault_copy_to_clipboard(name: str, auto_clear_seconds: int = 30) -> _Reply:
    """Copy a named secret to the local clipboard and schedule its cleanup. Never return the value."""
    return _vault_result(_get_vault().vault_copy_to_clipboard(name, auto_clear_seconds))


@_tool(read=False, destructive=True, repeat=False, open_world=True)
async def vault_paste_into_focused(name: str, press_enter: bool = False) -> _Reply:
    """Paste a named secret into the already-focused application. Optionally press Enter; never read back."""
    return _vault_result(_get_vault().vault_paste_into_focused(name, press_enter))


@_tool(read=False, destructive=True, repeat=True, open_world=False)
async def vault_write_env(name: str, env_path: str, var_name: str) -> _Reply:
    """Write a named secret to an allowed local env file/variable without returning the value."""
    return _vault_result(_get_vault().vault_write_env(name, env_path, var_name))


@_tool(read=False, destructive=True, repeat=True, open_world=False)
async def vault_delete(name: str) -> _Reply:
    """Delete a local vault entry by name. Requires explicit approval."""
    return _vault_result(_get_vault().vault_delete(name))


async def _call_tool(request: types.CallToolRequest) -> types.ServerResult:
    async with gate.serialized():
        name = request.params.name
        try:
            if gate.active and (name in _DESKTOP or name not in _TOOLS):
                raise _Rejected("BLIND_MODE_ACTIVE", BLIND_MODE_ACTIVE)
            tool = _TOOLS.get(name)
            if tool is None:
                raise _Rejected("UNKNOWN_TOOL", "Unknown tool.")
            reply = await tool.run(request.params.arguments or {})
            result = types.CallToolResult(content=reply.content, structuredContent=reply.structured_content,
                                          isError=reply.error)
            # Verify both emitted JSON spellings, including the exact escaped
            # text-block representation and structured form. If a secret
            # spans syntax, drop the result instead of editing the envelope.
            state_only = name in {"blind_mode_enter", "blind_mode_exit", "blind_mode_status"}
            if not state_only or result.structuredContent["reason"] is not None:
                try:
                    scrub = _scrubber()
                    scrub.verify(result.model_dump_json(exclude_none=True, by_alias=True))
                    scrub.verify(json.dumps(result.model_dump(mode="json", exclude_none=True, by_alias=True), ensure_ascii=True))
                except UnsafeOutput:
                    if not state_only:
                        raise
                    # Never hide the actual lock state or audit counter when
                    # a user-supplied reason cannot safely be published.
                    reply = _object_result({**result.structuredContent, "reason": None})
                    result = types.CallToolResult(content=reply.content, structuredContent=reply.structured_content,
                                                  isError=False)
        except EnvRecoveryIncomplete:
            result = _error_result("ENV_RECOVERY_INCOMPLETE",
                                   "Env export failed and destination recovery could not be verified.")
        except EnvWriteRolledBack:
            result = _error_result("ENV_WRITE_ROLLED_BACK", "Env export failed; the destination changes were rolled back.")
        except ClipboardCleanupPending:
            result = _error_result("CLIPBOARD_CLEANUP_PENDING", "Resolve the unverified clipboard cleanup before continuing.")
        except UnsafeOutput:
            result = _error_result("OUTPUT_BLOCKED", "Result withheld by the privacy filter.")
        except _Rejected as exc:
            result = _error_result(exc.code, exc.message)
        except ValidationError:
            result = _error_result("INVALID_ARGUMENTS", "Invalid tool arguments. Check the tool schema.")
        except Exception:
            result = _error_result("OPERATION_FAILED", _ERROR_TEXT)
        return types.ServerResult(result)


# FastMCP 2.12.3's stock bridge logs the name/arguments and exceptions from
# validation/dispatch. Its SDK handler may also serialize validation details.
# Keep FastMCP's registration/discovery/transports but take over the one wire
# handler that can execute operations or emit dynamic results.
mcp._mcp_server.request_handlers[types.CallToolRequest] = _call_tool
for _request in (types.ReadResourceRequest, types.GetPromptRequest):
    mcp._mcp_server.request_handlers.pop(_request, None)


class _LoopbackHTTP:
    """Reject rebinding, redirects and malformed input before the SDK can echo it."""

    def __init__(self, app, bearer: bytes):
        self.app = app
        self.authorization = b"Bearer " + bearer

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = scope.get("headers", ())
        hosts = [value for key, value in headers if key == b"host"]
        origins = [value for key, value in headers if key == b"origin"]
        versions = [value for key, value in headers if key == b"mcp-protocol-version"]
        if scope["path"] != "/mcp":
            await JSONResponse({"error": "Not found."}, status_code=404)(scope, receive, send)
            return
        peer = scope.get("client")
        unsafe_headers = any(key in {b"forwarded", b"via"} or key.startswith((b"x-forwarded-", b"sec-fetch-"))
                             for key, _ in headers)
        if (not peer or peer[0] != "127.0.0.1" or hosts != [f"127.0.0.1:{_HTTP_PORT}".encode()]
                or origins or unsafe_headers):
            await JSONResponse({"error": "Direct loopback client required."}, status_code=403)(scope, receive, send)
            return
        auth = [value for key, value in headers if key == b"authorization"]
        if len(auth) != 1 or not secrets.compare_digest(auth[0], self.authorization):
            await JSONResponse({"error": "Unauthorized."}, status_code=401,
                               headers={"WWW-Authenticate": "Bearer"})(scope, receive, send)
            return
        if len(versions) > 1 or versions and versions[0].decode("latin-1") not in SUPPORTED_PROTOCOL_VERSIONS:
            await JSONResponse({"error": "Unsupported protocol version."}, status_code=400)(scope, receive, send)
            return
        if scope["method"] == "POST":
            body = bytearray()
            while True:
                message = await receive()
                if message["type"] != "http.request":
                    return
                body.extend(message.get("body", b""))
                if len(body) > 1024 * 1024:
                    await JSONResponse({"error": "Request too large."}, status_code=413)(scope, receive, send)
                    return
                if not message.get("more_body"):
                    break
            try:
                types.JSONRPCMessage.model_validate_json(body)
            except (ValidationError, ValueError):
                error = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid request."}}
                await JSONResponse(error, status_code=400)(scope, receive, send)
                return
            original_receive = receive

            async def replay():
                nonlocal body
                if body is not None:
                    data, body = bytes(body), None
                    return {"type": "http.request", "body": data, "more_body": False}
                return await original_receive()

            receive = replay
        await self.app(scope, receive, send)


async def _run(http: bool, bearer: bytes | None) -> None:
    try:
        if http:
            await mcp.run_async(transport="streamable-http", host="127.0.0.1", port=_HTTP_PORT, path="/mcp",
                                show_banner=False, middleware=[Middleware(_LoopbackHTTP, bearer=bearer)],
                                uvicorn_config={"proxy_headers": False, "access_log": False, "log_config": None,
                                                "timeout_graceful_shutdown": 60})
        else:
            await mcp.run_async(transport="stdio", show_banner=False)
    finally:
        await upstream.aclose()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--http", action="store_true", help="authenticated MCP on http://127.0.0.1:23848/mcp")
    args = parser.parse_args()
    bearer = None
    if args.http:
        value = os.environ.pop("RUSTPILOT_MCP_HTTP_BEARER", "")
        if not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", value):
            raise SystemExit("RUSTPILOT_HTTP_AUTH_REQUIRED")
        bearer = value.encode("ascii")
    # Some SDK transport validation paths log raw requests to the root logger.
    # Do not emit dependency logs, including those triggered by invalid input.
    logging.disable(sys.maxsize)
    try:
        with own_windows_session(), reserve_legacy_endpoint():
            from .vault import cleanup_clipboard_on_shutdown

            try:
                anyio.run(_run, args.http, bearer)
            finally:
                try:
                    clean = cleanup_clipboard_on_shutdown()
                except Exception:
                    clean = False
                if not clean:
                    raise ShutdownCleanupFailed() from None
    except ShutdownCleanupFailed:
        raise SystemExit("RUSTPILOT_SHUTDOWN_FAILED") from None
    except UpstreamError:
        raise SystemExit("RUSTPILOT_RETIRED_ENDPOINT_CONFLICT") from None
    except AlreadyRunning:
        print("RUSTPILOT_ALREADY_RUNNING", file=sys.stderr)
        raise SystemExit(2) from None
    except Exception:
        raise SystemExit("rustpilot-mcp could not start or continue.") from None


if __name__ == "__main__":
    main()
