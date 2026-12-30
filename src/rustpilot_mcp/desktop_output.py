"""Project reviewed 2.4.6 and native-reader replies before scalar redaction.

No untrusted keys, free-form diagnostics, action arguments, or raw macro text
are part of these contracts. New tools and unexpected types fail closed.
"""

import re
from typing import Any

from .blind_gate import ResultScrubber, UnsafeOutput
from .upstream import NATIVE_TOOL, NATIVE_WINDOWS


def require(condition: bool) -> None:
    if not condition:
        raise UnsafeOutput("Invalid desktop output.")


def _strings(row: Any, *fields: str) -> dict:
    require(isinstance(row, dict) and all(isinstance(row.get(k), str) for k in fields))
    return {k: row[k] for k in fields}


def _window(row: Any) -> dict:
    result = _strings(row, "hwnd", "title")
    hwnd = result["hwnd"]
    require(re.fullmatch(r"[1-9][0-9]{0,19}", hwnd) is not None and int(hwnd) < 2**64)
    if "processName" in row:
        result.update(_strings(row, "processName"))
    return result


def _windows(value: dict, *, listing: bool) -> dict:
    visible = value.get("visibleWindows")
    if listing:
        require(isinstance(visible, list))
        visible = [_window(row) for row in visible]
    else:
        # The legacy macro's desktop_state returns a count, along with
        # focused control values and unrelated UI state that must not escape.
        require(type(visible) is int and visible >= 0)
    result = {"visibleWindows": visible}
    if value.get("focusedWindow") is not None:
        result["focusedWindow"] = _window(value["focusedWindow"])
    return result


def _native(value: dict, hwnd: str) -> dict:
    proof, elements = value.get("provenance"), value.get("elements")
    window = _strings(value.get("window"), "hwnd", "title")
    require(window["hwnd"] == hwnd and isinstance(proof, dict) and proof.get("engine") == "rust-uia"
            and proof.get("fresh") is True and isinstance(elements, list) and 1 <= len(elements) <= 120)
    return {"window": window, "provenance": {"engine": "rust-uia", "fresh": True},
            "elements": [_strings(row, "name", "controlType", "automationId") for row in elements]}


def _terminal(value: dict, pane: str) -> dict:
    result = _strings(value, "hwnd", "output", "outputIntegrity")
    completion = value.get("completion")
    require(value.get("ok") is True and result["hwnd"] == pane and isinstance(completion, dict)
            and completion.get("reason") in ("pattern_matched", "timeout", "window_closed", "quiet", "exited")
            and result["outputIntegrity"] in ("ok", "baseline_lost"))
    status = {"reason": completion["reason"]}
    if "elapsedMs" in completion:
        require(type(completion["elapsedMs"]) is int and completion["elapsedMs"] >= 0)
        status["elapsedMs"] = completion["elapsedMs"]
    return {"ok": True, **result, "completion": status}


def _point(value: Any) -> dict:
    require(isinstance(value, dict) and all(type(value.get(k)) is int for k in ("x", "y")))
    return {"x": value["x"], "y": value["y"]}


def _ocr(value: dict) -> dict:
    words = value.get("words")
    require(isinstance(words, list) and type(value.get("wordCount")) is int and value["wordCount"] == len(words))
    return {**_strings(value, "windowTitle"), "origin": _point(value.get("origin")), "wordCount": len(words),
            "words": [{**_strings(row, "text"), "clickAt": _point(row.get("clickAt"))} for row in words]}


def _action(tool: str, value: dict) -> dict:
    require(tool in {"keyboard", "click_element", "focus_window", "window_dock", "scroll"}
            and value.get("ok") is True)
    result = {"ok": True}
    if tool == "scroll" and "scrolled" in value:
        require(type(value["scrolled"]) is bool)
        result["scrolled"] = value["scrolled"]
    return result


def _macro(value: dict, steps: list, scrub: ResultScrubber) -> dict:
    rows = value.get("results")
    require(isinstance(rows, list) and len(rows) == len(steps)
            and all(type(value.get(k)) is int and value[k] == len(steps) for k in ("steps_total", "steps_completed")))
    results = []
    for i, (row, step) in enumerate(zip(rows, steps)):
        tool = step["tool"]
        require(isinstance(row, dict) and type(row.get("step")) is int and row["step"] == i
                and row.get("tool") == tool and row.get("ok") is True and row.get("isError", False) is False)
        data = None
        if tool != "sleep":
            # run_macro puts a serialized inner ToolResult in each row. In
            # particular a non-JSON error can be tagged as a successful step.
            texts = row.get("text")
            require(isinstance(texts, list) and len(texts) == 1 and isinstance(texts[0], str))
            inner = scrub.parse_text(texts[0], json_only=True)
            require(isinstance(inner, dict) and inner.get("ok", True) is True and inner.get("isError", False) is False)
            data = _windows(inner, listing=False) if tool == "desktop_state" else _action(tool, inner)
        results.append({"step": i, "tool": tool, "ok": True, "result": data})
    return {"steps_total": len(rows), "steps_completed": len(rows), "results": results}


def project(tool: str, params: dict, value: Any, scrub: ResultScrubber) -> dict:
    require(isinstance(value, dict) and value.get("ok", True) is True and value.get("isError", False) is False)
    if tool == NATIVE_TOOL:
        return _native(value, params["hwnd"])
    if tool in {NATIVE_WINDOWS, "desktop_state"}:
        return _windows(value, listing=tool == NATIVE_WINDOWS)
    if tool == "terminal":
        return _terminal(value, params["paneId"])
    if tool == "screenshot" and params["detail"] == "ocr":
        return _ocr(value)
    if tool == "run_macro":
        return _macro(value, params["steps"], scrub)
    return _action(tool, value)
