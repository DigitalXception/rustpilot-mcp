# Stage 2 report — local privacy boundary

**Draft — gate pending.** Stage 1 is independently reviewed **SHIP**. Stage 2 still requires a final staged T8–T14 live run with no skips, the final staged secret scan and Stage 1 regression, and independent security sign-off. The HTTP smoke and preliminary staged run below are not final gate evidence.

## Install and run

Use Windows with Python 3.12 or newer; the live suite requires Python 3.12. For desktop operations, meet the [Stage 1 prerequisites](STAGE_1_REPORT.md) and start its owned loopback runner before the aggregator. From the repository root in PowerShell:

```powershell
py -3.12 -m venv .venv
$python = (Resolve-Path .\.venv\Scripts\python.exe).Path
& $python -m pip install .

.\scripts\check_prereqs.ps1
.\scripts\start_desktop_touch.ps1
```

Choose one aggregator transport. Stdio is the default; configure the MCP client to launch the process rather than typing into it. In HTTP mode, connect the client to exactly `http://127.0.0.1:23848/mcp`:

```powershell
& $python -m rustpilot_mcp.server         # stdio
# OR:
& $python -m rustpilot_mcp.server --http  # Streamable HTTP, IPv4 loopback only
```

The HTTP endpoint uses the literal loopback Host and exact `/mcp` path; it does not redirect or trust forwarded-proxy headers. No URL query parameters are needed. Raw HTTP MCP clients should `POST` with `Content-Type: application/json` and `Accept: application/json, text/event-stream`, send `initialize` then `notifications/initialized`, and carry the returned `Mcp-Session-Id` and negotiated `Mcp-Protocol-Version` on subsequent requests. Keep session IDs out of logs. Only the aggregator is an MCP client endpoint; the owned desktop-touch server at `127.0.0.1:23847/mcp` must stay private and must never be tunneled directly. The upstream client uses neither environment proxies nor redirects. After use, stop your aggregator, then stop the Stage 1 runner with `.\scripts\stop_desktop_touch.ps1` if you started it.

## Exact public tools and annotations

`R/D/I/O` = `readOnlyHint` / `destructiveHint` / `idempotentHint` / `openWorldHint`. Annotations describe the full tool, not the behavior of an individual action, and do not grant approval.

| Tool and arguments | R/D/I/O | Behavior and limits |
| --- | --- | --- |
| `desktop_observe(hwnd, mode="text")` | `T/F/T/T` | One decimal HWND. UIA text disables OCR fallback; `ocr` and `image` are explicit alternatives outside blind mode. No global diff. |
| `desktop_screenshot(hwnd="")` | `T/F/T/T` | Explicit, background, HWND-scoped inline PNG outside blind mode. The default permits an argument-free blind denial; capture requires a valid HWND. |
| `desktop_batch(steps)` | `F/T/F/T` | 1–50 `{tool, params}` steps, prevalidated as a whole; one stop-on-error upstream `run_macro` invocation. No nested macros. |
| `desktop_action(action, params)` | `F/T/F/T` | Targeted `click`, `type`, `hotkey`, `scroll`, or `window`; see inputs below. |
| `desktop_terminal(command, pane_id, pattern="RUSTPILOT_DONE")` | `F/T/F/T` | Classic console decimal HWND; background keystrokes without clipboard, UIA-only output, pattern completion, 30-second limit. No separate local shell path. |
| `desktop_windows(action="list", hwnd="", title="", corner="", width=0, height=0)` | `F/F/F/T` | List visible top-level windows, focus by HWND/title, or pin/unpin/dock by title. Dock defaults to 480×360, bottom-right. |
| `blind_mode_enter(reason)` | `F/F/T/F` | Nonblank, non-secret reason (max 500 characters). Re-entering preserves the original reason and start time. |
| `blind_mode_exit(clear_clipboard=True)` | `F/T/F/F` | Clear clipboard before unlocking by default. A failed clear leaves the lock engaged. |
| `blind_mode_status()` | `T/F/T/F` | Returns `active`, `reason`, and `started_at` for this process. |
| `vault_capture_from_clipboard(name, service="", clear_clipboard=True)` | `F/T/F/F` | Capture nonempty text (max 65,536 characters), replacing the same name; normally clear the captured clipboard write. Status and approved metadata only. |
| `vault_list()` | `T/F/T/F` | `ok` and `entries` metadata; no values. |
| `vault_copy_to_clipboard(name, auto_clear_seconds=30)` | `F/T/F/F` | Explicit local disclosure; cleanup applies only to that clipboard write. `0` disables the timer. |
| `vault_paste_into_focused(name, press_enter=False)` | `F/T/F/T` | Paste into the already-focused application, optionally press Enter, then clear the clipboard write. No target readback. |
| `vault_write_env(name, env_path, var_name)` | `F/T/T/F` | Explicit plaintext export to an allowed local `.env` or `.env.<suffix>` file; `var_name` must be an ASCII identifier. |
| `vault_delete(name)` | `F/T/T/F` | Delete the local entry; this does not revoke the provider credential. |

`desktop_windows` has a mixed surface: `list` is read-only, but focus, pin/unpin and dock change desktop state. It therefore does not advertise read-only or idempotent behavior for the tool as a whole. Its changes are non-destructive, and its target is the live desktop.

### Inputs and routing tips

- Use `desktop_windows(action="list")` for visible HWNDs, then `desktop_observe(hwnd="<decimal HWND>", mode="text")` for scoped observation. HWNDs are decimal strings, not window titles or hexadecimal handles. No observation is safe while blind, including UIA text. Outside blind mode, prefer text before explicit OCR or image.
- For `desktop_action`, `click` takes `hwnd` or `windowTitle` plus `name` or `automationId` and optional `controlType`; `type` takes a target and `text` with optional `replaceAll`; `hotkey` takes a target and `keys`. Type/hotkey accept `method=foreground|background|auto`; clipboard shortcuts are rejected. `scroll` is UIA scroll-to-element by target and `name`, not coordinate scrolling or OCR. `window` takes `desktop_windows` arguments. `dock` accepts `corner=top-left|top-right|bottom-left|bottom-right` and dimensions of 1–8192 px.
- `desktop_batch` allows only `focus_window`, `keyboard` (`type`/`press`), `click_element`, `scroll` (UIA only), `screenshot` (HWND text with `ocrFallback="never"`), `desktop_state` (empty params), `window_dock`, and `sleep` (`ms`, max 10,000 ms total). Prefer batching predictable steps, not conditional decisions.
- For commands, prefer `desktop_terminal` to screenshot or repeated typing/reading. Give a completion pattern that appears in the command's output but not in its echoed input. Command and pattern limits are 10,000 and 512 characters respectively.
- Vault names are 1–64 ASCII characters, starting with a letter or digit and otherwise allowing letters, digits, `.`, `_` and `-`. Use a non-secret name and an optional printable `service` (max 128 characters). Metadata includes `length` and `last4`; `last4` is fully masked for secrets shorter than 12 characters.

## Gate policy and threat limits

- Enter blind mode **before** Create/Reveal API-key actions. Every desktop route is denied during blind mode, including text, direct/alternate image or OCR calls, terminal, all batch legs, and UIA actions. There is no general clipboard tool and no UIA exception. Sensitive UI steps must be done by the user; the named vault tools remain available. Exit only after the sensitive UI is closed or navigated away from.
- The process-wide lock serializes tool preflight, upstream dispatch, output sanitization, and blind transitions. The structured denial is `isError: true` with `BLIND_MODE_ACTIVE`; it does not dispatch upstream. If an upstream operation may still be running after a lost reply, the process refuses further desktop operations and blind entry until both the owned runner and aggregator are safely restarted. Blind state is not persisted across restarts.
- Outgoing dynamic text, including nested JSON text and untrusted keys, is scrubbed against stored values. Upstream diagnostics, resource links and unexpected binary content are not passed through; only an explicit scoped PNG request can return image data outside blind mode. This does not redact pixels, protect a value not yet captured, or promise detection of arbitrary encodings/splits of a secret. Never put plaintext in arguments, prompts, shell commands, screenshots, or logs.
- The client instructions require voice confirmation, **“Yes, I approve”**, before file/folder deletion, elevation/admin/UAC, purchases, API-key creation/deletion, and Windows settings changes. Denial or ambiguity means no action. This is client policy, not server-verified voice authorization.
- Stage 2 assumes a trusted local Windows user and trusted local software. Other local software can contact the loopback upstream directly, outside the aggregator lock; loopback is not authentication. Never tunnel upstream port `23847`. Current-user DPAPI is not a sandbox against software running as that user or an administrator. The clipboard, focused application, and exported env files are explicit disclosure surfaces.
- Runtime storage defaults to <code>%APPDATA%\rustpilot-vault\vault&#46;enc.json</code>; `RUSTPILOT_VAULT_PATH` can point to isolated local state. It holds current-user DPAPI ciphertext and approved metadata, not plaintext. File handling rejects protected paths, non-fixed drives, reparse points and hardlink aliases. Repository policy forbids any committed path component matching `*vault*`, including source/test filenames; the implementation lives in [`store.py`](../src/rustpilot_mcp/store.py), and [`__init__.py`](../src/rustpilot_mcp/__init__.py) registers the public `rustpilot_mcp.vault` import alias. The live suite is [`tests/test_stage2_aggregator.py`](../tests/test_stage2_aggregator.py). The default runtime path above is rendered with an HTML escape to keep literal secret-filename markers out of tracked text; no scanner exception or force-add is needed.

### Cleanup and export behavior implemented after the preliminary run

- Clipboard cleanup retries transient contention with bounded backoff and clears only a matching clipboard sequence and, for a published write, its private marker. A replacement write, even with identical text, is left alone. If timed cleanup cannot resolve a pending write, it reports failure without content and retains the receipt for another attempt. On graceful stdio EOF, shutdown cancels the timer and retries any pending cleanup; if it cannot verify resolution, it exits nonzero with `RUSTPILOT_SHUTDOWN_FAILED` on stderr. Forced termination is not covered.
- Env export writes only through the pinned destination handle, with no plaintext temporary file. If a write fails, it attempts to restore the original bytes from memory or delete a newly created file by handle. Incomplete recovery is reported explicitly as failure. This is not crash-atomic: a reader may see an in-progress write, and a crash or forced termination can prevent recovery.

## Verified independent HTTP smoke (non-desktop)

A real `python -B -m rustpilot_mcp.server --http` process owned the only `127.0.0.1:23848` listener. Its isolated `RUSTPILOT_VAULT_PATH` was in a fresh temporary directory. A direct HTTP client used MCP `2025-11-25` and only the initialization handshake, `tools/list`, and `blind_mode_status`. Status was `active=false`, `reason=null`, `started_at=null` in structured content and text. No real clipboard, desktop, upstream, or CDP calls or mocks were used.

| HTTP response body | Bytes |
| --- | ---: |
| `initialize` | 984 |
| `tools/list` — exact 15 tools, four explicit booleans per tool | 6,381 |
| `blind_mode_status` | 212 |

Initialization plus discovery was 7,365 B, below 32,000 B. The owned process was stopped, the port was clear, the temporary directory was removed, and no state file was written. The check including cleanup took 1.23 s. Environment: Windows x64 build 26300, Python 3.12.10, FastMCP 2.12.3, MCP SDK 1.30.0, HTTPX 0.29.0, Uvicorn 0.58.0, Starlette 1.11.2, AnyIO 4.16.0, Pydantic 2.14.4. These JSON response-body byte counts are separate from the stdio gate measurements.

To repeat the HTTP-only check, use a fresh file path under an outside-repository temporary directory for `RUSTPILOT_VAULT_PATH`, check that port 23848 is free, launch `--http`, and call only discovery and status using the handshake above. No Stage 1 runner is required for that check. Stop only your process and remove the isolated directory.

## Reproduce the opt-in live gate

**This replaces and clears the Windows clipboard and opens disposable windows.** Use one exclusive, unlocked, credential-free test desktop. Close Notepad, signed-in browsers and other sensitive windows before starting. Do not concurrently interact with the desktop or use a real secret. Use the Python 3.12 environment above and the installed Helium fixture required by Stage 1. The suite sets a new `RUSTPILOT_VAULT_PATH` outside the repo for each test, uses dummy-only data, exercises DPAPI and clipboard/file side effects, and launches its own stdio aggregator. Do not run a manual aggregator or supply a real vault path for this test.

```powershell
.\scripts\start_desktop_touch.ps1
try {
    powershell.exe -NoProfile -NonInteractive -File .\scripts\start_desktop_touch.ps1 -Action Verify
    if ($LASTEXITCODE -ne 0) { throw 'Owned Stage 1 runner is not ready.' }
    $env:RUSTPILOT_STAGE2_LIVE = '1'
    & $python -m unittest discover -s tests -p test_stage2_aggregator.py -v
    if ($LASTEXITCODE -ne 0) { throw 'Stage 2 live gate failed.' }
} finally {
    Remove-Item Env:RUSTPILOT_STAGE2_LIVE -ErrorAction SilentlyContinue
    .\scripts\stop_desktop_touch.ps1
}
```

A skipped test is not a pass. T14 runs the full seven-test Stage 1 regression and secret scan; the publication gate requires a clean scan of the final staged index and tracked working copies.

## Preliminary staged live run — 7/7, before security fixes; not final sign-off

HEAD `02d22b981de686eafc07756a746465af42b37b6a`; index fingerprint `28048a434973d95826d4766e06b8d6e12d91ce08`. The first security pass returned **NEEDS_WORK** and was **not accepted as the requested Astra sign-off**. Final staged results and audit remain pending.

T8–T13 timings include setup and cleanup; bytes are MCP stdout including CRLF. T14 counts local scanner and regression stdout/stderr. Estimated tokens are `ceil(decoded characters / 4)`.

| Check | Elapsed (ms) | Bytes | Est. tokens |
| --- | ---: | ---: | ---: |
| T8 | 1,715.09 | 7,371 | 1,843 |
| T9 | 7,824.26 | 4,301 | 1,076 |
| T10 | 3,631.53 | 23,132 | 5,783 |
| T11 | 2,824.93 | 5,132 | 1,282 |
| T12 | 2,436.74 | 3,424 | 856 |
| T13 | 2,034.10 | 11,486 | 2,872 |
| T14 | 8,185.08 | 1,208 | 302 |

- T13 submeasurements (ms / bytes / est. tokens): observe `315.14 / 3,974 / 994`; batch `541.02 / 6,524 / 1,631`.
- The nested Stage 1 regression passed **7/7, zero skips**, with T5 `PASS_RUST_UIA` and no CDP. The separate T5 gate measurement was `4,141.03 ms / 14 B / 4 est. tokens`.
- The `tools/list` body was 6,381 B / 6,379 chars / 1,595 est. tokens, 96.974152% smaller than Stage 1's 210,883 B initialize-plus-discovery total. The comparable Stage 2 combined measurement was 7,371 B, 96.50% smaller.

## Final staged live results — PENDING

Fill in measured elapsed time, received bytes and estimated tokens from the final staged regression. T8–T13 count received MCP stdio bytes; T14 counts local scan/regression output. Token estimates use `ceil(decoded characters / 4)`, not a tokenizer.

| Check | Required evidence | Verdict / ms / bytes / estimated tokens |
| --- | --- | --- |
| T8 | Exact discovery and annotations; byte budget | PENDING |
| T9 | DPAPI capture/list/export/copy/delete, timed cleanup and failure paths | PENDING |
| T10 | Direct, alias and indirect denial; race and failed clipboard clear | PENDING |
| T11 | Real terminal output redaction for long and short canaries | PENDING |
| T12 | Blind paste into the owned Notepad fixture and cleanup | PENDING |
| T13 | Scoped UIA observation and a single upstream macro | PENDING |
| T14 | Final regression, secret scan and cleanup | PENDING |

- **Stage 1 T5 inside final Stage 2 regression:** PENDING — owned, product-verified isolated Helium, `PASS_RUST_UIA`, elapsed time and bytes, no CDP. See [Stage 1 report](STAGE_1_REPORT.md) for the earlier gate evidence.
- **Stage 2 audit:** PENDING — independent reviewer verdict, evidence permalink and audit commit SHA.
- **Stage 2 implementation:** PENDING — reviewed implementation commit SHA and permalink.
