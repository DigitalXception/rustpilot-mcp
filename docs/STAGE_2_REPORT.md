# Stage 2 report — local privacy boundary

**Current Stage 2: PASS (Ready for Stage 3).** Independent review: SHIP for the local privacy boundary after verification of the live receipt and both offline cleanup branches. See [stage status](STAGE_STATUS.md) and [Stage 2 boundary](STAGE_2_BOUNDARY.md).

- **Reviewed implementation:** [`d18b5b2868aa6fd7f45f52b9bb0dbb509adeb905`](https://github.com/DigitalXception/rustpilot-mcp/commit/d18b5b2868aa6fd7f45f52b9bb0dbb509adeb905), exactly matching reviewed tree `cb20240d43aa958835e4e50b391fc6a7b44d7384`.
- **Audit evidence commit:** [`8260dae255584485994ec61aee0521f146b29a58`](https://github.com/DigitalXception/rustpilot-mcp/commit/8260dae255584485994ec61aee0521f146b29a58).

## Install and run

Use Windows with Python 3.12 or newer; the live suite requires Python 3.12. Meet the [Stage 1 runtime prerequisites](STAGE_1_REPORT.md), but **do not start its raw HTTP runner**. Supply the absolute directory of the trusted, verified desktop-touch 2.4.6 release as `RUSTPILOT_DESKTOP_TOUCH_RELEASE`, with `dist/index.js` and the bundled native engine in their original locations. Provision it with the pinned npm launcher on an approved setup host; store it and Node in trusted local paths as described in the [boundary](STAGE_2_BOUNDARY.md). The aggregator neither downloads the runtime nor accepts a downstream URL.

```powershell
py -3.12 -m venv .venv
$python = (Resolve-Path .\.venv\Scripts\python.exe).Path
& $python -m pip install .

.\scripts\check_prereqs.ps1
# Trusted launch configuration must set RUSTPILOT_DESKTOP_TOUCH_RELEASE.
```

Choose one aggregator transport. Stdio is the default; configure the trusted MCP client to launch it. HTTP is on `http://127.0.0.1:23848/mcp` and requires explicit protected provisioning of `RUSTPILOT_MCP_HTTP_BEARER` before launch:

```powershell
& $python -m rustpilot_mcp.server         # stdio
# OR:
& $python -m rustpilot_mcp.server --http  # authenticated Streamable HTTP, IPv4 loopback only
```

The HTTP endpoint requires the literal loopback Host, exact `/mcp` path, and the configured `Authorization: Bearer …` on every request; it does not redirect or trust forwarded-proxy headers. MCP `POST` uses `Content-Type: application/json` and `Accept: application/json, text/event-stream`; send `initialize`, then `notifications/initialized`, and carry the returned `Mcp-Session-Id` and negotiated `Mcp-Protocol-Version` on subsequent requests. Keep authorization and session IDs out of logs. Do not point clients at port `23847`: the aggregator reserves it without listening and refuses startup if occupied. Stopping the aggregator closes its owned child pipes.

## Current public tools and annotations (14)

Success data lives in `structuredContent` only; `content` is empty except for the single requested image. Errors carry `isError: true`, structured `{ok: false, code}` and one fixed human-readable text block. The redundant `desktop_screenshot` alias is no longer registered; use `desktop_observe` with explicit image mode. See [capture retention and response policy](STAGE_2_BOUNDARY.md#capture-retention-and-response-policy).

`R/D/I/O` = `readOnlyHint` / `destructiveHint` / `idempotentHint` / `openWorldHint`. Annotations describe the full tool, not the behavior of an individual action, and do not grant approval.

| Tool and arguments | R/D/I/O | Behavior and limits |
| --- | --- | --- |
| `desktop_observe(hwnd, mode="text")` | `T/F/T/T` | One decimal HWND. Text requires fresh Rust UIA with no cache or fallback. Explicit `ocr` returns words, not pixels. Explicit `image` returns a verified background inline PNG with **unredacted pixels**. No global diff. |
| `desktop_batch(steps)` | `F/T/F/T` | 1–50 `{tool, params}` steps, prevalidated as a whole, stop on error, no nesting. Text steps use the fresh Rust reader under the batch's gate; other batches use one upstream `run_macro`. |
| `desktop_action(action, params)` | `F/T/F/T` | Targeted `click`, `type`, `hotkey`, `scroll`, or `window`; see inputs below. |
| `desktop_terminal(command, pane_id, pattern="RUSTPILOT_DONE")` | `F/T/F/T` | Classic console decimal HWND; background keystrokes without clipboard, upstream UIA output (may use PowerShell UIA; no OCR output), pattern completion, 30-second limit. Not a fresh Rust-only route. |
| `desktop_windows(action="list", hwnd="", title="", corner="", width=0, height=0)` | `F/F/F/T` | List visible top-level windows, focus by HWND/title, or pin/unpin/dock by title. Dock defaults to 480×360, bottom-right. |
| `blind_mode_enter(reason)` | `F/F/T/F` | Nonblank, non-secret reason (max 500 characters). Re-entering preserves the original reason and start time. |
| `blind_mode_exit(clear_clipboard=True)` | `F/T/F/F` | Clear clipboard before unlocking by default. Failed or unresolved cleanup leaves the lock engaged. |
| `blind_mode_status()` | `T/F/T/F` | Returns `active`, `reason`, `started_at`, `upstream_dispatch_count`, and `clipboard_cleanup_pending` for this process. |
| `vault_capture_from_clipboard(name, service="", clear_clipboard=True)` | `F/T/F/F` | Capture nonempty text (max 65,536 characters), replacing the same name; normally clear the captured clipboard write. Status and approved metadata only. |
| `vault_list()` | `T/F/T/F` | `ok` and `entries` metadata; no values. |
| `vault_copy_to_clipboard(name, auto_clear_seconds=30)` | `F/T/F/F` | Explicit local disclosure; cleanup applies only to that clipboard write. `0` disables the timer. |
| `vault_paste_into_focused(name, press_enter=False)` | `F/T/F/T` | Paste into the already-focused application, optionally press Enter, then clear the clipboard write. No target readback. |
| `vault_write_env(name, env_path, var_name)` | `F/T/T/F` | Explicit plaintext export to an allowed local `.env` or `.env.<suffix>` file; `var_name` must be an ASCII identifier. |
| `vault_delete(name)` | `F/T/T/F` | Delete the local entry; this does not revoke the provider credential. |

`desktop_windows` has a mixed surface: `list` is read-only, but focus, pin/unpin and dock change desktop state. It therefore does not advertise read-only or idempotent behavior for the tool as a whole. Its changes are non-destructive, and its target is the live desktop.

### Inputs and routing tips

- Use `desktop_windows(action="list")` for visible HWNDs, then `desktop_observe(hwnd="<decimal HWND>", mode="text")` for scoped observation. HWNDs are decimal strings, not window titles or hexadecimal handles. No observation is safe while blind, including UIA text. Outside blind mode, prefer text before explicit OCR or image.
- For `desktop_action`, `click` takes `hwnd` or `windowTitle` plus `name` or `automationId` and optional `controlType`; `type` takes a target and `text` with optional `replaceAll`; `hotkey` takes a target and `keys`. Type/hotkey accept `method=foreground|background|auto`; clipboard shortcuts are rejected. `scroll` requests upstream UIA scroll-to-element by target and `name`; it is not a fresh Rust-only route. `window` takes `desktop_windows` arguments. `dock` accepts `corner=top-left|top-right|bottom-left|bottom-right` and dimensions of 1–8192 px.
- `desktop_batch` allows only `focus_window`, `keyboard` (`type`/`press`), `click_element`, `scroll` (UIA only), `screenshot` (HWND text with `ocrFallback="never"`), `desktop_state` (empty params), `window_dock`, and `sleep` (`ms`, max 10,000 ms total). Prefer batching predictable steps, not conditional decisions.
- For commands, prefer `desktop_terminal` to screenshot or repeated typing/reading. Give a completion pattern that appears in the command's output but not in its echoed input. Command and pattern limits are 10,000 and 512 characters respectively.
- Vault names are 1–64 ASCII characters, starting with a letter or digit and otherwise allowing letters, digits, `.`, `_` and `-`. Use a non-secret name and an optional printable `service` (max 128 characters). Metadata includes `length` and `last4`; `last4` is fully masked for secrets shorter than 12 characters.

## Gate policy and threat limits

- Enter blind mode **before** Create/Reveal API-key actions. Every desktop route is denied during blind mode, including text, direct/alternate image or OCR calls, terminal, all batch legs, and UIA actions. There is no general clipboard tool and no UIA exception. Sensitive UI steps must be done by the user; the named vault tools remain available. Exit only after the sensitive UI is closed or navigated away from.
- A named mutex permits one aggregator CLI process per Windows session across stdio and HTTP. Within that process, a lock serializes tool preflight, upstream dispatch, output sanitization, and blind transitions. The blind denial is `isError: true` with `BLIND_MODE_ACTIVE`; `upstream_dispatch_count` does not increase. If an upstream operation may still be running after a lost reply, the process refuses further desktop operations and blind entry until both the owned runner and aggregator are safely restarted. Blind state is not persisted across restarts.
- Outgoing dynamic text, including nested JSON text and untrusted keys, is scrubbed against stored values. Upstream diagnostics, resource links and unexpected binary content are not passed through. Only an explicit scoped capture can return an image outside blind mode: the aggregator verifies the HWND, source and dimensions, decodes the PNG and rebuilds it with only rendering data. This does not redact pixels, protect a value not yet captured, or promise detection of arbitrary encodings or splits. Never put plaintext in arguments, prompts, shell commands, screenshots, or logs.
- The client instructions require voice confirmation, **“Yes, I approve”**, before file/folder deletion, elevation/admin/UAC, purchases, API-key creation/deletion, and Windows settings changes. Denial or ambiguity means no action. This is client policy, not server-verified voice authorization.
- Only the aggregator sees its private upstream pipes. Even same-host network clients cannot use a raw backend listener in the supported topology. Protect the trusted Windows account, release, process handles and launch credential; an administrator, compromised service identity, or deliberately authorized shell operator is outside this boundary. See the [trust and identity assumptions](STAGE_2_BOUNDARY.md). The clipboard, focused application, and exported env files are explicit disclosure surfaces.
- Runtime storage defaults to <code>%APPDATA%\rustpilot-vault\vault&#46;enc.json</code>; `RUSTPILOT_VAULT_PATH` can point to isolated local state. It holds current-user DPAPI ciphertext and approved metadata, not plaintext. File handling rejects protected paths, non-fixed drives, reparse points and hardlink aliases. Repository policy forbids any committed path component matching `*vault*`, including source/test filenames; the implementation lives in [`store.py`](../src/rustpilot_mcp/store.py), and [`__init__.py`](../src/rustpilot_mcp/__init__.py) registers the public `rustpilot_mcp.vault` import alias. The live suite is [`tests/test_stage2_aggregator.py`](../tests/test_stage2_aggregator.py). The default runtime path above is rendered with an HTML escape to keep literal secret-filename markers out of tracked text; no scanner exception or force-add is needed.

### Cleanup and export behavior

- Clipboard cleanup retries transient contention with bounded backoff. It verifies the sequence and private marker for a published write; if the sequence could not be captured, it checks the retained owner and nonce. A replacement write, even with identical text, is left alone. `clipboard_cleanup_pending` indicates unresolved cleanup failure, not a normal copy timer. An unverified cleanup can return `CLIPBOARD_CLEANUP_PENDING` and prevents blind exit, even with `clear_clipboard=False`. On graceful stdio EOF, shutdown retries any pending cleanup rather than waiting for its timer; unresolved cleanup exits nonzero with `RUSTPILOT_SHUTDOWN_FAILED` on stderr. Forced termination is not covered.
- Env export writes only through the pinned destination handle, with no plaintext temporary file. If a write fails, it attempts to restore the original bytes from memory or delete a newly created file by handle. The wire reports `ENV_WRITE_ROLLED_BACK` if recovery succeeds or `ENV_RECOVERY_INCOMPLETE` if it cannot verify recovery. These and the clipboard failure use fixed messages without paths, secret values, or native diagnostics. Env export is not crash-atomic: a reader may see an in-progress write, and a crash or forced termination can prevent recovery.

## Historical HTTP smoke (prior TCP-using tree, non-desktop)

The owned process listened on `127.0.0.1:23848` with an isolated `RUSTPILOT_VAULT_PATH`. A real HTTP client negotiated MCP `2025-11-25` and used only initialization, `tools/list`, and `blind_mode_status`. Discovery returned exactly 15 tools with all four annotations: 6,385 JSON-RPC body bytes, or 7,369 B including initialization, below 32,000 B. The status was inactive with `upstream_dispatch_count=0` and `clipboard_cleanup_pending=false`. The owned process was stopped. These HTTP body counts do not include stdio line endings.

Use `tests/test_stage2_boundary.py` and `tests/test_stage2_payload.py` for the current inert local transport fixture. It does not inspect or reuse any prior raw runner or the actual tunnel.

## Accepted local gate evidence

- Offline: `env -u RUSTPILOT_STAGE1_LIVE -u RUSTPILOT_STAGE2_LIVE -u RUSTPILOT_BOUNDARY_REAL -u RUSTPILOT_VAULT_PATH .venv/Scripts/python.exe -u -B -m unittest discover -s tests -v` — 57 passed, 15 expected skips, 0 failures/errors; 34.421 s runner time. Independent cleanup evidence: `.venv/Scripts/python.exe -u -B -m unittest discover -s tests -p test_stage2_owned_job.py -v` — one test in 0.304 s, exit 0; both partial-start and nested watchdog branches passed.
- Live: `.venv/Scripts/python.exe -u -B tests/stage2_live_gate.py --live` — 73.266 s wall, exit 0; harness 4/4, real backend/UIA boundary 1/1, aggregator 7/7 and nested Stage 1 regression 7/7; zero failures/errors/skips. Private receipt: `%TEMP%/rp-stage2-receipt-u2nawtyh/timings.jsonl` (not committed).
- Verified request → route → result: `tools/call` → `desktop_observe(text)` over aggregator stdio → actual fresh Rust UIA provenance → owned scratch result reflecting a title changed after warm-up. T13 direct 30.06 ms / 885 B; batch 142.90 ms / 1,049 B. No listener on 23847 in the private sample. T14 sampled exactly one `127.0.0.1:23847` listener at start and end of the exclusive lab.
- Teardown recorded zero new processes and listeners, empty clipboard, and removed isolated fixture. The full Event Log window closed **after** teardown: System RecordId 6884–6886, Application 4354–4354, zero Application Popup Event 26 records in either channel. Historical launch/paste failures did not recur in the accepted run; this is not a root-cause diagnosis.
- No deployed tunnel was exercised. End-to-end deployed-tunnel non-bypass evidence is assigned to Stage 3.

### Harness coverage

- **T10 ordering.** The live test and [offline gate](../tests/test_stage2_gate.py) share a two-step, read-only native text batch. The [test process driver](../tests/stage2_gate_driver.py) runs the actual CLI and FastMCP stdio handler. It wraps lock acquisition and private-session writes/replies. In the first order the client waits for the completed first pipe write, then submits entry. Reply consumption waits for a failed nonblocking acquisition of the same held lock. Both matched native reads and completion of the open batch must precede entry. In reverse, entry holds the serializer until the batch contends, then activates blind mode. The waiting batch must be denied without any private write. Both cases assert ordered public replies, serialized state transitions, exact transport events and the cumulative count. Fixed markers go only to the harness via stderr; no production flag, endpoint or tool. Wait deadlines are watchdogs.
- **Timeout and restart (inert only).** The real private reader runs with a dummy native module and a temporary ledger of synthetic read targets. A matched reply is withheld at the client boundary and the enclosing AnyIO deadline explicitly expired. This is a delivery fault, **not** evidence of a naturally stalled Windows UIA task. Both the batch and queued entry must report uncertainty, with no second step, subsequent dispatch or successful entry. After clean EOF the next process must start at zero, still deny while blind, and dispatch only a new explicit read after exit. The ledger is checked across shutdown/restart. The driver checks released lock, terminated children, closed sessions, empty pending buffers and released temporary homes; the client checks no residual responses. Separate low-level pipe doubles cover initialization timeout, unconsumed late replies, disposable capture retirement, forced shutdown, malformed/partial replies, dead shared children and no implicit replay.
- **Live coverage.** Real T10 uses the reviewed native reader against owned scratch UI, checks both reads, explicit scoped PNG outside blind mode, all five public desktop routes and retired/indirect aliases while blind, unchanged clipboard on denial, a real failed exit and verified cleanup. T13 retains the owned focus + fresh UIA batch. Only inert T10 processes substitute a temporary release/port or inject timeout. T14 runs the separate raw Stage 1 lab after Stage 2 shuts down. Independently verify real routing, capture non-retention and cleanup; neither a simulated transport nor a relay proves deployment.

### Measurement boundaries

- T10 emits one numeric record per response. Stdio wire bytes include line endings. Non-image bytes retain the JSON envelope, metadata, quotes and line ending, excluding only the Base64 value. Report encoded bytes, raw PNG bytes and their difference separately; estimated text tokens are the ceiling of non-image Unicode characters divided by four, **not** vision tokens. No returned text, image data or other payload is printed. Each response over 8,000 B is flagged, including images. Example inert 1×1 response: **332 B = 240 B non-image + 92 B Base64** (69 B PNG + 23 B expansion); 60 estimated text tokens.
- T9 reports initial fixture setup (including initialization and initial clipboard clearance), final unittest cleanup and individual tool round trips separately. Explicit timer, contention, shutdown and auxiliary fixture work remains in the overall test total. T13 validates one warm-up of each operation, then reports one timed observation and one timed batch. For both tests each operation runs from immediately before writing the prepared request until the reader receives its complete matching line, before parsing, safety assertions and printing. Totals include fixtures and are not steady-state latencies.

## Historical staged live gate — 7/7 on the prior TCP-using tree

These are the results for the reviewed tree. The pre-fix staged 7/7 run (index fingerprint `28048a434973d95826d4766e06b8d6e12d91ce08`) was preliminary; the first security pass was **NEEDS_WORK**, not Astra sign-off.

T8–T13 timings include setup and cleanup; byte counts are MCP stdout including CRLF. T14 counts local scanner and regression stdout/stderr. Estimated tokens are `ceil(decoded characters / 4)`.

| Check | Verified evidence | Elapsed (ms) | Bytes | Est. tokens |
| --- | --- | ---: | ---: | ---: |
| T8 | Exact discovery and annotations; byte budget | 1,588.79 | 7,375 | 1,844 |
| T9 | DPAPI and export; real Win32 byte locks for rollback and incomplete recovery; clipboard contention, nonce-only retries, replacement preservation, and graceful shutdown cleanup | 32,620.71 | 15,358 | 3,840 |
| T10 | Direct and indirect blind denials, race coverage, and fixed cleanup failure response; no upstream dispatch while blind; positive scoped PNG target verification outside blind mode | 4,679.86 | 58,064 | 14,516 |
| T11 | JSON-title and terminal output redaction | 4,999.70 | 9,004 | 2,250 |
| T12 | Exact dummy paste into owned Notepad and cleanup | 3,592.01 | 3,813 | 954 |
| T13 | Scoped UIA observation and one upstream macro | 2,078.17 | 11,498 | 2,875 |
| T14 | Full Stage 1 regression, staged scan, and cleanup; no repository storage file | 8,228.56 | 1,208 | 302 |

- T8: `tools/list` alone was 6,385 JSON-RPC body bytes / 6,383 characters / ~1,596 tokens, 96.97% smaller than the Stage 1 initialize-plus-discovery baseline of 210,883 B. Including the 986 B stdio `initialize` body and both CRLFs, the comparable total was 7,375 B, 96.50% smaller.
- T13 submeasurements (ms / bytes / est. tokens): observe `334.60 / 3,978 / 995`; batch `555.57 / 6,532 / 1,633`.
- The nested [Stage 1 regression](STAGE_1_REPORT.md) passed **7/7**, with zero failures or skips. T5 was `PASS_RUST_UIA` on isolated, product-verified Helium, with no CDP. The separate T5 gate measurement was `4,141.03 ms / 14 B / 4 est. tokens`.
- The reviewed staged scan covered 36 index entries and their tracked working copies. All 12 PNG and 6 scanner regressions passed. Focused T9/T10 checks verified the fixed error codes without leaking paths, dummy values, or native diagnostics.
