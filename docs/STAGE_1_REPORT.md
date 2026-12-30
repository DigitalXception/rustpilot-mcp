# Stage 1 report — local accessibility server

**Reviewed implementation:** [`002ee3c5a3c95dbe6670246c6e51cc0740e5b558`](https://github.com/DigitalXception/rustpilot-mcp/commit/002ee3c5a3c95dbe6670246c6e51cc0740e5b558)

**Publication review: SHIP for the implementation and evidence only.** This is not a Stage 1 gate pass. Six checks passed; T5 reported `SKIPPED_NOT_RUNNING`. The user permitted documenting that result, but [the architecture gate](ARCHITECTURE.md#stage-1--verify-the-local-accessibility-server) does not accept a skipped required check. Stage 2 remains blocked until the full live suite runs with credential-free Helium, passes with zero skips, and is independently reviewed.

## Environment and lifecycle

- Windows 11 x64, build 26300; Node.js 24.22.0; Python 3.12.10.
- `.NET Microsoft.WindowsDesktop.App` 10.0.16 x64, installed via WinGet (`Microsoft.DotNet.DesktopRuntime.10`). The prerequisite script verifies the Windows Desktop Runtime on an x64 host, not just the base runtime or SDK.
- `@harusame64/desktop-touch-mcp` 2.4.6. Streamable HTTP at `http://127.0.0.1:23847/mcp`, loopback only. Startup requires an IPv4 loopback listener owned by the launcher's job, rejects non-loopback listeners, and checks MCP initialization and tool discovery before reporting ready.
- Verified two consecutive starts (reuse), two consecutive stops (second already stopped), and a fresh restart with MCP readiness. In a separate check, `start_desktop_touch.ps1 -Action Verify` exited `0` while the owned loopback runner was up and `1` when stopped. The final shutdown left no TCP listener on port `23847`. No tunnel was used.
- The default `python scripts/mcp_probe.py` matched the reviewed 32-tool manifest without writing it: SHA-256 `baad69c97dc87e4ba84afc4f823700b2421e73a99b56808dd5499583a283a8a9` and UTC mtime `2026-12-30T08:43:46.8260206Z` were unchanged.

## Reproduce

Run from the repository root in an interactive Windows PowerShell session. Use an unlocked, credential-free test desktop; close personal or signed-in browser windows and other sensitive apps. Do not interact with the desktop during the scratch tests. The launcher installs the pinned npm package with `npm ci --ignore-scripts --no-audit --no-fund` if needed. On fresh startup the probe compares discovery against the checked-in manifest without rewriting it. To intentionally regenerate the manifest, run `python scripts/mcp_probe.py --refresh-manifest` against the running server and review the resulting changes separately.

```powershell
.\scripts\check_prereqs.ps1
.\scripts\start_desktop_touch.ps1
.\scripts\start_desktop_touch.ps1
Get-NetTCPConnection -State Listen -LocalPort 23847 | Select-Object LocalAddress, LocalPort
.\scripts\stop_desktop_touch.ps1
.\scripts\stop_desktop_touch.ps1
.\scripts\start_desktop_touch.ps1
powershell.exe -NoProfile -NonInteractive -File .\scripts\start_desktop_touch.ps1 -Action Verify # exit 0
. ./scripts/resolve_python.ps1
$env:RUSTPILOT_STAGE1_LIVE='1'
try {
    & (Get-StagePython) -m unittest discover -s tests -p test_stage1_desktop_touch.py -v
} finally {
    Remove-Item Env:RUSTPILOT_STAGE1_LIVE
    .\scripts\stop_desktop_touch.ps1
}
powershell.exe -NoProfile -NonInteractive -File .\scripts\start_desktop_touch.ps1 -Action Verify # exit 1
Get-NetTCPConnection -State Listen | Where-Object LocalPort -eq 23847 # no results
```

**Complete T5:** Before the live suite, open Helium in a clean test profile with no account, sync, saved credentials, private tabs, or private data. Use a blank tab or a local dummy page, leave the Helium window visible and not minimized or cloaked, and keep it in the foreground. If only T5 needs rerunning, start the server, load the Python resolver and set `RUSTPILOT_STAGE1_LIVE='1'` as above, then run `& (Get-StagePython) -m unittest discover -s tests -p test_stage1_desktop_touch.py -k test_T5_helium -v`. Clear the opt-in, stop the server, and close the test browser afterward. Require `test_T5_helium` to pass (`PASS_RUST_UIA` is the internal verdict), not merely a zero test-runner exit status: `unittest` can exit zero on a skip. To close the gate, capture a full live-suite result with zero skips and obtain independent review.

T7 runs `python scripts/secret_scan.py`. Repeat it after staging the final changes and before committing or pushing; the recorded run covers only the Git index and the corresponding tracked working copies at the time of that run.

## Live results

Elapsed wall time covers each measured block, not all fixture setup/teardown. Bytes are received MCP response-body bytes for T1–T4 and T6 (including framing read by the client); T5 and T7 count only local output, not MCP traffic. Estimated tokens are `ceil(decoded character count / 4)`, not tokenizer measurements. T5 measures the standalone Rust UIA probe's fixed verdict line; T7 measures local secret-scan stdout/stderr.

| Check | Outcome and evidence | ms | Bytes | Characters | Est. tokens |
| --- | --- | ---: | ---: | ---: | ---: |
| T1 | PASS — MCP initialize and `tools/list`; 32 tools, full manifest matched | 15.66 | 210,883 | 209,665 | 52,417 |
| T2 | PASS — HWND-scoped `screenshot` text on the disposable WinForms fixture; verified enabled UIA button and label, no inline image or OCR fallback | 51.67 | 3,956 | 3,956 | 989 |
| T3 | PASS — `terminal` ran the benign `Invoke-Stage1Probe` in a disposable PowerShell console; UIA read verified child stdout/version and `RC=0`; keyboard send, no clipboard | 384.31 | 1,189 | 1,187 | 297 |
| T4 | PASS — `run_macro` batch completed `focus_window` → `keyboard` → scoped `screenshot` text; independently verified the editor held the exact dummy marker | 871.57 | 9,602 | 9,598 | 2,400 |
| T5 | `SKIPPED_NOT_RUNNING` — no eligible Helium window; fixed local verdict only | 57.61 | 20 | 20 | 5 |
| T6 text | PASS — HWND-scoped UIA text, OCR fallback disabled, same scratch fixture as the PNG comparison | 23.79 | 3,956 | 3,956 | 989 |
| T6 image | PASS — verified HWND-scoped background inline PNG. Text used 88.49% fewer response bytes | 96.44 | 34,359 | 34,356 | 8,589 |
| T7 | PASS — local secret-scan output below | 128.19 | 95 | 95 | 24 |

```text
PASS: scanned 24 Git index entries and their tracked working copies; no secret markers found.
```

T5 calls the same release's Rust UIA addon directly in a standalone read-only subprocess; it is **not** an MCP tool call and does not certify Helium through MCP. The read is scoped to a concrete HWND and checks window/process identity before and after. It requests neither values nor body text and emits only an allowlisted verdict; browser titles, UIA content, and native diagnostics are not recorded in this report.

## Exact tools discovered (32)

In [manifest](DESKTOP_TOUCH_TOOLS.json) order:

```text
screenshot
mouse_click
mouse_drag
keyboard
focus_window
click_element
workspace_snapshot
workspace_launch
run_macro
scroll
browser_search
browser_overview
browser_open
browser_locate
browser_click
browser_eval
browser_navigate
browser_fill
browser_form
window_dock
wait_until
desktop_state
terminal
clipboard
notification_show
excel
server_status
screenshot_query
screenshot_gc
key_locker
desktop_discover
desktop_act
```

## Stage 2 blockers and privacy warnings

- **Do not start Stage 2** until the credential-free live suite passes with zero skips and independent review confirms the Stage 1 gate. Loopback readiness and the token comparison are not a privacy boundary. Keep the upstream private; never expose it as an alternate MCP route or tunnel it directly.
- **Do not treat `screenshot(detail='text')` as a pure Rust UIA or safe dispatch path.** Text can fall back to OCR unless disabled; `ocrFallback='never'` still allows cached UIA or the bridge's PowerShell fallback in 2.4.6, and Chromium titles can skip UIA. `desktop_discover` can also choose non-UIA lanes. Block screenshot/image-capable calls under `blind_mode` before dispatch, regardless of a text label, and fail closed for unknown behavior.
- **Do not use `diffMode` for scoped testing or privacy.** In v2.4.6 it captures all windows even when an HWND is supplied. T6 deliberately compares scoped text with an explicitly confirmed inline PNG from the same disposable HWND, not a diff.
- **Cover indirect routes.** Enforce the lock for nested `run_macro`/batch steps as well as top-level calls; reject opaque or unvalidated steps before forwarding. Review thumbnail and by-reference screenshot/resource paths, aliases, cached image access, and concurrent mode transitions. Lack of inline PNG data is not proof that screenshots were not captured or exposed.
