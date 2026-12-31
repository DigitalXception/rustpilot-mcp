# Stage 2 live gate — exclusive Windows lab

**HOLD.** Procedure only, not authorization or evidence. Check [status](STAGE_STATUS.md) and the [supported boundary](STAGE_2_BOUNDARY.md).

## Provision before opting in

1. Get explicit approval for an exclusive disposable Windows x64 desktop or VM and independent observation. Use a fresh credential-free local profile, interactive and unlocked. Run everything under one non-elevated identity. No Session 0, saved sessions, clipboard history/sync, remote clipboard, recording, competing input or UAC changes. Hands off. The run **replaces and clears the clipboard**, sends keys, tests DPAPI and file export, and can return **unredacted pixels**. Dummy data only.
2. Protect the reviewed checkout, dependencies, PATH and scratch space from untrusted writes. Use private TEMP/TMP on fixed local storage outside Git without links. Use a fresh PowerShell without profiles, credentials, injection hooks, native-disable overrides, custom state paths or HTTP bearer.
3. Verify Git, Windows PowerShell, x64 Python **3.12**, x64 Node.js **22+** and x64 **Microsoft.WindowsDesktop.App 10.x** (not just the SDK/base runtime). Provide WinForms, console and Notepad fixtures; close **all** Notepad processes first.
4. Install the pinned launcher into `node_modules` (`npm ci --ignore-scripts --no-audit --no-fund`). Separately provision the **complete** `@harusame64/desktop-touch-mcp` **2.4.6** release from an approved setup host. Verify provenance and hashes against the reviewed inventory. Preserve dependencies and layout under `tmp/desktop-touch/releases/v2.4.6/` in the lab checkout. Check package identity/version, `dist/index.js`, `dist/engine/{native-engine,win32,screenshot-cache}.js`, `dist/tools/screenshot-response.js` and root `desktop-touch-engine.win32-x64-msvc.node`. The [emitter check](../tests/test_stage2_payload.py) and [Helium helper](../tests/helium_check.py) use that fixed layout. No shims or native fallbacks.
5. Install reviewed Helium at `%LOCALAPPDATA%\imput\Helium\Application\chrome.exe` (product `Helium`, company `The Helium Authors`). Leave it closed. The helper launches a disposable `about:blank` profile and checks the exact PID via Rust UIA. No CDP or existing browser; this native check is not MCP wire evidence.

## Owner desktop exception — 2026-12-30 blocker follow-up

The default remains an exclusive disposable lab. For the explicitly authorized owner-desktop run only, preserve existing Helium windows and tabs; the test may launch and clean up only its disposable profile. Keep the desktop unlocked and hands off, with no sensitive content visible, no other input or clipboard use, no tunnel, and no elevation changes. The clipboard is replaced and left empty; do not save or restore its prior contents. Do not proceed if these conditions, authorization or safe cleanup cannot be verified.

Use the isolated repository venv and `python -u -B` (never `-S`), with a unique temporary `RUSTPILOT_VAULT_PATH` outside the repository. First verify the complete offline suite, including dummy fixture write/delete. Run `.venv/Scripts/python.exe -u -B tests/stage2_live_gate.py --live`; the harness enforces a 90 s per-test limit and a 300 s gate budget. On timeout, stop and clean up only owned test processes. Verify both ports free before and after, zero 23847 listeners while Stage 2 is private, and only `127.0.0.1:23847` during T14. Observe new Notepad Application Popup Event 26 records over the whole run, including teardown; zero are allowed. Verify clipboard format count zero and no owned process survives. Run the secret scan with the same venv and flags.

A prior blocker recorded a repeated null-read instruction suffix, not a causal diagnosis. It did not recur in the [accepted run](STAGE_2_REPORT.md#accepted-local-gate-evidence). Do not adjust the clipboard exposure window on the basis of the suffix alone. Stop after any incomplete gate; this exception does not authorize a retry.

## Isolate Python

From the checkout root, use a fresh venv. Stage a reviewed wheel from this commit plus verified wheels for all resolved [dependencies](../pyproject.toml) in a private external directory, e.g. `C:\Stage2Lab\wheels`.

```powershell
$ErrorActionPreference = 'Stop'
$venv = 'C:\Stage2Lab\py312'
if (Test-Path -LiteralPath $venv) { throw 'Use a new venv' }
py -3.12 -m venv $venv
if ($LASTEXITCODE) { throw 'venv failed' }
$python = Join-Path $venv 'Scripts\python.exe'
& $python -m pip install --no-index --find-links C:\Stage2Lab\wheels --only-binary=:all: rustpilot-mcp
if ($LASTEXITCODE) { throw 'Install failed' }
& $python -m pip check
if ($LASTEXITCODE) { throw 'Dependency conflict' }
```

## Run locally, serially, without a tunnel

No tunnel at any phase. Start without an aggregator, runner, key-locker or forwarder. Check ports passively. On conflict or `RUSTPILOT_RETIRED_ENDPOINT_CONFLICT`, stop; never probe, reuse or kill an occupant. Only its owner may retire it. Stage 2 reserves loopback 23847 without listening (IPv4 and available IPv6); both backends use private inherited stdio.

[T14](../tests/test_stage2_aggregator.py) automatically starts and stops its own `-Stage1LabOnly` loopback 23847 runner **after** all Stage 2 aggregators shut down. Authorize this separate phase too. Never start it manually or set `RUSTPILOT_STAGE1_LIVE`. The [four inert checks](../tests/test_stage2_gate.py) exercise both race orders, timeout/restart, PNG accounting and timing, not the real backend.

In the same shell run each suite separately. No opt-in for inert checks. The [HTTP case](../tests/test_stage2_boundary.py) uses test ports, dummy authorization and a loopback relay. The privacy suite owns its stdio aggregator and temporary state.

```powershell
function Require-Cases($name, [int]$count) {
    @'
import sys, unittest
sys.path.insert(0, 'tests')
name, n = sys.argv[1], int(sys.argv[2])
loader = unittest.TestLoader()
suite = loader.loadTestsFromName(name)
if loader.errors or n < 1 or suite.countTestCases() != n:
    sys.exit('Missing or unexpected tests')
r = unittest.TextTestRunner(verbosity=2).run(suite)
if r.testsRun != n or not r.wasSuccessful() or r.skipped or r.expectedFailures:
    sys.exit('Incomplete or failed gate')
'@ | & $python -u -B - $name $count
    if ($LASTEXITCODE) { throw "Stop: $name" }
}
if (Get-NetTCPConnection | Where-Object { $_.LocalPort -in 23847,23848 }) { throw 'Port conflict' }
$initialPath = $env:Path
try {
    Remove-Item Env:RUSTPILOT_STAGE1_LIVE, Env:RUSTPILOT_STAGE2_LIVE, Env:RUSTPILOT_BOUNDARY_REAL -ErrorAction SilentlyContinue
    $env:Path = "$(Split-Path -Parent $python);$initialPath"
    $env:PYTHONPATH = 'src'
    $env:RUSTPILOT_DESKTOP_TOUCH_RELEASE = (Resolve-Path .\tmp\desktop-touch\releases\v2.4.6).Path
    Require-Cases test_stage2_gate 4
    $env:RUSTPILOT_BOUNDARY_REAL = '1'
    Require-Cases test_stage2_boundary.Boundary.test_real_backend_and_uia_on_exclusive_test_desktop 1
    Remove-Item Env:RUSTPILOT_BOUNDARY_REAL
    $env:RUSTPILOT_STAGE2_LIVE = '1'
    Require-Cases test_stage2_aggregator 7
} finally {
    $env:Path = $initialPath
    Remove-Item Env:PYTHONPATH, Env:RUSTPILOT_DESKTOP_TOUCH_RELEASE, Env:RUSTPILOT_STAGE2_LIVE, Env:RUSTPILOT_BOUNDARY_REAL -ErrorAction SilentlyContinue
}
```

Require **zero skips, errors or failures** in each: four inert tests, one real boundary case, T8–T14 together (7), and T14’s separate T1–T7 (7 including Helium). Verify names, not just totals.

## Evidence and teardown

- Check raw replies and stderr for leaks in memory **before** reducing results. Redacting a leak afterward does not fix it. Never save or forward frames, screenshots, transcripts, logs or clipboard/file contents. Flag **each** response over 8,000 bytes. Separate stdio line bytes, HTTP body bytes and local output.
- A fresh non-author must verify live **request → route → result**. Keep one private temporary receipt outside the checkout, at most 6 KB, starting with the short checkout revision (or `unverified`), runtime versions and sanitized command labels. Use the same record format for each phase: `UTC start/end | phase/case + correlation label | request method/tool, mode, symbolic target | actual process roles and transport | verified backend/route or blocked dispatch | result code, byte/token counts and safe assertions | Application Popup Event 26 query window and fresh count | cleanup: owned processes/windows, clipboard format count, listener addresses/counts, fixture removal`. Use process-role labels, not raw IDs. Record unavailable observations as `unverified`, not zero; distinguish the private phase, the T14 loopback route and inert checks. Omit headers, IDs, paths, canaries, UI text and pixels. Summary alone or missing evidence means HOLD.
- Verify fresh Rust UIA and target identity for direct and batch text, scoped explicit image only, single typed results and unchanged dispatch count for blind denials including indirect/concurrent calls. Check DPAPI, terminal redaction, owned paste, export rollback and clipboard failures. Separate real observations from inert checks.
- Check for Stage 2 cache files/references before the separate legacy phase; absence after cleanup alone proves nothing. Even on failure verify owned children/listeners and windows gone, clipboard empty, disposable profiles, exports and temporary state removed. Check metadata only. Never inspect or delete unrelated files. If uncertain, isolate the lab and notify its owner. Dispose of the lab including any legacy caches under the approved procedure.

**Separate deployment audit:** independently verify redacted live evidence through the actual approved tunnel: authorized ingress only to authenticated `127.0.0.1:23848/mcp`, no alternate/raw route or local network access to either backend. The relay cannot prove this. Do not inspect or start a tunnel, change elevation or advance stages here.
