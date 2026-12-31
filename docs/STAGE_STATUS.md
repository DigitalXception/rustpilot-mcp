# Stage status

| Stage | Status | Evidence / next gate |
| --- | --- | --- |
| 0 | Scaffolded | [Stage 0 report](STAGE_0_REPORT.md); pass the staged secret scan before publishing. |
| 1 | PASS · reviewer SHIP | [Stage 1 report](STAGE_1_REPORT.md): owned loopback 2.4.6, T1–T7 live 7/7 in 7.737 s, zero skips. T5 `PASS_RUST_UIA` on PID-bound disposable Helium, no CDP. |
| 2 | PASS (Ready for Stage 3) | [Accepted local gate](STAGE_2_REPORT.md#accepted-local-gate-evidence); independent reviewer SHIP. |
| 3 | Ready · not started | Prove the deployed tunnel cannot bypass the verified local boundary. |
| 4 | Not started | Require a verified Stage 3 launch and tunnel before the dummy-secret voice test. |

### Provisioning setup — independent setup-only SHIP; Stage 3 not started

- `.venv/Scripts/python.exe -u -B -m unittest discover -s tests -p test_safe_push.py -v` — 14 passed in 35.477 s. `.venv/Scripts/python.exe -u -B -m unittest discover -s tests -q` with live flags unset — 71 passed, 15 expected skips, zero failures (86 total, 70.363 s). Receipts: `%TEMP%/rp-commander-review-v3-recovery-guards.json` and `%TEMP%/rp-commander-review-v3-recovery-offline.json`.
- The active, nonredirected `.git/hooks/pre-push` matched the prior repo-managed shim before refresh; `sh -n scripts/pre-push` passed and installed bytes match the repo shim. Receipt: `%TEMP%/rp-commander-review-v3-recovery-hook.json`. Fresh strategist launch `0f5ae08f-03d9-4211-9ef5-007325a17ae3` verified `openai/gpt-6.3-astra` at medium effort. Independent reviewer verdict: **SHIP for setup only**; no publication or provisioning attempted.
- Historical publication **HOLD**: trusted-base receipt `%TEMP%/rp-commander-review-v2-base.json` records `15c52d78ecd6bee5832cc38712ff358cedd7a24b`. Prior redacted receipts `%TEMP%/rp-step1-history-hylznzxy.jsonl`, `%TEMP%/rp-step1-classify-9ap1qagd.jsonl`, and `%TEMP%/rp-step1-profile-2ffzd8e4.jsonl` record an unresolved `literal_profile_path` finding. No new history inspection, pass, or waiver.
- Next: retain the setup-only review record with `%TEMP%/rp-commander-review-v3.patch` and its receipts. Do not publish or advance Stage 3. Stage 3 requires separate consent and live acceptance evidence.

### Stage 2 PASS (Ready for Stage 3)

- `env -u RUSTPILOT_STAGE1_LIVE -u RUSTPILOT_STAGE2_LIVE -u RUSTPILOT_BOUNDARY_REAL -u RUSTPILOT_VAULT_PATH .venv/Scripts/python.exe -u -B -m unittest discover -s tests -v` — 57 passed, 15 expected skips, 0 failures/errors (34.421 s). `.venv/Scripts/python.exe -u -B -m unittest discover -s tests -p test_stage2_owned_job.py -v` — exit 0, both cleanup subtests, 0.304 s; independently verified.
- `.venv/Scripts/python.exe -u -B tests/stage2_live_gate.py --live` — exit 0 in 73.266 s wall, all live phases and nested Stage 1 passed without skips. Receipt: `%TEMP%/rp-stage2-receipt-u2nawtyh/timings.jsonl`. Correlated fresh Rust UIA response over aggregator stdio and exclusive T14 loopback samples verified.
- Post-teardown gate: zero new processes, listeners, clipboard formats and Event 26 records in both channels; isolated fixture removed. Historical failures did not recur. Next: Stage 3 deployed-tunnel non-bypass proof, not covered by Stage 2.

### Historical Stage 2 HOLD — fresh owner-desktop follow-up

- `git status -sb`, `git rev-parse --short HEAD`, and `git diff --stat` were separately denied by the shell guard. None was rerouted; revision and index remain unverified. No staging or commit was attempted.
- `env -u RUSTPILOT_STAGE1_LIVE -u RUSTPILOT_STAGE2_LIVE -u RUSTPILOT_BOUNDARY_REAL -u RUSTPILOT_VAULT_PATH .venv/Scripts/python.exe -u -B -m unittest discover -s tests -q` — 71 tests, 15 expected live skips, zero failures (34.868 s).
- `env RUSTPILOT_STAGE2_LIVE=1 RUSTPILOT_DESKTOP_TOUCH_RELEASE=tmp/desktop-touch/releases/v2.4.6 PYTHONPATH='src;tests' .venv/Scripts/python.exe -u -B -m unittest test_stage2_aggregator.Live.test_T12_paste -q` — one real unmodified Notepad trial succeeded (3291.27 ms; 2082 B, 521 estimated text tokens). Adjacent one-minute System/Application Popup Event 26 queries each returned 0; these are not timestamp-pinned per-trial evidence. Passive `Get-NetTCPConnection` checks found no entries on 23847/23848 before or after. The guard denied the controlled wider-wait WinForms/Notepad trial wrapper and targeted T3 Stage1LabOnly wrapper; neither was rerouted. T12 root cause remains inconclusive; T3 and live gate readiness remain unverified.
- `env -u RUSTPILOT_VAULT_PATH .venv/Scripts/python.exe -u -B scripts/secret_scan.py` — clean, 50 index entries and tracked working copies. Next: obtain allowed execution for the two targeted diagnostics, then (only if ready) record one clean live gate with the [unified receipt](STAGE_2_LIVE_GATE.md#evidence-and-teardown) for review. No T1–T14 gate or acceptance claimed.

### Stage 2 HOLD — owner-desktop preparation (2026-12-30)

- `env -u RUSTPILOT_STAGE1_LIVE -u RUSTPILOT_STAGE2_LIVE -u RUSTPILOT_BOUNDARY_REAL -u RUSTPILOT_VAULT_PATH .venv/Scripts/python.exe -u -B -m unittest discover -s tests -q` — final offline run: 71 tests, 56 passed, 15 expected live skips, 0 failures (34.173 s). A separate isolated temporary DPAPI dummy fixture verified `.env` export, vault deletion, and directory cleanup without clipboard use.
- `.venv/Scripts/python.exe -u -B scripts/secret_scan.py` — standalone follow-up scan checked 50 Git index entries and their tracked working copies; no secret markers. Pending diff, index check, and baseline lookup were denied by the shell guard; no staging performed.
- T3 diagnostics were sanitized, not a verified fix. The T12 Event 26 cause remains unresolved. No clean T1–T14 run, live metrics, or independent request → route → result evidence. Next: isolate T12 and T3, then obtain one clean local gate and independent review. No Stage 3 advancement; actual tunnel proof remains a separate Stage 3 requirement.

### Stage 2 HOLD, step 3

- Audit follow-up from `49d697a`: T14 now checks a complete seven-case numeric receipt and flags each individual Stage 1 response over 8,000 B, not aggregate subprocess output. Size is the JSON body or the matched SSE event including framing. Flags alone do not fail the gate. Missing/malformed receipts or skipped cases fail. No live T14 execution verified.
- `env -u RUSTPILOT_STAGE1_LIVE -u RUSTPILOT_STAGE2_LIVE -u RUSTPILOT_BOUNDARY_REAL PYTHONPATH=src python -m unittest discover -s tests -p test_stage2_nested_meter.py -v` — 2 succeeded (0.025 s); synthetic 8,000 B unflagged, 8,001 B and 12,000 B JSON plus one multiline SSE event flagged, no payload forwarded. Same command without `-p test_stage2_nested_meter.py` — 71 tests, 56 succeeded, 15 live skips (34.016 s). `git diff --check`, `git diff --cached --check`, staged `python scripts/secret_scan.py` (50 entries). Independent recheck pending.

- Base `242953c5acba2c7cabc5a6acaf55eaa2be5a737b`. Integrated `fe524687` and `643ba178` as `23a0fde` (updated dead cached child expectation to current conservative quarantine; added disposable timeout cleanup). Harness `14c74af`; runbook `791ede1b` integrated as `ea61918` with pinned counts. No production changes.
- Windows, Git Bash, Python 3.12.10, Node 24.22.0: `env -u RUSTPILOT_STAGE1_LIVE -u RUSTPILOT_STAGE2_LIVE -u RUSTPILOT_BOUNDARY_REAL PYTHONPATH='src;tests' python -m unittest -v test_blind_gate_state test_stage2_upstream test_stage2_gate` — 17 succeeded, zero skips (3.007 s). The [runbook](STAGE_2_LIVE_GATE.md) PowerShell examples parsed; ran only its inert `Require-Cases test_stage2_gate 4` function with Python on PATH, `PYTHONPATH=src` and live flags unset — 4 succeeded, zero skips (2.931 s).
- `env -u RUSTPILOT_STAGE1_LIVE -u RUSTPILOT_STAGE2_LIVE -u RUSTPILOT_BOUNDARY_REAL PYTHONPATH=src python -m unittest discover -s tests -v` — 69 tests, 54 succeeded, 15 live skips (34.109 s). Two forced orders, one injected post-write deadline, clean restart and no replay through actual stdio with inert children. T10 fixture maximum 988 B; no MCP response flagged over 8,000 B. `git diff --cached --check` and `python scripts/secret_scan.py` after staging; scan covers 49 entries and tracked working copies.
- Next: fresh independent review. No authorized exclusive desktop; no real UI, clipboard, existing 23847 listener or tunnel touched. Unverified: T1–T14 zero-skip regression, real private backend/Rust UIA and authenticated HTTP route, real capture non-retention and cleanup, DPAPI/clipboard/file behavior, live timings, and separately the actual authorized tunnel route. Only the owner may retire the existing listener. Require independent redacted live request → route → result verification. No Stage 3.

### Stage 2 HOLD, step 2 (historical)

- Started at `e5f792d4f315143ec272e1f7854840f183c0015f`. Applied the path-hygiene patch from `e198c3b79ac12b5b18a0ac40cdb03944859413cb` as `ffdebe478147e6022b4a61bc2cbb6f20c5c934a8`; `python -m unittest discover -s tests -p test_secret_scan.py -q` — 9 tests OK.
- Git Bash, Windows, Python 3.12.10, Node 24.22.0: `env -u RUSTPILOT_STAGE1_LIVE -u RUSTPILOT_STAGE2_LIVE -u RUSTPILOT_BOUNDARY_REAL PYTHONPATH=src python -m unittest discover -s tests -v` — 37 succeeded, 15 live skips (31.025 s). Includes the offline 2.4.6 pure emitter check. Fixed a Windows fixture directory race by waiting for graceful child shutdown. Focused `env -u RUSTPILOT_STAGE1_LIVE -u RUSTPILOT_STAGE2_LIVE -u RUSTPILOT_BOUNDARY_REAL PYTHONPATH=src python -m unittest discover -s tests -p test_stage2_payload.py -v` — 11 succeeded.
- `node --check src/rustpilot_mcp/native_observe.mjs && node --check src/rustpilot_mcp/capture_guard.mjs && node --check src/rustpilot_mcp/no_capture_cache.mjs`; `git diff --cached --check`; staged `python scripts/secret_scan.py`.
- Authenticated fixture HTTP JSON-RPC body bytes: 14-tool discovery 6,078 (input schemas alone 2,218 compact B), empty vault list 109, default native shim text 258, synthetic 1×1 inline PNG with metadata 329, OCR 195, unknown tool 156, invalid request arguments 194, blind denial 260. No fixture response over 8,000 B. These are not size limits or real desktop evidence.
- Next: independent review, then only with authorization retire the existing 23847 listener and obtain an exclusive dummy desktop for the live privacy, capture-retention and private-backend regression. Separately require independent redacted actual tunnel route evidence. No desktop, clipboard, deployed service, existing listener or tunnel was used for step 2.

### Stage 2 HOLD, step 1 (historical)

- Starting reference: `15c52d78ecd6bee5832cc38712ff358cedd7a24b`.
- Inert verification (Git Bash on Windows, Python 3.12): `env -u RUSTPILOT_STAGE1_LIVE -u RUSTPILOT_STAGE2_LIVE -u RUSTPILOT_BOUNDARY_REAL PYTHONPATH=src python -m unittest discover -s tests -v` — 23 passed, 15 gated live skips (13.853 s). `node --check src/rustpilot_mcp/native_observe.mjs`, PowerShell parse of `scripts/start_desktop_touch.ps1`, `git diff --check`, and staged `python scripts/secret_scan.py`.
- Gate remains closed. No exclusive dummy desktop is available. Keep the pre-existing `127.0.0.1:23847` listener untouched until its authorized owner can retire it. Next: finish offline remediation under HOLD; then obtain exclusive test desktop, independently verify the live local boundary/privacy regression, and separately verify actual authorized tunnel routing. Do not begin Stage 3 from the local fixture result.
