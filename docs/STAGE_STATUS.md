# Stage status

| Stage | Status | Evidence / next gate |
| --- | --- | --- |
| 0 | Scaffolded | [Stage 0 report](STAGE_0_REPORT.md); pass the staged secret scan before publishing. |
| 1 | PASS · reviewer SHIP | [Stage 1 report](STAGE_1_REPORT.md): owned loopback 2.4.6, T1–T7 live 7/7 in 7.737 s, zero skips. T5 `PASS_RUST_UIA` on PID-bound disposable Helium, no CDP. |
| 2 | HOLD · step 2 implementation | [Boundary and evidence](STAGE_2_BOUNDARY.md). Private pipes, fresh Rust text, capture-cache suppression and single-copy results tested with inert fixtures. [Earlier audit/report](STAGE_2_REPORT.md) does not establish the new boundary. Exclusive desktop and actual tunnel evidence are outstanding. |
| 3 | Blocked | Do not begin until Stage 2 is independently verified and accepted. |
| 4 | Not started | Require a verified Stage 3 launch and tunnel before the dummy-secret voice test. |

### Stage 2 HOLD, step 2

- Started at `e5f792d4f315143ec272e1f7854840f183c0015f`. Applied the path-hygiene patch from `e198c3b79ac12b5b18a0ac40cdb03944859413cb` as `ffdebe478147e6022b4a61bc2cbb6f20c5c934a8`; `python -m unittest discover -s tests -p test_secret_scan.py -q` — 9 tests OK.
- Git Bash, Windows, Python 3.12.10, Node 24.22.0: `env -u RUSTPILOT_STAGE1_LIVE -u RUSTPILOT_STAGE2_LIVE -u RUSTPILOT_BOUNDARY_REAL PYTHONPATH=src python -m unittest discover -s tests -v` — 37 succeeded, 15 live skips (31.025 s). Includes the offline 2.4.6 pure emitter check. Fixed a Windows fixture directory race by waiting for graceful child shutdown. Focused `env -u RUSTPILOT_STAGE1_LIVE -u RUSTPILOT_STAGE2_LIVE -u RUSTPILOT_BOUNDARY_REAL PYTHONPATH=src python -m unittest discover -s tests -p test_stage2_payload.py -v` — 11 succeeded.
- `node --check src/rustpilot_mcp/native_observe.mjs && node --check src/rustpilot_mcp/capture_guard.mjs && node --check src/rustpilot_mcp/no_capture_cache.mjs`; `git diff --cached --check`; staged `python scripts/secret_scan.py`.
- Authenticated fixture HTTP JSON-RPC body bytes: 14-tool discovery 6,078 (input schemas alone 2,218 compact B), empty vault list 109, default native shim text 258, synthetic 1×1 inline PNG with metadata 329, OCR 195, unknown tool 156, invalid request arguments 194, blind denial 260. No fixture response over 8,000 B. These are not size limits or real desktop evidence.
- Next: independent review, then only with authorization retire the existing 23847 listener and obtain an exclusive dummy desktop for the live privacy, capture-retention and private-backend regression. Separately require independent redacted actual tunnel route evidence. No desktop, clipboard, deployed service, existing listener or tunnel was used for step 2.

### Stage 2 HOLD, step 1 (historical)

- Starting reference: `15c52d78ecd6bee5832cc38712ff358cedd7a24b`.
- Inert verification (Git Bash on Windows, Python 3.12): `env -u RUSTPILOT_STAGE1_LIVE -u RUSTPILOT_STAGE2_LIVE -u RUSTPILOT_BOUNDARY_REAL PYTHONPATH=src python -m unittest discover -s tests -v` — 23 passed, 15 gated live skips (13.853 s). `node --check src/rustpilot_mcp/native_observe.mjs`, PowerShell parse of `scripts/start_desktop_touch.ps1`, `git diff --check`, and staged `python scripts/secret_scan.py`.
- Gate remains closed. No exclusive dummy desktop is available. Keep the pre-existing `127.0.0.1:23847` listener untouched until its authorized owner can retire it. Next: finish offline remediation under HOLD; then obtain exclusive test desktop, independently verify the live local boundary/privacy regression, and separately verify actual authorized tunnel routing. Do not begin Stage 3 from the local fixture result.
