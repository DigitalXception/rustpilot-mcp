# Stage status

| Stage | Status | Evidence / next gate |
| --- | --- | --- |
| 0 | Scaffolded | [Stage 0 report](STAGE_0_REPORT.md); pass the staged secret scan before publishing. |
| 1 | PASS · reviewer SHIP | [Stage 1 report](STAGE_1_REPORT.md): owned loopback 2.4.6, T1–T7 live 7/7 in 7.737 s, zero skips. T5 `PASS_RUST_UIA` on PID-bound disposable Helium, no CDP. |
| 2 | HOLD · step 1 implementation | [Boundary and evidence](STAGE_2_BOUNDARY.md). Private child stdio, retired-port guard, authenticated local HTTP, and fresh Rust text-only routes tested with inert fixtures. [Earlier audit/report](STAGE_2_REPORT.md) does not establish the new boundary. Exclusive desktop and actual tunnel evidence are outstanding. |
| 3 | Not started | Next gate: verify the elevated launcher, tunnel and health checks, and any separately approved rollback. |
| 4 | Not started | Require a verified Stage 3 launch and tunnel before the dummy-secret voice test. |

### Stage 2 HOLD, step 1

- Starting reference: `15c52d78ecd6bee5832cc38712ff358cedd7a24b`.
- Inert verification (Git Bash on Windows, Python 3.12): `env -u RUSTPILOT_STAGE1_LIVE -u RUSTPILOT_STAGE2_LIVE -u RUSTPILOT_BOUNDARY_REAL PYTHONPATH=src python -m unittest discover -s tests -v` — 23 passed, 15 gated live skips (13.853 s). `node --check src/rustpilot_mcp/native_observe.mjs`, PowerShell parse of `scripts/start_desktop_touch.ps1`, `git diff --check`, and staged `python scripts/secret_scan.py`.
- Gate remains closed. No exclusive dummy desktop is available. Keep the pre-existing `127.0.0.1:23847` listener untouched until its authorized owner can retire it. Next: finish offline remediation under HOLD; then obtain exclusive test desktop, independently verify the live local boundary/privacy regression, and separately verify actual authorized tunnel routing. Do not begin Stage 3 from the local fixture result.
