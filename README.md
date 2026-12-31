# rustpilot-mcp

Windows accessibility MCP aggregator. Stage 2 passed its local gate and is ready for Stage 3. No tunnel or elevation setup is deployed by this repository.

- [Architecture and acceptance gates](docs/ARCHITECTURE.md)
- [Stage status](docs/STAGE_STATUS.md)
- [Supported Windows transport and privacy boundary](docs/STAGE_2_BOUNDARY.md)
- [Stage 2 local live gate and evidence requirements](docs/STAGE_2_LIVE_GATE.md)
- [Agent and public-repository rules](AGENTS.md)

Run `python -m unittest discover -s tests` after installing the project to verify the secret guard and inert regressions. Ordinary discovery skips live desktop and clipboard checks. After staging changes, run `python scripts/secret_scan.py` before committing or pushing.

## Stage 1 live gate (Windows)

Use an exclusive, unlocked, credential-free Windows test desktop with no tunnel or aggregator running. The old raw HTTP listener is for this lab only, not the supported deployment. If testing Helium, use a clean test profile with no accounts or saved credentials. From the repository root in PowerShell, start the local runner with `./scripts/start_desktop_touch.ps1 -Stage1LabOnly`, then run:

```powershell
. ./scripts/resolve_python.ps1
$env:RUSTPILOT_STAGE1_LIVE = '1'
try {
    & (Get-StagePython) -m unittest discover -s tests -p test_stage1_desktop_touch.py -v
} finally {
    Remove-Item Env:RUSTPILOT_STAGE1_LIVE
    ./scripts/stop_desktop_touch.ps1
}
```

The enabled suite fails if it cannot verify the repository-owned runner. The Helium check uses a disposable profile and does not attach to existing browser tabs. The gate is unverified if the fixture cannot run.
