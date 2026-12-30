# rustpilot-mcp

Stage 0 scaffold for a Windows accessibility MCP aggregator. No MCP service, vault, tunnel, or elevation changes are deployed by this repository yet.

- [Architecture and acceptance gates](docs/ARCHITECTURE.md)
- [Stage status](docs/STAGE_STATUS.md)
- [Stage 0 setup report](docs/STAGE_0_REPORT.md)
- [Agent and public-repository rules](AGENTS.md)

Run `python -m unittest discover -s tests` to verify the repository's secret guard. Ordinary discovery skips the interactive Stage 1 checks. After staging changes, run `python scripts/secret_scan.py` before committing or pushing.

## Stage 1 live gate (Windows)

Use an unlocked, credential-free Windows test desktop. Close signed-in browser windows and apps displaying sensitive data before running the live tests. If testing Helium, use a clean test profile with no accounts or saved credentials. From the repository root in PowerShell, start the local runner with `./scripts/start_desktop_touch.ps1`, then run:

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

The enabled suite fails if it cannot verify the repository-owned runner. If Helium is not running, its check reports `SKIPPED_NOT_RUNNING` and the Helium gate remains unverified.
