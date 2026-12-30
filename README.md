# rustpilot-mcp

Stage 0 scaffold for a Windows accessibility MCP aggregator. No MCP service, vault, tunnel, or elevation changes are deployed by this repository yet.

- [Architecture and acceptance gates](docs/ARCHITECTURE.md)
- [Stage status](docs/STAGE_STATUS.md)
- [Stage 0 setup report](docs/STAGE_0_REPORT.md)
- [Agent and public-repository rules](AGENTS.md)

Run `python -m unittest discover -s tests` to verify the repository's secret guard. After staging changes, run `python scripts/secret_scan.py` before committing or pushing.
