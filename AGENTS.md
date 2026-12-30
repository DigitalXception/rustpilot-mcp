# rustpilot-mcp

A unified Windows accessibility MCP aggregator for `@harusame64/desktop-touch-mcp`, Windows DPAPI `blind_vault`, and a hard server-side `blind_mode` screenshot blocker behind OpenAI Secure MCP Tunnel. Follow [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and do not advance a stage until the current acceptance checks pass.

## Token discipline and stage gates

- Start a fresh `/new` session per stage. Read and update `docs/STAGE_STATUS.md` with the current gate, compact command/results evidence, and next action.
- Delegate multi-file reconnaissance to `scout`; request only paths and line numbers. Verify external GitHub flags and APIs before coding. Use one bounded task per worker and avoid duplicate exploration. Use `openai/gpt-6.1-terra` for boilerplate/tests, and explicitly select `openai/gpt-6.2-sol` for core security/systems work.
- Use `pi_messenger({ action: "work", autonomous: true })` for independent multi-task waves. Stop the wave when a worker reports a blocker. Require review against the stage gate. Use pi-boomerang (`/boomerang`) to collapse bounded subtasks to handoffs. Do not paste raw logs; keep summaries to outcome, changed paths, checks, and blockers.
- On the third identical consecutive failure, write `docs/BLOCKER_STAGE_N.md` and stop the stage immediately. Include the exact command, full sanitized error, and relevant OS/tool versions; redact secrets and keep the file local. Do not retry an unchanged failure just to reach the limit.

## Public-repository security

- Never commit `.env`, `.env.local`, `*.enc`, `*.key`, any filename matching `*vault*`, tunnel IDs, tokens, or personal credentials. Run `python scripts/secret_scan.py` after staging and before committing or pushing. Do not force-add ignored files.
- Never read, copy, print, or commit files from `%APPDATA%\tunnel-client\` or the protected `skydive-sdk` directory, the protected encrypted key file, API keys, or tokens. Do not import real secrets into tools, screenshots, prompts, logs, or tests. Use dummy-only fixtures.
- Keep accessibility transport on loopback. Route all downstream tool calls through the aggregator. Never bypass `blind_mode`, elevation consent, or the documented tunnel trust boundary.
