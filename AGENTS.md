# rustpilot-mcp

Follow `docs/ARCHITECTURE.md`. Start each stage with `/new`; read/update `docs/STAGE_STATUS.md` with gate, exact commands, compact results and next action. Advance only after acceptance.

- Acceptance requires independent verification of redacted request, route and result evidence from a live MCP call through the actual transport and backend. A reported PASS, mocks or tests alone do not count.
- Verify external GitHub flags/APIs against primary sources before coding. Launch core security/systems workers with `openai/gpt-6.2-sol`.
- On the third identical consecutive failure, stop the stage and write local `docs/BLOCKER_STAGE_N.md`: exact command, full sanitized error and relevant OS/tool versions. Never retry just to hit the limit.
- Flag each tool response over 8,000 bytes. Keep schemas minimal; don't duplicate data in text and `structuredContent`.

## Publishing

- Ordinary workers never push or publish. Only a separately designated repo-local `publisher` may publish, after a fresh independent reviewer has issued `SHIP` for the exact outgoing commits and the user explicitly authorizes publishing that revision. No standing approval. Use only `scripts/safe_push.ps1`; no direct push, force, bypass, or broader ref. Stop on any mismatch or failure.

## Security

- Never read, copy, print or commit files from `%APPDATA%\tunnel-client\` or the protected `skydive-sdk` directory, the protected encrypted key file, API keys or tokens. Keep real secrets out of tools, screenshots, prompts, logs and tests; use dummy fixtures only.
- Never commit `.env`, `.env.local`, `*.enc`, `*.key`, `*vault*` files, tunnel IDs, tokens or personal credentials. Don't force-add ignored files. Run `python scripts/secret_scan.py` after staging and before committing or pushing.
- Keep accessibility transport on loopback and route all downstream calls through the aggregator. Never bypass server-side `blind_mode` screenshot blocking, elevation consent or the documented tunnel trust boundary.
