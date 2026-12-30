# Architecture and stage gates

`rustpilot-mcp` is a Windows accessibility MCP aggregator. OpenAI Secure MCP Tunnel will expose the local aggregator, never the upstream accessibility server directly. Stage 0 is scaffolding; the four stages below are planned, not deployed.

## Stage 1 — Verify the local accessibility server

- Prerequisites: Node.js 22 or newer and the .NET 10 Desktop Runtime x64. Verify the desktop runtime, not just the SDK or base runtime.
- Run `@harusame64/desktop-touch-mcp` locally via Streamable HTTP at `http://127.0.0.1:23847/mcp`. Verify MCP initialization and tool discovery; refuse non-loopback binding.
- Gate: an automated suite verifies Helium Browser UI Automation (UIA), a benign PowerShell `terminal` command, a deterministic `batch`/macro, and the configured token tier using credential-free evidence. Use a test browser/window and fail if a required check is skipped.

## Stage 2 — Build and enforce the local privacy boundary

- Build the Python FastMCP aggregator in `src/rustpilot_mcp/`. Proxy the verified accessibility server and add `blind_vault` backed by Windows DPAPI `CryptProtectData` in the current user's context. Store ciphertext at <code>%APPDATA%\rustpilot-vault\vault&#46;enc.json</code>, outside Git.
- Support capture, list, copy, blind-paste, write-env, and delete. Return status and approved metadata only. Do not return plaintext in MCP results, telemetry, exceptions, transcripts, or test artifacts. Treat OS clipboard and file destinations as explicit disclosure surfaces; test cleanup and constrain destinations.
- Enforce the `blind_mode` lock server-side before dispatch. While active, deny every screenshot/image tool call, including aliases and nested batch/macro calls. Fail closed when the tool's image behavior is unknown; prevent concurrent calls and mode changes from bypassing the lock. The upstream service is private and must not be an alternate MCP route.
- Gate: automated dummy-secret privacy/leak tests cover denied image routes and indirect or concurrent dispatch, text channels, clipboard/file side effects, DPAPI round trips, and failure paths. Have an independent security reviewer verify the results.

## Stage 3 — Launch elevated and wire up the tunnel

- Add a least-privilege elevated Windows Scheduled Task launcher and Desktop shortcut. Document Option B: an explicit, separately approved UAC Secure Desktop toggle with a rollback script. Preserve the default when approval is absent; verify the original setting can be restored.
- Wire the existing `tunnel-client.exe` to the aggregator. Read the tunnel ID from Git-ignored `.env.local` at runtime; never hardcode, echo, or commit it. Keep tunnel-client installation files and credentials out of the repository and out of agent inspection.
- Gate: verify Scheduled Task and shortcut behavior; `/healthz` reports liveness and `/readyz` verifies usable dependencies using non-sensitive responses. Verify failure on an unavailable upstream and confirm the upstream port is not tunneled. Check rollback using the approved test setup.

## Stage 4 — Verify the voice-approved workflow

- Add Dot's permanent voice-approval prompt. Require explicit user approval before approved secret-related side effects; denial or ambiguity must cause no action.
- Gate: perform an end-to-end blind-creation test with a dummy secret through the voice and tunnel path. Verify approval, denial, screenshot blocking, absence of plaintext from model-visible channels, and cleanup. Do not use a real secret.
