# Stage 0 report

**GitHub:** [DigitalXception/rustpilot-mcp](https://github.com/DigitalXception/rustpilot-mcp) — public, branch `main`. `gh auth status` confirmed authentication to `github.com`; no `gh auth login` was required.

## Environment

| Component | Detected version |
| --- | --- |
| OS | Windows 11 Home x64, 10.0.26300 (build 26300) |
| Pi | 1.12.0 |
| Node.js / npm | v24.22.0 / 11.19.1 |
| Python | 3.12.10 |
| Git / GitHub CLI | 2.56.0.windows.4 / 2.103.3 |
| .NET | Microsoft.NETCore.App 3.1.32 x64 only; no SDK or Windows Desktop Runtime detected |

**Stage 1 prerequisite:** Install the .NET 10 Desktop Runtime x64. Node already meets Stage 1's minimum.

## Pi extension verification

| Package | Version | Verified registered command |
| --- | --- | --- |
| `pi-messenger` | 0.15.2 | `/messenger` |
| `pi-subagents` | 0.91.0 | `/subagents-doctor` |
| `pi-boomerang` | 0.7.0 | `/boomerang` |
| `pi-rtk-optimizer` | 0.9.0 | `/rtk` |
| `pi-web-access` | 0.49.0 | `/websearch` (already installed) |
| `pi-smart-compact` | 11.2.0 | `/smart-compact` |

Verified package manifests, Pi package inventory, and fresh project RPC startup without a model call. `/subagents-doctor` discovered all four project agents with no invalid-agent diagnostics. An isolated Pi RPC startup expanded the researcher's configured home-relative extension path and registered `/websearch` with ambient extensions disabled. No researcher model run or live web query was needed for this wiring check. Pi 1.12.0 and Node v24.22.0 passed the smart-compact install gate. The installed RTK extension uses its fallback when the optional `rtk` executable is absent; command rewriting was not verified. Its published Pi peer range does not include 1.12.0, though the command registered successfully.

The existing local `pi-interactive-subagents` package registered competing tool names. `pi-subagents` was installed project-locally (`pi install npm:pi-subagents --local`); the machine-local `.pi/settings.json` filters the legacy extension only here. Other projects retain their original subagent setup. This compatibility override is not published. `~/.pi/agent/pi-messenger.json` configures auto-registration, the 600-second stuck notification, verified model IDs, and automatic review capped at three iterations. The project Crew config also stops waves on a blocked task.

## OpenAI model routing

Pi's `--list-models openai` and RPC `get_available_models` verified the selected IDs. Catalog entries were checked, not billed inference or service tiers.

| Role | Pi model | Scope |
| --- | --- | --- |
| Planner / orchestrator | `openai/gpt-6.2-sol` | Plans and coordinates stages |
| Worker | `openai/gpt-6.1-terra` | Boilerplate and tests |
| Worker override | `openai/gpt-6.2-sol` | Core security and systems work |
| Scout | `openai/gpt-6-luna` | Fast read-only reconnaissance |
| Reviewer | `openai/gpt-6.2-sol` | Stage gates and change review |
| Researcher | `openai/gpt-6-luna` | Primary-source GitHub CLI and API verification |
| Stage 2 reviewer option | `openai/gpt-6.2-astra` | Available; opt in for security review |

Catalog also listed the exact requested fallback IDs `openai/gpt-6.1-sol` and `openai/gpt-5.6-luna`. On this installation all first-choice role models were available.

## Secret guard

Command: `python scripts/secret_scan.py`

```text
PASS: scanned 13 Git index entries and their tracked working copies; no secret markers found.
```

The scan checks staged blobs and tracked working copies; it does not certify untracked content or prior history. Synthetic tests exercise pass/fail behavior without using credentials.

## Before Stage 1

Run `/reload`, or restart Pi in `<USERPROFILE>\rustpilot-mcp` and start a fresh `/new` session. Approve this project's Pi settings if prompted, then paste the Stage 1 prompt. Do not start Stage 2 until Stage 1 verification passes.
