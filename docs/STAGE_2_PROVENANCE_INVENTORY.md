# Stage 2 local provenance inventory — unreviewed, incomplete gate

This is an owner-requested local inventory, not a reviewed upstream provenance baseline or live-gate acceptance. Baseline commit: `78806dfc200540e7b82f3bf148051e9febf2452f`. The runbook does not enumerate eight fixture paths. The deterministic fallback below covers every tracked `tests/*stage2*` and `scripts/*stage2*` path, plus the named Helium and nested Stage 1 helpers, launcher, scanner, and the blind-gate and PNG fixture tests. This selection does not claim a complete transitive dependency inventory.

## Local package and Helium observations

Previously measured in this work session, not independently verified against an approved release artifact: repository `package.json` and `package-lock.json` pin `@harusame64/desktop-touch-mcp` 2.4.6; installed launcher metadata and local release metadata report the same name and version. The release is at `tmp/desktop-touch/releases/v2.4.6/`. `dist/index.js` SHA-256: `df60f2fd9aaba4847baa7272cdc6304eac6d596529d70a3c737288b1977122d0`; `desktop-touch-engine.win32-x64-msvc.node` SHA-256: `e6a75040cb58be2c453f965cb373e6176034dc8f170fc1042da7f94f742a5585`. Metadata agreement and measured hashes do not prove package integrity or provenance against the lockfile tarball.

The owner designated the installed Helium as the initial baseline. Previously observed `%LOCALAPPDATA%/imput/Helium/Application/chrome.exe`: file version `0.23.4.1`, product version `159.0.8154.112`, product `Helium`, company `The Helium Authors`, Authenticode status `Valid`, SHA-256 `2a70ddcd030b8ab20983d1ede427cc712d4d1ecc5e2f944adadcb8f9588d460b`. Signature status is not an independent publisher or supply-chain audit.

## Tracked files

This table preserves the **pre-instrumentation comparison snapshot**. Its working-copy comparisons do not describe the candidate receipt instrumentation or its offline tests; those test-file changes are separate from this baseline. Blob IDs and SHA-256 are for raw baseline Git blob bytes. `exact` means working bytes equal the blob. `CRLF checkout` means working bytes differ only by CRLF line endings: each affected path has unspecified Git `text` and `eol` attributes and local `core.autocrlf=true`. Both baseline and working bytes were checked using the repository scanner's marker rules, with zero matches; this is not proof of absence of every possible secret.

| Path | Git blob | Baseline SHA-256 | Working comparison |
| --- | --- | --- | --- |
| `scripts/secret_scan.py` | `0dca26f839e32a7812e1577c1ba804d39901f5fb` | `fe523f3720c26c81f29a519c0f0184cd833c8c9cddec1e946c6e568a18f5951b` | CRLF checkout |
| `scripts/start_desktop_touch.ps1` | `c4879fde93051a5ea10cd603dcbc1c4a7554af73` | `ae857cb7b1d1823e0834c937bc29d32c424d54d735dd4e1f549c9e684967c5cf` | exact |
| `tests/helium_check.py` | `5882dec0ea65f13ba23aa7521dbb29f4d96b1d5e` | `1b710e7ee37d7ef95d9568d17f3eb6045eb0aeccfc27bfb3fd3962eb113f063b` | exact |
| `tests/stage1_scratch.ps1` | `d4b458f35652a334307058f65a5052d529d1ccb0` | `4a37d1ff407347da7025d5205085d0f54e2e24e383416686c8e3b1299617f126` | exact |
| `tests/stage2_gate_driver.py` | `1f5033773a8b0baa68f88561d034973374a660d9` | `c44cdc5330e08e96fa6dd04e307a265f9307c368d8074f8bc2795852e295fc38` | exact |
| `tests/stage2_live_diagnostics.py` | `801d6847628402ea85f54e13296e18a3e0de6a76` | `2656c5cb1e7d0cb36ab964b0ee1b72a502d6ddf1e0cc2c568d59830060218be9` | exact |
| `tests/stage2_live_gate.py` | `ced1221a30b34190f768dc89d8fd393e3676105a` | `d3b941f746c04e2fa1ce7847ac1529acd2da5a9c23dbd2336154227683ddce7a` | CRLF checkout |
| `tests/stage2_live_support.py` | `24542d502e10bcbb31deae43f40dd9c2bb0dba5b` | `717c4427ef5fbae246cfd6501b3f9bd3ee12709739c298df120b102794a4ed7e` | CRLF checkout |
| `tests/stage2_owned_job.py` | `cb2f871e0627ff972a27bb9ab5c504df4fab087e` | `fbbd60f6eaf7d283dd781194ff164e23595282ccac90ee6d6e8dd4f01e7b43dd` | exact |
| `tests/stage2_receipts.py` | `b1dede96cb7c94bc507a9b5493bbe00b7d7fdf7a` | `18f02dfb6ec34f81bd563e50b791f6be702486b996271b5e758a509bc85a8d8b` | CRLF checkout |
| `tests/test_blind_gate_state.py` | `bcef2673645482b57ed86e3e4f24d52f0c4ad723` | `d32e213faa44e0aec20e4bb6c2c16f262f2892347f2e088707ba0ac93792adf9` | CRLF checkout |
| `tests/test_png_validation.py` | `02b07c9572cc1dc05e9f3886f21f8083455cbafe` | `4f8746c8b73789d810c92b9711e51a113d7b1a963b52a2cd27e8fed86929e39f` | exact |
| `tests/test_stage1_desktop_touch.py` | `77bf412c064812f2b3bda1755e9f90166bfa37ea` | `4781d015d6360564f641b93d2719986907d8d3dad5c41183bd3ca6f1fe8c2370` | CRLF checkout |
| `tests/test_stage2_aggregator.py` | `4e6b33d727adc860c00dc68b1e5da72322fabbfc` | `cdfab2368474fefe2ef1cbc5b2de91309da6481566ee2dc2fa9695f401f5b5dc` | CRLF checkout |
| `tests/test_stage2_boundary.py` | `a0628d66759c237b028bdf08198d41c3ea62c37a` | `e621c554381d6ff840b5e4f9484600934e223b8cd25b6d0bbff5ee3ebe906af2` | CRLF checkout |
| `tests/test_stage2_gate.py` | `e6ef83c1d41c41905f3ee626c4c35b9df2e14364` | `461a2f8e8b218799cc6e53a8813e8c15e31b2629c5f40cb07afa838f88225b7b` | exact |
| `tests/test_stage2_nested_meter.py` | `2a1ff8a27e955ce83e2c4986069bfea7a93becff` | `16295ec13fa7d1a9391047f67c3b30e6f6fdc2312c188dc4bbd286fc8b5239e9` | exact |
| `tests/test_stage2_owned_job.py` | `b18c69aaa7dce1e03fbb7fd02e24e4c5c67fb143` | `11cd5224e1054c5785991ffc82a89e16d7ad4221870389c5662182a6ac238692` | exact |
| `tests/test_stage2_payload.py` | `81dfb333d554feec8c2344e2bfb083771790436e` | `6b131a10ee91f1ac58e454c645e86a8ca382e296cb396ea1cb97c5ae7d0c994f` | exact |
| `tests/test_stage2_redaction.py` | `e7494af977cbd38873890f23863677dc1e853a0a` | `05e4c41183013b70dc2457106df56f9a8822fd931dd2666e56563a973c1cd7ad` | CRLF checkout |
| `tests/test_stage2_upstream.py` | `e7437d946202b2303811f1ce1078f447e6ffa675` | `209c3cc2c7c79f03e6d4605740d9da2ebf197ff7c123a5668f0040903e88e844` | CRLF checkout |

## Remaining gate

The isolated venv lacks `pytest`; no pytest collection or test run was possible without installing it. No live phase was run. This inventory has not been independently reviewed; the runbook prerequisites remain subject to separate verification and authorization.

## Complete Windows release comparison — 2027-01-01 UTC

At checkout `78806df`, the public `Harusame64/desktop-touch-mcp` v2.4.6 asset `desktop-touch-mcp-windows.zip` was downloaded over HTTPS without credentials into private temporary storage outside Git. Before opening the ZIP, a readback SHA-256 matched the Windows asset digest embedded in the npm launcher authenticated by the tracked lockfile: `56e9c5e800680cda626889448bd092699bae041ab9ad0af085db52a26197853f` (64,376,767 archive bytes).

The ZIP was neither executed nor extracted. A read-only comparison normalized the release root, rejected unsafe archive paths/member types, case collisions and reparse points, then streamed SHA-256 for each archive member and corresponding installed file under `tmp/desktop-touch/releases/v2.4.6/`. All 6,750 files and 1,048 directories matched, including 5,729 bundled dependency files, package metadata, and all six required runbook files. No missing files or directories, content changes, case mismatches, or extra directories were found. The sole extra file was the launcher-generated `.desktop-touch-release.json`, which is not covered by the ZIP. Temporary storage removal was verified; download and comparison took 51.38 seconds.

This establishes agreement with the pinned release ZIP, not independent upstream provenance for individual bundled dependencies, a live-gate result, or review sign-off.
