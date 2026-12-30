"""T5's read-only Windows probe; only its fixed verdict enters the measurement.

In v2.4.6, screenshot(detail='text', ocrFallback='never') disables OCR but
still accepts a cached UIA read or the UIA bridge's PowerShell fallback, and
can skip UIA for Chromium titles. V2 desktop_discover can run non-UIA lanes.
Call the same release's Rust addon locally instead; T5 is not MCP wire traffic.
"""

from pathlib import Path
import os
import shutil
import subprocess
import unittest


_ADDON = (
    Path(__file__).resolve().parents[1]
    / 'tmp/desktop-touch/releases/v2.4.6/desktop-touch-engine.win32-x64-msvc.node'
)

# The native tree, window title, identifiers, and native errors stay in the
# child. Do not add logging or pass browser-derived strings across this boundary.
_PROBE = r'''
import { createRequire } from 'node:module';

const hasText = value => typeof value === 'string' && value.trim().length > 0;
const isHeliumExe = name => typeof name === 'string' &&
  name.split(/[\\/]/).pop().toLowerCase() === 'helium.exe';
const controls = new Set([
  'Button', 'CheckBox', 'ComboBox', 'Edit', 'Hyperlink', 'MenuItem',
  'RadioButton', 'TabItem', 'TreeItem',
]);
const captionIds = new Set(['Close', 'Maximize-Restore', 'Minimize-Restore', 'Help']);

async function probe() {
  const native = createRequire(import.meta.url)(process.argv[2]);
  const foreground = native.win32GetForegroundWindow();
  const windows = new Set([foreground, ...native.win32EnumTopLevelWindows()]);
  const identity = hwnd => {
    const { processId, threadId } = native.win32GetWindowThreadProcessId(hwnd);
    const process = native.win32GetProcessIdentity(processId);
    return { processId, threadId, process, windowClass: native.win32GetClassName(hwnd) };
  };

  let target, untitled;
  for (const hwnd of windows) {
    if (!hwnd || !native.win32IsWindowVisible(hwnd) || native.win32IsWindowCloaked(hwnd)) continue;
    const before = identity(hwnd);
    // Titles are page-controlled in browsers, not proof of executable identity.
    if (!isHeliumExe(before.process.processName)) continue;
    const title = native.win32GetWindowText(hwnd);
    if (hasText(title)) {
      target = { hwnd, before, title };
      break;
    }
    untitled ??= { hwnd, before, title };
  }

  target ??= untitled;
  if (!target) return 'SKIPPED_NOT_RUNNING';
  const { hwnd, before, title } = target;
  if (!hasText(title)) return 'TITLE_UNREADABLE';
  const started = before.process.processStartTimeMs;
  if (!before.processId || before.process.pid !== before.processId || !before.threadId ||
      !before.windowClass || !Number.isFinite(started) || started <= 0) return 'IDENTITY_UNREADABLE';

  // A concrete HWND is the only target. Do not search by title or request values/body text.
  const tree = await native.uiaGetElements({
    hwnd: hwnd.toString(), windowTitle: '', maxDepth: 8, maxElements: 120,
    fetchValues: false, readBodyText: false,
  });

  const after = identity(hwnd);
  if (!isHeliumExe(after.process.processName) || after.processId !== before.processId ||
      after.process.pid !== before.processId || after.threadId !== before.threadId ||
      after.windowClass !== before.windowClass || after.process.processStartTimeMs !== started) {
    return 'WINDOW_CHANGED';
  }
  if (tree.windowHwnd !== hwnd.toString()) return 'WRONG_WINDOW';
  if (!hasText(tree.windowTitle)) return 'TITLE_UNREADABLE';
  if (!tree.elements.some(el => controls.has(el.controlType) && hasText(el.name) &&
      !el.path?.includes('/TitleBar[') && !captionIds.has(el.automationId))) return 'NO_UI_CONTROLS';
  return 'PASS_RUST_UIA';
}

let verdict;
try {
  verdict = await probe();
} catch {
  verdict = 'NATIVE_PROBE_FAILED';
}
process.stdout.write(verdict + '\n');
'''

_FAILURES = {
    b'TITLE_UNREADABLE': 'Helium window title was unreadable',
    b'IDENTITY_UNREADABLE': 'Could not establish the Helium window/process identity',
    b'WINDOW_CHANGED': 'Helium window or its owning process changed during observation',
    b'WRONG_WINDOW': 'Rust UIA did not confirm the requested window handle',
    b'NO_UI_CONTROLS': 'Rust UIA found no readable Helium controls',
    b'NATIVE_PROBE_FAILED': 'Pinned Rust UIA probe failed',
}


def check_helium(client):
    """Confirm a Helium window is UIA-readable and survives; return no UI data."""
    node = shutil.which('node')
    if node is None or not _ADDON.is_file():
        raise AssertionError('T5 requires Node and the installed v2.4.6 Windows Rust addon')

    # Keep the child free of inherited Node preload options and credentials.
    env = {key: os.environ[key] for key in ('SystemRoot', 'WINDIR') if key in os.environ}
    try:
        probe = subprocess.run(
            [node, '--input-type=module', '-', str(_ADDON)], input=_PROBE.encode('utf-8'),
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, timeout=20,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
        )
    except (OSError, subprocess.TimeoutExpired):
        raise AssertionError('Could not complete the pinned Rust UIA subprocess') from None

    verdict = probe.stdout.rstrip(b'\r\n')
    if probe.returncode or verdict not in (b'PASS_RUST_UIA', b'SKIPPED_NOT_RUNNING', *_FAILURES):
        raise AssertionError('Invalid response from the pinned Rust UIA subprocess')

    # Measure only the allowlisted local verdict, never native diagnostics or UI content.
    client._count(verdict + b'\n')
    if verdict == b'SKIPPED_NOT_RUNNING':
        raise unittest.SkipTest('SKIPPED_NOT_RUNNING')
    if verdict in _FAILURES:
        raise AssertionError(_FAILURES[verdict])
