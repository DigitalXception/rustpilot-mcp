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
import tempfile
import time


_ADDON = (
    Path(__file__).resolve().parents[1]
    / 'tmp/desktop-touch/releases/v2.4.6/desktop-touch-engine.win32-x64-msvc.node'
)

# The native tree, window title, identifiers, and native errors stay in the
# child. Do not add logging or pass browser-derived strings across this boundary.
_PROBE = r'''
import { createRequire } from 'node:module';

const hasText = value => typeof value === 'string' && value.trim().length > 0;
// Only the live process launched from the product-verified Helium binary.
const isHelium = p => p.pid === Number(process.argv[3]) &&
  /^chrome(?:\.exe)?$/i.test(p.processName);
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
    if (!isHelium(before.process)) continue;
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
  if (!isHelium(after.process) || after.processId !== before.processId ||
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
    """Never target a user's open tabs, even when Helium is already running."""
    exe = Path(os.environ['LOCALAPPDATA']) / 'imput/Helium/Application/chrome.exe'
    ps = Path(os.environ['SystemRoot']) / 'System32/WindowsPowerShell/v1.0/powershell.exe'
    check = ("$v=(Get-Item -LiteralPath ($env:LOCALAPPDATA + "
             "'\\imput\\Helium\\Application\\chrome.exe')).VersionInfo; "
             "if ($v.ProductName -ne 'Helium' -or $v.CompanyName -ne 'The Helium Authors') {exit 1}")
    if not exe.is_file() or subprocess.run([ps, '-NoProfile', '-Command', check],
                                           capture_output=True, timeout=10).returncode:
        raise AssertionError('Installed Helium product identity not verified')
    with tempfile.TemporaryDirectory(prefix='rp-helium-') as profile:
        browser = subprocess.Popen([exe, '--user-data-dir=' + profile, '--no-first-run',
                                    '--no-default-browser-check', '--disable-sync', '--disable-extensions',
                                    '--disable-background-networking', '--force-renderer-accessibility',
                                    'about:blank'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(3)
            if browser.poll() is not None:
                raise AssertionError('Isolated Helium did not launch')
            _read_controls(client, browser.pid)
            if browser.poll() is not None:
                raise AssertionError('Helium exited during probe')
        finally:
            try:
                _stop_helium(browser, ps)
            finally:
                time.sleep(.5)  # Allow browser helpers to release the disposable profile.


def _stop_helium(browser, ps):
    """Close only the disposable profile's retained process; fail on fallback."""
    if browser.poll() is not None:
        return
    try:
        subprocess.run([ps, '-NoProfile', '-Command',
                        f'(Get-Process -Id {browser.pid}).CloseMainWindow()'],
                       capture_output=True, timeout=10, check=False)
        browser.wait(timeout=8)
    except (OSError, subprocess.TimeoutExpired):
        if browser.poll() is not None:
            return
        from stage2_receipts import record

        try:
            # Persist the attempted fallback even if the kill/wait fails. Never
            # include a PID, command, profile path, window data or native error.
            record('fixture_forced_cleanup', fixture_role='helium')
        finally:
            try:
                browser.kill()  # Popen's retained Windows process handle
                browser.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                raise AssertionError('Owned Helium fixture forced cleanup did not complete') from None
        raise AssertionError('Owned Helium fixture required forced cleanup') from None


def _read_controls(client, pid):
    node = shutil.which('node')
    if node is None or not _ADDON.is_file():
        raise AssertionError('T5 requires Node and the installed v2.4.6 Windows Rust addon')

    # Keep the child free of inherited Node preload options and credentials.
    env = {key: os.environ[key] for key in ('SystemRoot', 'WINDIR') if key in os.environ}
    try:
        probe = subprocess.run(
            [node, '--input-type=module', '-', str(_ADDON), str(pid)], input=_PROBE.encode('utf-8'),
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
        raise AssertionError('No eligible isolated Helium window')
    if verdict in _FAILURES:
        raise AssertionError(_FAILURES[verdict])
