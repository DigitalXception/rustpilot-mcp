"""Opt-in live checks (%RUSTPILOT_STAGE1_LIVE%=1); never persist UI content."""
import base64
import ctypes
import http.client
import json
import math
from pathlib import Path
import os
from queue import Empty, Queue
import struct
import subprocess
import sys
from threading import Thread
import time
import unittest
import uuid
from contextlib import contextmanager
from ctypes import wintypes

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.mcp_probe import Client as ProbeClient, MANIFEST, ROOT


SYSTEM32 = Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32'
POWERSHELL = str(SYSTEM32 / 'WindowsPowerShell/v1.0/powershell.exe')
SCRATCH_BUTTON = 'Stage one UIA button'
SCRATCH_LABEL = 'Stage one scratch editor'
WM_CLOSE, WM_GETTEXT = 0x0010, 0x000D
# Set only by the T14-owned nested bootstrap over private stdin.
t14_listener_pid = None


class Client(ProbeClient):
    """Stage 1 probe with private, independently labelled HTTP observations."""

    def __init__(self):
        super().__init__()
        self.receipt_case = None
        self._assertion_route = None
        self._owned_listener_correlation = None
        self.request_labels = 0
        self.response_observations = []
        self.matched_responses = 0

    def assert_observed(self, result, correlation):
        from stage2_receipts import assertion, record

        if self.receipt_case is not None:
            route, self._assertion_route = self._assertion_route, None
            owned_terminal = result == 'owned-terminal-uia-pattern-verified' and t14_listener_pid is not None
            if owned_terminal:
                from stage2_live_support import require

                require(correlation is not None and self._owned_listener_correlation == correlation,
                        'Missing verified T14 terminal listener route')
            assertion(self.receipt_case, correlation, result, route)
            if owned_terminal:
                record('t14_owned_terminal_outcome', case='T14 T3', correlation=correlation,
                       role='owned-pinned-release-listener', outcome=result, listener_internal_dispatch='unverified')

    def tools_with_correlation(self):
        page, correlation = self.request_with_correlation('tools/list', {})
        while cursor := page.pop('nextCursor', None):
            more, correlation = self.request_with_correlation('tools/list', {'cursor': cursor})
            page['tools'].extend(more['tools'])
            page['nextCursor'] = more.get('nextCursor')
        if not page['tools']:
            raise RuntimeError('Empty tool manifest')
        return page, correlation

    def call_with_correlation(self, name, **arguments):
        result, correlation = self.request_with_correlation('tools/call', {'name': name, 'arguments': arguments})
        if result.get('isError'):
            raise RuntimeError(f'{name} reported a tool error')
        return result['content'], correlation

    def _response(self, size, label=None, *, complete=True):
        from stage2_live_support import emit_stage1_observation

        item = [size, label] if complete else [size, None, False]
        self.response_observations.append(item)
        emit_stage1_observation(item)
        super()._response(size)

    def _observe(self, size, parse, label):
        from stage2_live_support import strict_json

        matched = None
        try:
            reply = strict_json(parse())
            if (isinstance(reply, dict) and reply.get('jsonrpc') == '2.0'
                    and type(reply.get('id')) is int and reply['id'] == self.sequence
                    and ('result' in reply) != ('error' in reply)):
                matched = label
                self.matched_responses += 1
            return reply, matched is not None
        finally:
            self._response(size, matched)

    def _read_body(self, response):
        from stage2_live_support import http_partial_bytes

        try:
            return response.read()
        except http.client.IncompleteRead as error:
            size = len(http_partial_bytes(error))
            self.size += size
            if size:
                self._response(size, complete=False)
            raise RuntimeError('Stage 1 HTTP response unverified') from None

    def request(self, method, params, *, notification=False):
        return self.request_with_correlation(method, params, notification=notification)[0]

    def request_with_correlation(self, method, params, *, notification=False):
        from stage2_receipts import exchange

        self._assertion_route = None
        self._owned_listener_correlation = None
        message = {'jsonrpc': '2.0', 'method': method, 'params': params}
        tool = params.get('name') if method == 'tools/call' else None
        detail = params.get('arguments', {}).get('detail') if tool == 'screenshot' else None
        if not notification:
            self.sequence += 1
            self.request_labels += 1
            message['id'] = self.sequence
            exchange(self.receipt_case, self.request_labels, method, tool, detail=detail)
        elif method == 'notifications/initialized':
            exchange(self.receipt_case, self.request_labels, method)
        conn = http.client.HTTPConnection('127.0.0.1', 23847, timeout=30)
        from stage2_receipts import legacy_dispatch

        with legacy_dispatch(self.receipt_case, self.request_labels, message.get('id'), method, tool) as attempt:
            return self._send_and_match(conn, message, method, notification, tool, detail, attempt)

    def _send_and_match(self, conn, message, method, notification, tool, detail, attempt):
        from stage2_receipts import exchange

        try:
            data = json.dumps(message)
            self._verify_before_send(conn)
            conn.request('POST', '/mcp', data, self.headers)
            if attempt is not None:
                attempt.sent()
            with conn.getresponse() as response:
                if notification or response.status != 200:
                    raw = self._read_body(response)
                    if raw:
                        self._response(len(raw))
                    if notification and response.status == 202 and not raw:
                        if method == 'notifications/initialized':
                            self._verify_after_reply(method)
                            if attempt is not None:
                                attempt.ack()
                            exchange(self.receipt_case, self.request_labels, method, outcome='accepted')
                        return None, None
                    raise RuntimeError('Unexpected Stage 1 HTTP status or notification response')
                session = response.getheader('Mcp-Session-Id')
                if method == 'initialize' and session:
                    self.headers['Mcp-Session-Id'] = session
                kind = response.headers.get_content_type()
                if kind == 'text/event-stream':
                    reply, matched = self._event(response)
                else:
                    raw = self._read_body(response)
                    if kind != 'application/json':
                        self._response(len(raw))
                        raise RuntimeError('Unexpected MCP media type')
                    reply, matched = self._observe(len(raw), lambda: self._count(raw), self.request_labels)
                if matched:
                    self._verify_after_reply(method, tool)
                    result = reply.get('result')
                    outcome = ('rpc-error' if 'error' in reply else
                               'tool-error' if isinstance(result, dict) and result.get('isError') is True else 'result')
                    if attempt is not None:
                        attempt.ack(error=outcome != 'result')
                    self._assertion_route = exchange(self.receipt_case, self.request_labels, method, tool,
                                                     outcome=outcome, detail=detail)
                if not matched or 'error' in reply:
                    raise RuntimeError('Invalid or error Stage 1 RPC response')
                route = self._assertion_route
                return reply['result'], route['correlation'] if route else None
        except (http.client.HTTPException, ValueError, RecursionError):
            raise RuntimeError('Stage 1 HTTP response unverified') from None
        finally:
            conn.close()

    def _verify_before_send(self, conn):
        if t14_listener_pid is not None:
            from stage2_legacy_owner import LegacyOwner

            LegacyOwner.before_send(conn, t14_listener_pid)
            conn.auto_open = 0  # Never reconnect to an unverified socket.

    def _verify_after_reply(self, method, tool=None):
        if t14_listener_pid is not None:
            from stage2_legacy_owner import LegacyOwner
            from stage2_receipts import legacy_correlation, record

            LegacyOwner.after_reply(t14_listener_pid)
            correlation = legacy_correlation(self.receipt_case, self.request_labels, method)
            if tool == 'terminal':
                self._owned_listener_correlation = correlation
            record('backend_listener_route', case=self.receipt_case, correlation=correlation,
                   tool=tool or method, role='owned-pinned-release-listener',
                   proof='established-socket-owner-and-stable-exclusive-loopback-bind',
                   listener_internal_dispatch='unverified')

    def close(self):
        if self.receipt_case is None:
            return super().close()
        if 'Mcp-Session-Id' not in self.headers:
            return
        from stage2_receipts import exchange, legacy_dispatch

        method = 'session-close'
        exchange(self.receipt_case, self.request_labels, method)
        conn = http.client.HTTPConnection('127.0.0.1', 23847, timeout=5)
        try:
            with legacy_dispatch(self.receipt_case, self.request_labels, None, method, None) as attempt:
                self._verify_before_send(conn)
                conn.request('DELETE', '/mcp', headers=self.headers)
                if attempt is not None:
                    attempt.sent()
                with conn.getresponse() as response:
                    if response.status not in (200, 202, 204, 405):
                        raise RuntimeError('Session cleanup failed')
                    self._verify_after_reply(method)
                    if attempt is not None:
                        attempt.ack(error=response.status == 405)
                    exchange(self.receipt_case, self.request_labels, method,
                             outcome='not-supported' if response.status == 405 else 'accepted')
        finally:
            conn.close()

    @staticmethod
    def _event_lines(response):
        if getattr(response, 'chunked', False) is not True:
            yield from response
            return
        # HTTPResponse's chunked readline can lose a line prefix if a read
        # fails mid-line. Retain each byte block read before the failure.
        pending = bytearray()
        try:
            while (block := response.read1(8192)):
                *lines, tail = block.split(b'\n')
                for line in lines:
                    pending.extend(line)
                    yield bytes(pending) + b'\n'
                    pending.clear()
                pending.extend(tail)
        except http.client.IncompleteRead:
            if pending:
                yield bytes(pending)
            raise
        if pending:
            yield bytes(pending)

    def _event(self, response):
        from stage2_live_support import http_partial_bytes

        data = []
        size = 0
        try:
            for raw in self._event_lines(response):
                size += len(raw)
                self.size += len(raw)
                self.chars += len(raw.decode('utf-8', errors='replace'))
                line = raw.rstrip(b'\r\n')
                if line.startswith(b'data:'):
                    data.append(line[5:].removeprefix(b' '))
                if raw in (b'\n', b'\r\n'):
                    event_size, size = size, 0
                    if data:
                        body = b'\n'.join(data)
                        reply, matched = self._observe(event_size, lambda: body, self.request_labels)
                        if matched:
                            return reply, True
                        if not isinstance(reply, dict) or reply.get('id') == self.sequence:
                            raise RuntimeError('Invalid Stage 1 RPC response event')
                    data.clear()
        except http.client.IncompleteRead as error:
            partial_size = len(http_partial_bytes(error))
            size += partial_size
            self.size += partial_size
            raise RuntimeError('Stage 1 HTTP response unverified') from None
        finally:
            if size:
                self._response(size, complete=False)
        raise RuntimeError('Missing MCP response event')


def user32():
    api = ctypes.windll.user32
    api.FindWindowW.argtypes = (wintypes.LPCWSTR, wintypes.LPCWSTR)
    api.FindWindowW.restype = wintypes.HWND
    api.GetWindowThreadProcessId.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.DWORD))
    api.GetWindowThreadProcessId.restype = wintypes.DWORD
    api.IsChild.argtypes = (wintypes.HWND, wintypes.HWND)
    api.IsChild.restype = wintypes.BOOL
    api.PostMessageW.argtypes = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
    api.PostMessageW.restype = wintypes.BOOL
    api.SendMessageTimeoutW.argtypes = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM, ctypes.c_void_p,
                                       wintypes.UINT, wintypes.UINT, ctypes.POINTER(ctypes.c_size_t))
    api.SendMessageTimeoutW.restype = wintypes.LPARAM
    return api


def window_pid(hwnd):
    pid = wintypes.DWORD()
    user32().GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    return pid.value


def finish(proc, hwnd=None):
    if hwnd:
        user32().PostMessageW(hwnd, WM_CLOSE, 0, 0)
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=3)


def text(parts):
    if not parts or any(part['type'] != 'text' for part in parts):
        raise AssertionError('Expected text-only MCP content')
    return '\n'.join(part['text'] for part in parts)


@contextmanager
def scratch():
    run_id = str(uuid.uuid4())
    title = 'Rustpilot scratch ' + run_id
    proc = subprocess.Popen([POWERSHELL, '-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass',
                             '-File', str(ROOT / 'tests/stage1_scratch.ps1'), run_id],
                            stdout=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW)
    window = None
    ready = Queue(1)
    Thread(target=lambda: ready.put(proc.stdout.readline()), daemon=True).start()
    try:
        try:
            window, editor = map(int, ready.get(timeout=8).split())
        except (Empty, ValueError):
            raise AssertionError('Scratch editor did not report its window handles') from None
        if (window_pid(window) != proc.pid or not user32().IsChild(window, editor)
                or user32().FindWindowW(None, title) != window):
            raise AssertionError('Scratch window ownership check failed')
        yield window, editor, title
    finally:
        try:
            finish(proc, window if window and window_pid(window) == proc.pid else None)
        finally:
            proc.stdout.close()


@contextmanager
def scratch_console():
    title = 'Rustpilot-' + uuid.uuid4().hex
    prompt = 'STAGE1>'
    # Keep the submitted command short: classic conhost can drop long WM_CHAR
    # sends. This function does not execute until invoked in the run call.
    setup = ("function Invoke-Stage1Probe { 'RUSTPILOT_STDOUT'; "
             "& (Join-Path $PSHOME 'powershell.exe') -NoProfile -NonInteractive -Command "
             "{ 'RUSTPILOT_STAGE1_OK'; $PSVersionTable.PSVersion.ToString() }; "
             "('RC=' + $LASTEXITCODE) }; "
             f"function prompt {{'{prompt} '}}; $Host.UI.RawUI.WindowTitle='{title}'")
    proc = subprocess.Popen([str(SYSTEM32 / 'conhost.exe'), POWERSHELL, '-NoProfile', '-NoLogo',
                             '-NoExit', '-Command', setup])
    find = user32().FindWindowW
    hwnd = None
    try:
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            hwnd = find('ConsoleWindowClass', title)
            if hwnd:
                yield hwnd, prompt
                return
            time.sleep(.05)
        raise AssertionError('Disposable conhost did not open')
    finally:
        # The conhost launcher can delegate hosting to a different PID. Close
        # only the classic console with this fixture's unique title and handle.
        finish(proc, hwnd if hwnd and find('ConsoleWindowClass', title) == hwnd else None)


@unittest.skipUnless(os.environ.get('RUSTPILOT_STAGE1_LIVE') == '1', 'Set RUSTPILOT_STAGE1_LIVE=1 to run live checks')
class Live(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            subprocess.run([POWERSHELL, '-NoProfile', '-ExecutionPolicy', 'Bypass',
                            '-File', 'scripts/start_desktop_touch.ps1', '-Action', 'Verify', '-Stage1LabOnly'],
                           cwd=ROOT, check=True, timeout=30, capture_output=True)
        except (OSError, subprocess.SubprocessError):
            raise AssertionError('Stage 1 requires the owned desktop-touch runner; '
                                 'start scripts/start_desktop_touch.ps1 -Stage1LabOnly before running live checks') from None

    def setUp(self):
        self.client = Client()
        if 'RUSTPILOT_GATE_RECEIPT' in os.environ:
            self.client.receipt_case = 'T14 ' + self._testMethodName.split('_', 2)[1]
        self.addCleanup(self.client.close)
        if self._testMethodName[:7] not in ('test_T1', 'test_T7'):
            self.client.initialize()

    @contextmanager
    def measure(self, label):
        size, chars = self.client.size, self.client.chars
        start = time.perf_counter()
        try:
            yield
        finally:
            self.ms = (time.perf_counter() - start) * 1000
            self.bytes = self.client.size - size
            count = self.client.chars - chars
            tokens = math.ceil(count / 4)
            source = {'T5': 'local-native-verdict', 'T7': 'local-scan-output'}.get(label, 'loopback-http-read')
            if 'RUSTPILOT_GATE_RECEIPT' in os.environ:
                from stage2_receipts import record

                record('t14_measure', case=label, source=source, wall_ms=round(self.ms, 2),
                       bytes_read=self.bytes, chars=count, est_text_tokens=tokens)
            print(f'{label}: {self.ms:.2f} ms, {self.bytes} B {source}, {count} chars, ~{tokens} tokens', flush=True)

    def test_T1_manifest(self):
        with self.measure('T1'):
            self.client.initialize()
            manifest, correlation = self.client.tools_with_correlation()
        expected = json.loads(MANIFEST.read_text(encoding='utf-8'))
        self.assertEqual(len(manifest['tools']), 32)
        self.assertTrue(manifest == expected, 'Changed tool manifest')
        names = {tool['name'] for tool in manifest['tools']}
        self.assertTrue({'desktop_discover', 'desktop_act', 'screenshot', 'terminal', 'run_macro'} <= names)
        self.client.assert_observed('manifest-verified', correlation)

    def assert_scratch_uia(self, raw, hwnd, title):
        data = json.loads(raw)
        hints = data['hints']
        self.assertTrue(data['window'] == title and hints['target']['hwnd'] == str(hwnd),
                        'UIA read did not identify the pinned scratch window')
        self.assertFalse(hints.get('uiaError') or hints.get('ocrFallbackFired') or hints['uiaSparse'])
        self.assertTrue(any((item['name'], item['type'], item['action'], item['source'], item['state']) ==
                            (SCRATCH_BUTTON, 'Button', 'click', 'uia', 'enabled') for item in data['actionable']),
                        'Missing the enabled scratch button from UIA (window chrome is insufficient)')
        self.assertTrue(any(item['content'] == SCRATCH_LABEL for item in data['texts']),
                        'Missing the scratch label from UIA')
        self.assertTrue('data:image' not in raw, 'Unexpected inline image in text tier')

    def inspect_editor(self, hwnd, title, label):
        with self.measure(label):
            parts, correlation = self.client.call_with_correlation('screenshot', hwnd=str(hwnd), detail='text', ocrFallback='never')
        self.assert_scratch_uia(text(parts), hwnd, title)
        self.client.assert_observed('owned-uia-text-verified', correlation)

    def test_T2_text(self):
        with scratch() as (hwnd, _, title):
            self.inspect_editor(hwnd, title, 'T2')
            self.assertLess(self.ms, 3000)

    def test_T3_terminal(self):
        # 2.4.6's exit mode and automatic conhost send can both use the
        # clipboard. Force HWND-targeted background keystrokes and pattern mode.
        version = subprocess.check_output([POWERSHELL, '-NoProfile', '-Command',
                                           '$PSVersionTable.PSVersion.ToString()'], text=True, timeout=5,
                                          creationflags=subprocess.CREATE_NO_WINDOW).strip()
        with scratch_console() as (hwnd, prompt):
            with self.measure('T3'):
                parts, correlation = self.client.call_with_correlation('terminal', action='run', paneId=str(hwnd), input='Invoke-Stage1Probe',
                                         timeoutMs=5000,
                                         sendOptions={'preferClipboard': False, 'method': 'background'},
                                         readOptions={'source': 'uia'}, until={'mode': 'pattern', 'pattern': 'RC=0'})
            result = json.loads(text(parts))
            ok = result.get('ok')
            actual = result.get('hwnd')
            integrity = result.get('outputIntegrity')
            # The target comparison is evidence; neither handle is.
            safe_integrity = 'ok' if integrity == 'ok' else ('missing' if integrity is None else 'not-ok')
            receipt = (f'ok={ok if type(ok) is bool else "missing/invalid"} '
                       f'owned_target_match={actual == str(hwnd)} outputIntegrity={safe_integrity}')
            if getattr(self, 'report_terminal_tuple', False):
                print(f'T3 {receipt}', flush=True)
            self.assertTrue(ok is True and actual == str(hwnd) and integrity == 'ok',
                            f'Terminal read not intact and scoped to the disposable conhost: {receipt}')
            self.assertTrue(result['completion']['reason'] == 'pattern_matched', 'Wrong terminal completion reason')
            # Pattern mode returns the terminal buffer (echo and next prompt too).
            # The shell prints a start marker and the real child process status;
            # neither is present verbatim in the echoed command.
            lines = [line.rstrip(' \t') for line in result['output'].splitlines()]
            self.assertTrue(lines.count('RUSTPILOT_STDOUT') == 1, 'Missing or repeated stdout boundary')
            frame = lines[lines.index('RUSTPILOT_STDOUT') + 1:]
            self.assertTrue(frame[:2] == ['RUSTPILOT_STAGE1_OK', version], 'Unexpected child PowerShell stdout')
            self.assertTrue(frame[2:3] == ['RC=0'], 'Child PowerShell exit was not zero after exactly two lines')
            self.assertTrue(frame[3:] in ([], [prompt]), 'Unexpected content after child PowerShell exit')
            self.client.assert_observed('owned-terminal-uia-pattern-verified', correlation)

    def test_T4_macro(self):
        with scratch() as (hwnd, editor, title):
            marker = 'RUSTPILOT_BATCH_TEST'
            steps = [{'tool': 'focus_window', 'params': {'hwnd': str(hwnd)}},
                     {'tool': 'keyboard', 'params': {'action': 'type', 'hwnd': str(hwnd), 'text': marker,
                                                     'method': 'foreground', 'abortOnFocusLoss': True,
                                                     'use_clipboard': False, 'forceKeystrokes': True}},
                     {'tool': 'screenshot', 'params': {'hwnd': str(hwnd), 'detail': 'text', 'ocrFallback': 'never'}}]
            with self.measure('T4'):
                parts, correlation = self.client.call_with_correlation('run_macro', steps=steps, stop_on_error=True)
            result = json.loads(text(parts))
            self.assertEqual((result['steps_total'], result['steps_completed']), (3, 3))
            self.assertEqual([(r['step'], r['tool'], r['ok']) for r in result['results']],
                             [(i, s['tool'], True) for i, s in enumerate(steps)])
            self.assert_scratch_uia('\n'.join(result['results'][2]['text']), hwnd, title)
            # Independently ask the specific editor for its value, not the macro.
            value = ctypes.create_unicode_buffer(128)
            chars = ctypes.c_size_t()
            self.assertTrue(user32().IsChild(hwnd, editor), 'Scratch editor has closed')
            self.assertTrue(user32().SendMessageTimeoutW(editor, WM_GETTEXT, len(value), value,
                                                        0x0002, 1000, ctypes.byref(chars)),
                            'Scratch editor text read did not respond')
            self.assertTrue(chars.value == len(marker) and value.value == marker, 'Scratch editor text mismatch')
            self.client.assert_observed('ordered-macro-and-owned-editor-verified', correlation)

    def test_T5_helium(self):
        if __package__:
            from .helium_check import check_helium
        else:
            from helium_check import check_helium
        from stage2_receipts import assertion, record

        fields = dict(case='T14 T5', correlation='T14 T5 native-sample', transport='local-subprocess',
                      backend='rust-uia')
        with self.measure('T5'):
            record('live_request_attempt', **fields)
            check_helium(self.client)
            route = dict(fields, result='PASS_RUST_UIA')
            record('live_route', **route)
            assertion('T14 T5', fields['correlation'], 'native-uia-verdict-verified', route)

    def test_T6_payload(self):
        # diffMode is desktop-wide even with hwnd in 2.4.6. Use the scoped text tier.
        with scratch() as (hwnd, _, title):
            self.inspect_editor(hwnd, title, 'T6 text')
            compact = self.bytes
            with self.measure('T6 image'):
                parts, correlation = self.client.call_with_correlation('screenshot', hwnd=str(hwnd), detail='image',
                                         mode='background', confirmImage=True)
            images = [p for p in parts if p['type'] == 'image']
            self.assertEqual(len(images), 1)
            self.assertEqual(images[0]['mimeType'], 'image/png')
            png = base64.b64decode(images[0]['data'], validate=True)
            self.assertTrue(png.startswith(b'\x89PNG\r\n\x1a\n\0\0\0\rIHDR') and
                            png.endswith(b'\0\0\0\0IEND\xaeB`\x82'), 'Invalid inline PNG framing')
            width, height = struct.unpack_from('>II', png, 16)
            self.assertTrue(width > 0 and height > 0)
            metadata = [json.loads(p['text']) for p in parts if p['type'] == 'text' and p['text'].startswith('{')]
            captures = [item['capture'] for item in metadata if 'capture' in item]
            self.assertEqual(len(captures), 1)
            capture = captures[0]
            self.assertTrue(capture['window']['hwnd'] == str(hwnd) and capture['window']['title'] == title,
                            'Background image is not from the disposable scratch window')
            self.assertIn(capture['captureSource'], ('wgc', 'printwindow'))
            self.assertEqual((capture['mimeType'], capture['width'], capture['height']), ('image/png', width, height))
            self.assertFalse(any(item.get('hints', {}).get('captureBlocked') for item in metadata))
            self.assertLess(compact, self.bytes)
            self.client.assert_observed('owned-inline-png-and-budget-verified', correlation)
            print(f'T6 byte reduction: {1 - compact / self.bytes:.2%}', flush=True)

    def test_T7_scan(self):
        with self.measure('T7'):
            result = subprocess.run([sys.executable, 'scripts/secret_scan.py'], cwd=ROOT, capture_output=True)
            self.client._count(result.stdout + result.stderr)
        self.assertEqual(result.returncode, 0)
        print('T7 repository secret scan passed', flush=True)
