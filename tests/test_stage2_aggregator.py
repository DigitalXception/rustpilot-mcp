"""Stage 2 real Windows gate. Opt in with RUSTPILOT_STAGE2_LIVE=1.

Use an unlocked, credential-free, exclusive test desktop. The suite replaces
and clears the clipboard, and starts disposable windows. Close Notepad first;
do not interact with the desktop during the gate. No tunnel or CDP is used.
"""

import base64
from contextlib import contextmanager
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zlib
from uuid import uuid4

from stage2_owned_job import JobAudit, owned_job

from stage2_receipts import RECEIPT_ENV, UNVERIFIED, event_window, listeners, record
from stage2_live_support import (
    AuditFailure, CANARY, CAPTURE_FAILURE_SECRET, JSON_SECRET, PASTE, SECRET_BYTES, SECRETS,
    SHORT_TERMINAL, STAGE1_PARTIAL_PREFIX, Stdio, WireMeter, assert_batch, assert_no_images, assert_observation,
    assert_os_clipboard_receipt,
    assert_second_process_rejected, child_env,
    clipboard_empty, clipboard_history_flags, contended_replacement_format, edit_matches,
    focus_notepad_editor, hold_clipboard,
    notepad, notepad_has_focus, objects, pin_test_file, require, safe_test_error, scratch_title,
    stage_oversized_clipboard, threaded_clipboard_hold, tool, walk,
)
from test_stage1_desktop_touch import (
    POWERSHELL, ROOT, scratch, scratch_console, user32, window_pid,
)

REQUIRED = object()
ANNOTATIONS = ('readOnlyHint', 'destructiveHint', 'idempotentHint', 'openWorldHint')
# Reviewed public contract, independent of the server registration and doc generator.
TOOL_CONTRACT = {
    'desktop_observe': ('TFTT', {'hwnd': ('string', REQUIRED), 'mode': ('string', 'text')}),
    'desktop_action': ('FTFT', {'action': ('string', REQUIRED), 'params': ('object', REQUIRED)}),
    'desktop_windows': ('FFFT', {'action': ('string', 'list'), 'hwnd': ('string', ''),
                                   'title': ('string', ''), 'corner': ('string', ''),
                                   'width': ('integer', 0), 'height': ('integer', 0)}),
    'desktop_batch': ('FTFT', {'steps': ('array', REQUIRED)}),
    'desktop_terminal': ('FTFT', {'command': ('string', REQUIRED), 'pane_id': ('string', REQUIRED),
                                    'pattern': ('string', 'RUSTPILOT_DONE')}),
    'blind_mode_enter': ('FFTF', {'reason': ('string', REQUIRED)}),
    'blind_mode_exit': ('FTFF', {'clear_clipboard': ('boolean', True)}),
    'blind_mode_status': ('TFTF', {}),
    'vault_capture_from_clipboard': ('FTFF', {'name': ('string', REQUIRED), 'service': ('string', ''),
                                              'clear_clipboard': ('boolean', True)}),
    'vault_list': ('TFTF', {}),
    'vault_copy_to_clipboard': ('FTFF', {'name': ('string', REQUIRED), 'auto_clear_seconds': ('integer', 30)}),
    'vault_paste_into_focused': ('FTFT', {'name': ('string', REQUIRED), 'press_enter': ('boolean', False)}),
    'vault_write_env': ('FTTF', {'name': ('string', REQUIRED), 'env_path': ('string', REQUIRED),
                                  'var_name': ('string', REQUIRED)}),
    'vault_delete': ('FTTF', {'name': ('string', REQUIRED)}),
}
REASON = 'audit_secret_creation'
PROTECTED = {'skydive-sdk', 'tunnel-client'}
FIXED_FAILURES = {
    'VAULT_ERROR': 'Vault operation failed.',
    'ENV_RECOVERY_INCOMPLETE': 'Env export failed and destination recovery could not be verified.',
    'ENV_WRITE_ROLLED_BACK': 'Env export failed; the destination changes were rolled back.',
    'CLIPBOARD_CLEANUP_PENDING': 'Resolve the unverified clipboard cleanup before continuing.',
}


@contextmanager
def env_value(name, value):
    previous = os.environ.get(name)
    os.environ[name] = str(value)
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = previous


def payload(frame):
    require(isinstance(frame.get('result'), dict), 'Expected an MCP tool result')
    result = frame['result']
    if result.get('isError') is True:
        structured = result.get('structuredContent')
        code = structured.get('code') if isinstance(structured, dict) else None
        known = (*FIXED_FAILURES, 'INVALID_ARGUMENTS', 'OPERATION_FAILED', 'UPSTREAM_ERROR', 'BLIND_MODE_ACTIVE',
                 'DESKTOP_STATE_UNCERTAIN', 'UPSTREAM_OUTPUT_BLOCKED', 'OUTPUT_BLOCKED', 'UNKNOWN_TOOL')
        raise AuditFailure(f'MCP tool error: {code}' if code in known else 'MCP tool returned an unexpected error')
    require(isinstance(result.get('structuredContent'), dict) and result.get('content') == [],
            'Expected exactly one structured payload and empty content')
    return result['structuredContent']


def assert_fixed_failure(frame, label, *, code='VAULT_ERROR'):
    assert_no_images(frame)
    expected = {'ok': False, 'code': code}
    result = frame.get('result', {})
    require(frame.keys() == {'jsonrpc', 'id', 'result'} and isinstance(result, dict)
            and result.keys() == {'isError', 'structuredContent', 'content'}
            and result['isError'] is True and result['structuredContent'] == expected,
            f'Expected only the fixed wire error {code} for {label}')
    parts = result['content']
    require(isinstance(parts, list) and len(parts) == 1 and isinstance(parts[0], dict)
            and parts[0].keys() == {'type', 'text'} and parts[0]['type'] == 'text'
            and parts[0]['text'] == FIXED_FAILURES[code],
            f'Unexpected rendered error or diagnostic content for {label}')


def assert_public_contract(entry):
    name = entry.get('name')
    require(isinstance(name, str) and name in TOOL_CONTRACT, 'Unexpected discovery tool')
    flags, params = TOOL_CONTRACT[name]
    hints = entry.get('annotations', {})
    require(isinstance(hints, dict) and all(hints.get(hint) is (flag == 'T')
                                            for hint, flag in zip(ANNOTATIONS, flags)),
            f'Wrong or missing public annotations for {name}')
    schema = entry.get('inputSchema', {})
    props, required = schema.get('properties', {}), schema.get('required', [])
    expected_required = {key for key, (_, default) in params.items() if default is REQUIRED}
    require(schema.get('type') == 'object' and isinstance(props, dict) and props.keys() == params.keys()
            and isinstance(required, list) and len(required) == len(expected_required)
            and set(required) == expected_required, f'Wrong parameters or required arguments for {name}')
    for key, (kind, default) in params.items():
        prop = props[key]
        actual = prop.get('default', REQUIRED)
        require(prop.get('type') == kind and 'anyOf' not in prop and 'oneOf' not in prop
                and type(actual) is type(default) and actual == default,
                f'Wrong parameter type or default for {name}.{key}')
        if kind == 'array':
            require(prop.get('items', {}).get('type') == 'object', f'Wrong item type for {name}.{key}')


def assert_scoped_png(frame, hwnd, title):
    result = frame.get('result', {})
    contents = result.get('content', [])
    require(result.get('isError') is not True and isinstance(contents, list) and contents,
            'Scoped screenshot did not return MCP content')
    require(len(contents) == 1 and isinstance(result.get('structuredContent'), dict)
            and result['structuredContent'].keys() == {'capture'},
            'Capture must have exactly one image and one structured metadata object')
    images = [item for item in contents if item.get('type') == 'image']
    require(len(images) == 1 and images[0].get('mimeType') == 'image/png',
            'Scoped screenshot did not return exactly one inline PNG')
    png = base64.b64decode(images[0]['data'], validate=True)
    require(png[:8] == b'\x89PNG\r\n\x1a\n', 'Invalid scoped PNG signature')
    pos, chunks, width, height = 8, [], 0, 0
    while pos + 12 <= len(png):
        size, kind = struct.unpack_from('>I4s', png, pos)
        start, end = pos + 8, pos + 8 + size
        require(end + 4 <= len(png) and zlib.crc32(png[pos + 4:end]) == struct.unpack_from('>I', png, end)[0],
                'Scoped PNG contains a corrupt chunk')
        if not chunks:
            require(kind == b'IHDR' and size == 13, 'Scoped PNG is missing a valid IHDR')
            width, height = struct.unpack_from('>II', png, start)
        chunks.append(kind)
        pos = end + 4
        if kind == b'IEND':
            require(size == 0, 'Scoped PNG has an invalid IEND')
            break
    require(pos == len(png) and b'IDAT' in chunks and chunks[-1:] == [b'IEND'] and width > 0 and height > 0,
            'Scoped PNG is incomplete or empty')
    metadata = [node['capture'] for node in objects(result) if isinstance(node.get('capture'), dict)]
    require(len(metadata) == 1 and all(item.get('window', {}).get('hwnd') == str(hwnd)
                             and item['window'].get('title') == title
                             and item.get('captureSource') in ('wgc', 'printwindow')
                             and (item.get('width'), item.get('height')) == (width, height) for item in metadata),
            'Scoped PNG metadata did not identify the owned scratch window and dimensions')


def assert_denied(frame, label):
    assert_no_images(frame)
    result = frame.get('result', {})
    require(result.get('isError') is True and result.get('structuredContent') == {
        'ok': False, 'code': 'BLIND_MODE_ACTIVE'}, f'Blind denial missing for {label}')


def regular_file(path):
    info = path.lstat()
    return (stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and not getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def file_matches_original(path, expected):
    # Read only the original byte range, never the range deliberately locked
    # beyond EOF. fstat checks that no extra bytes escaped that comparison.
    if not regular_file(path):
        return False
    with path.open('rb', buffering=0) as stream:
        return os.fstat(stream.fileno()).st_size == len(expected) and stream.read(len(expected)) == expected


def steps_for(hwnd):
    return [{'tool': 'focus_window', 'params': {'hwnd': str(hwnd)}},
            {'tool': 'screenshot', 'params': {'hwnd': str(hwnd), 'detail': 'text', 'ocrFallback': 'never'}}]


def race_pair(mcp, first, second, *before_waiter):
    holder, = mcp.send_many([first])
    mcp.expect_marks(*before_waiter)
    waiter, = mcp.send_many([second])
    mcp.expect_marks('contended')
    replies = mcp.receive([holder, waiter])
    require(replies[holder][1] < replies[waiter][1], 'Racing MCP results arrived out of order')
    return tuple((replies[ident][0], replies[ident][2]) for ident in (holder, waiter))


def exercise_gate(mcp, hwnd, *, clear_clipboard):
    # First five tool calls of the scripted process. Two fresh reads keep
    # the entire batch observable without invoking keyboard, focus or image.
    steps = [steps_for(hwnd)[-1] for _ in range(2)]
    batch = tool('desktop_batch', steps=steps)
    enter = tool('blind_mode_enter', reason=REASON)
    exit_call = tool('blind_mode_exit', clear_clipboard=clear_clipboard)
    (allowed, allowed_label), (entered, _) = race_pair(mcp, batch, enter, 'acquired-batch', 'write-native')
    mcp.expect_marks('matched', 'write-native', 'matched', 'leaving-batch-open',
                     'acquired-enter', 'leaving-enter-blind')
    require(payload(entered).get('active') is True, 'Waiting entry did not take effect')
    require(payload(mcp.request(*exit_call)).get('active') is False, 'First racing exit failed')
    mcp.expect_marks('acquired-exit', 'leaving-exit-open')
    (entered, _), (denied, denied_label) = race_pair(mcp, enter, batch, 'acquired-enter')
    mcp.expect_marks('leaving-enter-blind', 'acquired-batch', 'leaving-batch-blind')
    require(payload(entered).get('active') is True, 'Leading entry did not take effect')
    assert_denied(denied, 'waiting batch')
    state = payload(mcp.request(*tool('blind_mode_status')))
    count = state.get('upstream_dispatch_count')
    require(state.get('active') is True and type(count) is int and count == 2,
            'Expected exactly two native dispatches, both from the leading batch')
    require(payload(mcp.request(*exit_call)).get('active') is False, 'Second racing exit failed')
    return payload(allowed), steps, allowed_label, denied_label


class MeteredResult:
    """Keep arbitrary tool, OS and subprocess errors out of unittest tracebacks."""

    def __init__(self, result):
        self.result = result
        self.passed = False

    def __getattr__(self, name):
        return getattr(self.result, name)

    def addSuccess(self, test):
        self.result.addSuccess(test)
        self.passed = True

    def addError(self, test, err):
        self.result.addError(test, err if getattr(self.result, 'captures_failure_site', False) else safe_test_error(err))

    def addFailure(self, test, err):
        self.result.addFailure(test, err if getattr(self.result, 'captures_failure_site', False) else safe_test_error(err))

    def addSubTest(self, test, subtest, err):
        if err is None or getattr(self.result, 'captures_failure_site', False):
            self.result.addSubTest(test, subtest, err)
        else:
            report = self.result.addFailure if issubclass(err[0], test.failureException) else self.result.addError
            report(test, safe_test_error(err))


@unittest.skipUnless(os.environ.get('RUSTPILOT_STAGE2_LIVE') == '1', 'Set RUSTPILOT_STAGE2_LIVE=1 for the Windows live gate')
class Live(unittest.TestCase):
    # Zero-pad T8/T9 method names so the regression and cleanup check is last.
    passed = set()
    directories = set()
    cache_checked = set()

    @classmethod
    def setUpClass(cls):
        cls.passed = set()
        cls.directories = set()
        cls.cache_checked = set()

    def run(self, result=None):
        if os.environ.get('RUSTPILOT_STAGE2_LIVE') != '1':
            return super().run(result)
        original = self.defaultTestResult() if result is None else result
        sanitized = MeteredResult(original)
        label = 'T' + str(int(self._testMethodName.split('_')[1][1:]))
        self.meter = WireMeter(label)
        self.started = time.perf_counter()
        try:
            super().run(sanitized)
        finally:
            if sanitized.passed:
                type(self).passed.add(label)
            finished = time.perf_counter()
            if label == 'T9' and hasattr(self, 'cleanup_started'):
                print(f'T9 fixture setup_ms={(self.setup_done - self.started) * 1000:.2f} '
                      f'cleanup_ms={(finished - self.cleanup_started) * 1000:.2f}', flush=True)
            print(f'{label} {"PASS" if sanitized.passed else "FAIL"}: '
                  f'total_ms={(finished - self.started) * 1000:.2f} '
                  f'stdio_received_B={self.meter.received} local_output_B={self.meter.local_bytes} '
                  f'est_text_tokens={(self.meter.text_chars + 3) // 4}', flush=True)
        return original

    def tearDown(self):
        self.cleanup_started = time.perf_counter()

    def setUp(self):
        require(sys.platform == 'win32' and sys.version_info[:2] == (3, 12),
                'Live Stage 2 requires Windows Python 3.12')
        base = Path(tempfile.gettempdir()).resolve()
        repo = ROOT.resolve()
        require(not base.is_relative_to(repo) and not PROTECTED.intersection(p.casefold() for p in base.parts),
                'System temporary base must be outside the repository and protected paths')
        directory = self.enterContext(tempfile.TemporaryDirectory(prefix='rp-stage2-', dir=base))
        self.directory = Path(directory).resolve()
        type(self).directories.add(self.directory)
        self.path = self.directory / 'state.json'
        self.enterContext(env_value('RUSTPILOT_VAULT_PATH', self.path))
        if self._testMethodName.startswith('test_T14'):
            return
        require(bool(os.environ.get('RUSTPILOT_DESKTOP_TOUCH_RELEASE')),
                'Configure the reviewed 2.4.6 release directory, not the retired Stage 1 TCP runner')
        command = self.aggregator_command()
        if self.meter.label == 'T10':
            command = [sys.executable, str(ROOT / 'tests/stage2_gate_driver.py')]
        self.mcp = Stdio(self.path, self.meter, command=command, audit=self.new_dispatch_capture())
        self.addCleanup(self.check_stage2_cache)
        self.addCleanup(self.cleanup_session)
        self.mcp.initialize()
        sample = listeners({'23847'})
        require(not sample, 'Retired port has a listener during the private stdio phase')
        print(f'{self.meter.label} private-stdio 23847 listeners={len(sample)}', flush=True)
        if self.meter.label == 'T13':
            record('t13_private_bind', port=23847, listener_count=len(sample))
        if self.meter.label == 'T9':
            self.clipboard()
            self.setup_done = time.perf_counter()

    def new_dispatch_capture(self):
        if not os.environ.get(RECEIPT_ENV):
            return None
        from stage2_dispatch_capture import Capture

        capture = Capture()
        self.addCleanup(capture.close)
        return capture

    def aggregator_command(self):
        return None

    def paste_fixture(self):
        return notepad(self.directory)

    def cleanup_session(self):
        try:
            self.mcp.close(graceful=True)
            if self.meter.label == 'T10':
                self.mcp.expect_marks('closed')
                require(self.mcp.marks.empty(), 'Unexpected trailing transport events')
        finally:
            if hasattr(self, 'clear_clipboard'):
                self.final_clipboard_cleanup()

    def clipboard(self):
        # Import only after setting the unique path. Never query old clipboard contents.
        sys.path.insert(0, str(ROOT / 'src'))
        try:
            with env_value('APPDATA', self.directory / 'roaming'):
                from rustpilot_mcp.vault import Vault, clear_clipboard, read_clipboard, write_clipboard
        finally:
            sys.path.pop(0)
        self.Vault, self.read_clipboard, self.write_clipboard = Vault, read_clipboard, write_clipboard
        self.clear_clipboard = clear_clipboard
        self.final_clipboard_cleanup()

    def local_vault_call(self, name, *args):
        with env_value('APPDATA', self.directory / 'roaming'):
            return getattr(self.Vault(), name)(*args)

    def final_clipboard_cleanup(self):
        require(self.clear_clipboard() is not False, 'Could not clear the live audit clipboard')
        self.assert_clipboard_empty()

    def assert_clipboard_empty(self, diagnostic='The live audit clipboard was not empty'):
        require(clipboard_empty() and self.read_clipboard() == '', diagnostic)

    def stage_clipboard(self, value):
        require(self.write_clipboard(value) is not False, 'Could not write dummy clipboard content')
        require(self.read_clipboard() == value, 'Dummy clipboard write was not delivered')

    def call(self, tool_name, /, **args):
        return self.call_with_correlation(tool_name, **args)[0]

    def call_with_correlation(self, tool_name, /, **args):
        frame, correlation = self.mcp.request_with_correlation(*tool(tool_name, **args))
        assert_no_images(frame)
        return payload(frame), correlation

    def vault_ok(self, tool_name, **args):
        return self.vault_ok_with_correlation(tool_name, **args)[0]

    def vault_ok_with_correlation(self, tool_name, **args):
        result, correlation = self.call_with_correlation(tool_name, **args)
        require(result.get('ok') is True, f'{tool_name} did not report success')
        return result, correlation

    def capture(self, name, value):
        return self.capture_with_correlation(name, value)[0]

    def capture_with_correlation(self, name, value):
        self.stage_clipboard(value)
        result, correlation = self.vault_ok_with_correlation(
            'vault_capture_from_clipboard', name=name, service='audit', clear_clipboard=True)
        self.assert_clipboard_empty()  # No polling: the tool must wipe before reporting success.
        require(result.get('length') == len(value), 'Capture returned incorrect length metadata')
        return result, correlation

    def export(self, name, variable, expected):
        path = self.directory / '.env'
        require(not path.exists(), 'Expected a fresh temporary env file')
        self.addCleanup(path.unlink, missing_ok=True)
        _, correlation = self.vault_ok_with_correlation('vault_write_env', name=name, env_path=str(path),
                                                        var_name=variable)
        require(path.exists() and regular_file(path), 'Expected a regular temporary env file')
        line = path.read_text(encoding='utf-8-sig').splitlines()
        require(len(line) == 1 and line[0].partition('=')[0] == variable,
                'Temporary env file did not contain exactly the requested variable')
        value = line[0].partition('=')[2]
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        require(value == expected, 'Temporary env file did not contain the exact stored canary')
        path.unlink()
        require(not path.exists(), 'Temporary env file remained after deletion')
        self.mcp.assert_observed('export-verified-and-unlinked', correlation)
        return value

    def test_T08_discovery(self):
        names = []
        params = {}
        for _ in range(16):
            frame, correlation = self.mcp.request_with_correlation('tools/list', params)
            if self.mcp.audit is not None:
                from rustpilot_mcp.dispatch_audit import Outcome, Route

                require(self.mcp.audit.matches.get(('T8', correlation)) ==
                        (Outcome.COMPLETE, ((Route.CONTROL, 'tools/list', Outcome.ACK),)),
                        'Discovery did not reach the local aggregator handler')
            data = frame.get('result', {})
            require(isinstance(data.get('tools'), list), 'Invalid discovery reply')
            for item in data['tools']:
                assert_public_contract(item)
                names.append(item['name'])
            if not (cursor := data.get('nextCursor')):
                break
            params = {'cursor': cursor}
        else:
            raise AuditFailure('Discovery pagination did not finish')
        require(len(names) == 14 and set(names) == TOOL_CONTRACT.keys(), 'Discovery manifest is not the exact 14 allowed tools')
        require(self.meter.received < 32000, 'Initialization plus discovery exceeded the 32000-byte limit')
        self.mcp.assert_observed('public-manifest-and-budget', correlation)
        print(f'T8 byte reduction vs Stage 1 (210883 B): {1 - self.meter.received / 210883:.2%}', flush=True)

    def test_T09_capture_file_copy_delete(self):
        name = 'TEST_CANARY'
        result, correlation = self.capture_with_correlation(name, CANARY)
        require(result.get('length') == 36 and result.get('last4') == 'CRET', 'Capture returned incorrect canary metadata')
        require(self.path.exists() and regular_file(self.path) and self.path.stat().st_size > 0,
                'Capture did not persist state to the isolated disk file')
        self.mcp.assert_observed('captured-and-persisted', correlation)

        def listed(data):
            require(data.get('ok') is True and isinstance(data.get('entries'), list), 'Vault list did not succeed')
            require(not any(secret in text for text in walk(data) if isinstance(text, str) for secret in SECRETS),
                    'Plaintext secret appeared in vault list metadata')
            return {entry['name']: entry for entry in data['entries']}

        self.assert_encrypted_files()
        for data in (self.local_vault_call('vault_list'), self.vault_ok('vault_list')):
            entries = listed(data)
            require(set(entries) == {name} and entries[name].get('last4') == 'CRET',
                    'Fresh disk/MCP listing did not match the captured entry')
        self.export(name, 'RP_STAGE2_DUMMY', CANARY)

        # The captured value is already read when the real atomic file replace
        # fails. Even on that path the caller requested a clipboard clear.
        persisted = self.path.read_bytes()
        self.stage_clipboard(CAPTURE_FAILURE_SECRET)
        with pin_test_file(self.path):
            failure, locked_capture = self.mcp.request_with_correlation(
                *tool('vault_capture_from_clipboard', name='TEST_FAILED_CAPTURE',
                      service='audit', clear_clipboard=True))
        assert_fixed_failure(failure, 'locked capture state file')
        self.assert_clipboard_empty('Failed capture left its canary on the clipboard')
        self.mcp.assert_observed('locked-capture-cleared', locked_capture)
        require(self.path.read_bytes() == persisted and set(listed(self.vault_ok('vault_list'))) == {name},
                'Failed capture changed the previously stored state')
        empty_capture = self.mcp.request(*tool('vault_capture_from_clipboard', name='TEST_EMPTY_CAPTURE'))
        assert_fixed_failure(empty_capture, 'empty clipboard capture')
        self.assert_clipboard_empty()
        stage_oversized_clipboard()
        oversized = self.mcp.request(*tool('vault_capture_from_clipboard', name='TEST_OVERSIZED_CAPTURE',
                                          service='audit', clear_clipboard=True))
        assert_fixed_failure(oversized, 'oversized Unicode capture after opening the clipboard')
        self.assert_clipboard_empty('Rejected oversized Unicode payload was not wiped')
        require(self.path.read_bytes() == persisted and set(listed(self.vault_ok('vault_list'))) == {name},
                'Oversized capture changed the previously stored state')

        env_path = self.directory / '.env'
        self.mcp.watch_private_path(env_path)
        original = b'RP_SYNTHETIC=original\r\n'
        with env_path.open('xb') as stream:
            stream.write(original)
        try:
            with pin_test_file(env_path):
                failure = self.mcp.request(*tool('vault_write_env', name=name, env_path=str(env_path),
                                                 var_name='RP_SYNTHETIC'))
            assert_fixed_failure(failure, 'locked env file')
            require(regular_file(env_path) and env_path.read_bytes() == original,
                    'Failed export did not preserve the locked env file byte for byte')

            # Allow the writer to open and read the original, but deny one byte
            # in the appended assignment. Writing the original range remains
            # legal, so this should report a verified rollback over MCP.
            appended_var = 'RP_ROLLBACK_APPEND'
            with pin_test_file(env_path, lock_byte=len(original) + 2):
                failure = self.mcp.request(*tool('vault_write_env', name=name, env_path=str(env_path),
                                                 var_name=appended_var))
                assert_fixed_failure(failure, 'env append byte-range lock', code='ENV_WRITE_ROLLED_BACK')
                require(file_matches_original(env_path, original),
                        'MCP export failure did not restore the original env bytes')

            # A shared lock on the first existing byte allows read access, but
            # prevents both the attempted write and rollback of that byte.
            with pin_test_file(env_path, lock_byte=0, shared=True):
                require(file_matches_original(env_path, original), 'Shared byte lock did not permit original env reads')
                failure = self.mcp.request(*tool('vault_write_env', name=name, env_path=str(env_path),
                                                 var_name=appended_var))
                assert_fixed_failure(failure, 'env original byte shared lock', code='ENV_RECOVERY_INCOMPLETE')
                require(file_matches_original(env_path, original), 'First-byte lock let the fixture write alter its file')
            self.vault_ok('vault_write_env', name=name, env_path=str(env_path), var_name=appended_var)
            expected = original + f'{appended_var}={CANARY}\r\n'.encode('ascii')
            require(regular_file(env_path) and env_path.read_bytes() == expected,
                    'Export did not append the expected assignment after removing the byte-range lock')
        finally:
            env_path.unlink(missing_ok=True)

        short = self.capture('TEST_SHORT', 'Qz')
        short_entries = listed(self.vault_ok('vault_list'))
        require(short.get('last4') == '****' and short_entries['TEST_SHORT'].get('last4') == '****'
                and not any('Qz' in text for text in walk([short, short_entries]) if isinstance(text, str)),
                'Short secrets must be fully masked in capture and list metadata')

        _, correlation = self.vault_ok_with_correlation('vault_copy_to_clipboard', name=name, auto_clear_seconds=2)
        require(self.read_clipboard() == CANARY, 'Vault copy did not deliver the stored canary')
        clipboard_history_flags()
        limit = time.monotonic() + 4
        while not clipboard_empty() and time.monotonic() < limit:
            time.sleep(.05)
        self.assert_clipboard_empty('Vault copy auto-clear did not empty the clipboard by its deadline')
        self.mcp.assert_observed('copy-and-auto-clear-verified', correlation)

        for replace in (False, True):
            self.vault_ok('vault_copy_to_clipboard', name=name, auto_clear_seconds=1)
            with hold_clipboard():
                # Hold past the timer and one normal Win32 open retry window.
                time.sleep(2.25)
                if replace:
                    contended_replacement_format(publish=True)
            if replace:
                time.sleep(2)
                require(contended_replacement_format(), 'Contended auto-clear wiped an unrelated replacement')
                self.final_clipboard_cleanup()
            else:
                deadline = time.monotonic() + 4
                while not clipboard_empty() and time.monotonic() < deadline:
                    time.sleep(.05)
                self.assert_clipboard_empty('Auto-clear did not retry and wipe its own write after contention')

        for replacement in ('RP_STAGE2_REPLACEMENT', CANARY):
            self.vault_ok('vault_copy_to_clipboard', name=name, auto_clear_seconds=2)
            # A new write has a new sequence even when its text is identical.
            self.stage_clipboard(replacement)
            time.sleep(2.3)
            require(self.read_clipboard() == replacement, 'An old auto-clear timer erased a replacement write')
        self.final_clipboard_cleanup()
        for entry in (name, 'TEST_SHORT'):
            self.vault_ok('vault_delete', name=entry)
        require(not listed(self.local_vault_call('vault_list')), 'Deleted entries remained on disk')
        listing, correlation = self.vault_ok_with_correlation('vault_list')
        require(not listed(listing), 'Deleted entries remained in the MCP listing')
        self.mcp.assert_observed('deleted-list-empty', correlation)
        self.capture(name, CANARY)
        self.vault_ok('vault_copy_to_clipboard', name=name, auto_clear_seconds=30)
        require(self.read_clipboard() == CANARY, 'Shutdown fixture did not receive its own clipboard write')
        # The pending timer cannot reach its 30 s deadline during the 8 s EOF
        # wait. This must be shutdown cleanup, not a timer or our finalizer.
        self.mcp.close(graceful=True)
        self.assert_clipboard_empty('Graceful EOF left a pending timed clipboard write behind')
        for preserve_replacement in (False, True):
            self.assert_exhausted_timer_shutdown(preserve_replacement=preserve_replacement)
            self.assert_nonce_only_shutdown(preserve_replacement=preserve_replacement)
        self.assert_encrypted_files()

    def assert_nonce_only_shutdown(self, *, preserve_replacement):
        # Exercise the cleanup entry point with a real published receipt. The
        # only simulation is recording the known fallback state (no sequence);
        # the receipt, clipboard owner, lock and all cleanup calls are real.
        from rustpilot_mcp import store

        self.assert_clipboard_empty()
        try:
            sequence = self.write_clipboard(CANARY)
            with store._CLIPBOARD_LOCK:
                write = store._PENDING_WRITE
                require(write is not None and write.sequence == sequence and sequence > 0
                        and write.owner and write.format_id and len(write.nonce) == 32,
                        'Nonce-only fixture did not receive a real tracked clipboard receipt')
                assert_os_clipboard_receipt(write)
                pending = write._replace(sequence=0)
                store._remember_write(pending)
            with threaded_clipboard_hold():
                require(store.cleanup_clipboard_on_shutdown() is False,
                        'Nonce-only cleanup did not report exhaustion under a real clipboard lock')
            with store._CLIPBOARD_LOCK:
                require(store._PENDING_WRITE == pending, 'Exhaustion discarded the real nonce-only receipt')
            assert_os_clipboard_receipt(pending)
            require(self.read_clipboard() == CANARY, 'Nonce-only publication did not survive the locked attempts')
            if preserve_replacement:
                # Use an independent native publisher: calling store.write_clipboard
                # here would replace the pending receipt in the code under test.
                with hold_clipboard():
                    contended_replacement_format(publish=True)
                require(contended_replacement_format(), 'Nonce-only shutdown replacement did not land')
                with store._CLIPBOARD_LOCK:
                    require(store._PENDING_WRITE == pending, 'Fixture replaced the pending nonce in process state')
            require(store.cleanup_clipboard_on_shutdown() is True, 'Nonce-only shutdown cleanup did not resolve the receipt')
            with store._CLIPBOARD_LOCK:
                require(store._PENDING_WRITE is None, 'Nonce-only cleanup retained a receipt after resolving it')
            if preserve_replacement:
                require(contended_replacement_format(), 'Nonce-only cleanup erased an unrelated replacement')
            else:
                self.assert_clipboard_empty('Nonce-only cleanup left its own clipboard formats behind')
        finally:
            self.final_clipboard_cleanup()

    def assert_exhausted_timer_shutdown(self, *, preserve_replacement):
        self.assert_clipboard_empty()
        with tempfile.TemporaryDirectory(prefix='expiry-', dir=self.directory) as directory:
            client = Stdio(Path(directory) / 'state.json', self.meter, audit=self.new_dispatch_capture())
            try:
                client.initialize()
                name = 'TEST_EXHAUSTED_TIMER'
                self.stage_clipboard(CANARY)
                result = payload(client.request(*tool('vault_capture_from_clipboard', name=name,
                                                      service='audit', clear_clipboard=True)))
                require(result.get('ok') is True and result.get('length') == len(CANARY),
                        'Retry-exhaustion fixture could not persist its own canary')
                self.assert_clipboard_empty()
                payload(client.request(*tool('blind_mode_enter', reason=REASON)))
                result = payload(client.request(*tool('vault_copy_to_clipboard', name=name, auto_clear_seconds=2)))
                require(result.get('ok') is True, 'Retry-exhaustion fixture could not publish its timed value')
                require(self.read_clipboard() == CANARY, 'Retry-exhaustion fixture did not receive the timed value')
                status = payload(client.request(*tool('blind_mode_status')))
                require(status.get('active') is True and status.get('clipboard_cleanup_pending') is False,
                        'A scheduled timer was reported as an unresolved clipboard cleanup')
                with threaded_clipboard_hold():
                    # Wait for the actual stderr verdict, not a guessed retry
                    # duration. This thread still owns the lock when it arrives.
                    require(client.cleanup_exhausted.wait(timeout=10),
                            'Timed clipboard cleanup did not report retry exhaustion while held')
                    status = payload(client.request(*tool('blind_mode_status')))
                    require(status.get('active') is True and status.get('clipboard_cleanup_pending') is True,
                            'Blind status did not report exhausted owned-write cleanup as unresolved')
                    failure = client.request(*tool('blind_mode_exit', clear_clipboard=False))
                    assert_fixed_failure(failure, 'skip-clear exit with unresolved timed write',
                                         code='CLIPBOARD_CLEANUP_PENDING')
                    status = payload(client.request(*tool('blind_mode_status')))
                    require(status.get('active') is True and status.get('clipboard_cleanup_pending') is True,
                            'Unresolved timed cleanup allowed the blind lock or pending flag to reset')
                require(self.read_clipboard() == CANARY, 'The timed write was not pending after retry exhaustion')
                if preserve_replacement:
                    replacement = 'RP_AUDIT_AFTER_EXHAUSTION_REPLACEMENT'
                    self.stage_clipboard(replacement)
                client.close(graceful=True)
                if preserve_replacement:
                    require(self.read_clipboard() == replacement,
                            'Graceful shutdown erased the replacement after timer retry exhaustion')
                else:
                    self.assert_clipboard_empty('Graceful shutdown did not clear the write after timer retry exhaustion')
                self.assert_encrypted_files()
            finally:
                try:
                    client.close()
                finally:
                    self.final_clipboard_cleanup()
        require(not Path(directory).exists(), 'Retry-exhaustion aggregator temporary directory remained')

    def assert_encrypted_files(self):
        # The explicitly requested .env file is inspected and removed in export(), never by this scan.
        count = 0
        for parent, dirs, files in os.walk(self.directory, followlinks=False):
            for name in dirs:
                path = Path(parent) / name
                require(not path.is_symlink() and not path.is_junction(), 'Unexpected reparse in audit directory')
            for name in files:
                path = Path(parent) / name
                require(regular_file(path) and path.stat().st_size <= 16 * 1024 * 1024,
                        'Unexpected or oversized file in the isolated audit directory')
                count += 1
                raw = path.read_bytes()
                require(not any(value in raw for value in SECRET_BYTES), 'Plaintext canary persisted outside explicit env export')
        require(count > 0, 'No isolated state files to inspect')

    def dispatch_count(self, *, active):
        status = self.call('blind_mode_status')
        count = status.get('upstream_dispatch_count')
        require(status.get('active') is active, 'Blind status did not report the expected top-level active state')
        require(type(count) is int and count >= 0, 'Missing or invalid upstream transport dispatch count')
        return count

    def test_T10_blind_gate(self):
        self.clipboard()
        with scratch() as (hwnd, _, title), scratch_console() as (pane, _):
            allowed, steps, allowed_label, denied_label = exercise_gate(self.mcp, hwnd, clear_clipboard=True)
            assert_batch(allowed, steps, hwnd, title)
            assert_observation(allowed['results'][0], hwnd, title, batch_row=True)
            self.assert_clipboard_empty()
            initial = self.dispatch_count(active=False)
            require(initial == 2, 'Exit replayed a racing request')
            self.require_no_dispatch(denied_label)
            record('live_route', case='T10', correlation=allowed_label, method='tools/call', tool='desktop_batch',
                   scenario='batch-before-blind-entry', mode='text', target='owned-scratch',
                   transport='aggregator-stdio', backend='rust-uia', verified_leg='screenshot', fresh=True,
                   result='ordered-batch-with-owned-scratch-uia-verified')
            record('live_route', case='T10', correlation=denied_label, method='tools/call', tool='desktop_batch',
                   scenario='blind-entry-before-batch', mode='text', target='owned-scratch',
                   transport='aggregator-stdio', backend='blocked-dispatch',
                   result='BLIND_MODE_ACTIVE', unchanged_dispatch_count=initial)
            frame, image_correlation = self.mcp.request_with_correlation(
                *tool('desktop_observe', hwnd=str(hwnd), mode='image'))
            self.mcp.expect_marks('write-capture', 'matched')
            assert_scoped_png(frame, hwnd, title)
            calibrated = self.dispatch_count(active=False)
            require(calibrated == initial + 1, 'Transport count did not increment once for the allowed scoped PNG')
            record('live_route', case='T10', correlation=image_correlation, method='tools/call',
                   tool='desktop_observe', mode='image', target='owned-scratch', transport='aggregator-stdio',
                   backend='private-capture-stdio', result='scoped-png-verified')
            self.stage_clipboard('RP_STAGE2_BLIND_CLIPBOARD')
            self.call('blind_mode_enter', reason=REASON)
            require(self.dispatch_count(active=True) == calibrated, 'Blind entry dispatched upstream')
            with tempfile.TemporaryDirectory(prefix='second-', dir=self.directory) as second:
                assert_second_process_rejected(Path(second) / 'state.json', self.meter)
            require(not Path(second).exists(), 'Rejected second aggregator temporary directory remained')
            require(self.dispatch_count(active=True) == calibrated, 'Second startup changed the first aggregator state')
            scoped_image = {'hwnd': str(hwnd), 'detail': 'image', 'mode': 'background', 'confirmImage': True}
            image_step = {'tool': 'screenshot', 'params': scoped_image}
            probes = [
                ('retired screenshot alias', tool('desktop_screenshot')),
                ('image observe', tool('desktop_observe', hwnd=str(hwnd), mode='image')),
                ('OCR observe', tool('desktop_observe', hwnd=str(hwnd), mode='ocr')),
                ('text on image-capable route', tool('desktop_observe', hwnd=str(hwnd), mode='text')),
                ('window listing', tool('desktop_windows')),
                ('window action', tool('desktop_action', action='window', params={'action': 'list'})),
                ('unknown direct route', tool('stage2_unknown')),
                ('unprefixed screenshot alias', tool('screenshot', **scoped_image)),
                ('batch screenshot', tool('desktop_batch', steps=[image_step])),
                ('batch screenshot alias', tool('desktop_batch', steps=[{'tool': 'desktop_screenshot', 'params': scoped_image}])),
                ('nested macro', tool('desktop_batch', steps=[{'tool': 'run_macro', 'params': {'steps': [image_step]}}])),
                ('nested batch', tool('desktop_batch', steps=[{'tool': 'desktop_batch', 'params': {'steps': [image_step]}}])),
                ('unknown batch route', tool('desktop_batch', steps=[{'tool': 'stage2_unknown', 'params': {}}])),
                ('clipboard batch route', tool('desktop_batch', steps=[{'tool': 'clipboard', 'params': {'action': 'read'}}])),
                ('terminal batch route', tool('desktop_batch', steps=[{'tool': 'terminal', 'params': {
                    'action': 'run', 'paneId': str(pane), 'input': "'RP'+'_DENIED'", 'preferClipboard': False,
                    'method': 'background', 'source': 'uia', 'until': {'mode': 'pattern', 'pattern': 'RP_DENIED'}}}])),
                ('direct terminal route', tool('desktop_terminal', command="'RP'+'_DENIED'", pane_id=str(pane), pattern='RP_DENIED')),
                ('invalid screenshot target', tool('desktop_batch', steps=[{'tool': 'screenshot', 'params': {'hwnd': '0'}}])),
                ('denied later step', tool('desktop_batch', steps=[*steps_for(hwnd), image_step])),
            ]
            # Multiple in-flight requests on one real SDK transport, including an idempotent enter.
            ids = self.mcp.send_many([request for _, request in probes] + [tool('blind_mode_enter', reason=REASON)])
            replies = self.mcp.receive(ids)
            probe_correlations = [replies[ident][2] for ident in ids[:-1]]
            for request_id, (label, _) in zip(ids, probes):
                assert_denied(replies[request_id][0], label)
            require(payload(replies[ids[-1]][0]).get('active') is True, 'Concurrent enter lost the lock')
            require(self.dispatch_count(active=True) == calibrated, 'A denied blind-mode request dispatched upstream')
            for correlation, (label, (_, params)) in zip(probe_correlations, probes, strict=True):
                self.require_no_dispatch(correlation)
                record('live_route', case='T10', correlation=correlation, method='tools/call', tool=params['name'],
                       scenario=label, transport='aggregator-stdio', backend='blocked-dispatch',
                       result='BLIND_MODE_ACTIVE', unchanged_dispatch_count=calibrated)
            require(self.read_clipboard() == 'RP_STAGE2_BLIND_CLIPBOARD', 'Denied calls changed the dummy clipboard')
            # Cause a real OS failure, not an injected exception. An exit that
            # cannot clear the clipboard must not silently disarm the gate.
            with hold_clipboard():
                failed_exit = self.mcp.request(*tool('blind_mode_exit', clear_clipboard=True))
            assert_fixed_failure(failed_exit, 'explicit blind exit with locked clipboard',
                                 code='CLIPBOARD_CLEANUP_PENDING')
            state = self.call('blind_mode_status')
            require(state.get('active') is True and state.get('clipboard_cleanup_pending') is True,
                    'Failed explicit clear disarmed the lock or failed to record pending cleanup')
            require(self.read_clipboard() == 'RP_STAGE2_BLIND_CLIPBOARD', 'Failed explicit clear changed the dummy clipboard')
            assert_denied(self.mcp.request(*tool('desktop_observe', hwnd=str(hwnd), mode='image')), 'after failed exit')
            require(self.dispatch_count(active=True) == calibrated, 'A failed exit or subsequent denial dispatched upstream')
            self.call('blind_mode_exit', clear_clipboard=True)
            self.assert_clipboard_empty()
            require(self.call('blind_mode_status').get('clipboard_cleanup_pending') is False,
                    'Verified explicit clear did not resolve pending cleanup')
            require(self.dispatch_count(active=False) == calibrated, 'Blind exit dispatched upstream')
            frame, correlation = self.mcp.request_with_correlation(
                *tool('desktop_observe', hwnd=str(hwnd), mode='text'))
            assert_no_images(frame)
            assert_observation(payload(frame), hwnd, title)
            require(self.dispatch_count(active=False) == calibrated + 1, 'Allowed observation did not dispatch exactly once')
            self.mcp.expect_marks('write-native', 'matched')
            record('live_route', case='T10', correlation=correlation, method='tools/call',
                   tool='desktop_observe', mode='text', target='owned-scratch', transport='aggregator-stdio',
                   backend='private-native-stdio/rust-uia', fresh=True, result='owned-scratch-uia-verified')

    def terminal_redaction(self, name, secret):
        value = self.export(name, 'RP_S2', secret)
        # The secret is sourced from an actual vault export, not the MCP request
        # or the command line; the PowerShell completion marker is echo-immune.
        with env_value('RP_S2', value), scratch_console() as (hwnd, _):
            result, correlation = self.call_with_correlation('desktop_terminal', command="$env:RP_S2; 'RP'+'_S2_DONE'",
                               pane_id=str(hwnd), pattern='RP_S2_DONE')
        match = next((item for item in objects(result) if isinstance(item.get('output'), str)
                      and item.get('ok') is True and str(item.get('hwnd')) == str(hwnd)), None)
        require(match is not None, 'Terminal result was not successful and scoped to the disposable pane')
        require(match.get('completion', {}).get('reason') == 'pattern_matched'
                and match.get('outputIntegrity') == 'ok', 'Terminal read did not complete with intact pattern output')
        lines = [line.strip() for line in match['output'].splitlines()]
        require(lines.count('RP_S2_DONE') == 1 and f'[REDACTED:{name}]' in lines[:lines.index('RP_S2_DONE')],
                'Missing redacted stdout before the exact completion marker')
        self.assert_clipboard_empty()
        self.require_dispatch(correlation, 'desktop-stdio', 'terminal')
        self.mcp.assert_observed('terminal-uia-redaction-verified', correlation)

    def test_T11_terminal_redaction(self):
        self.clipboard()
        self.capture('TEST_CANARY', CANARY)
        self.terminal_redaction('TEST_CANARY', CANARY)
        name = 'TEST_SHORT_TERMINAL'
        short = self.capture(name, SHORT_TERMINAL)
        try:
            require(short.get('last4') == '****', 'Short terminal canary was not masked on capture')
            self.terminal_redaction(name, SHORT_TERMINAL)
        finally:
            # A leak poisons the wire client. Delete via the real local API even
            # on that path, so this short entry cannot mask unrelated fixtures.
            require(self.local_vault_call('vault_delete', name).get('ok') is True,
                    'Could not delete the short terminal canary')
        entries = self.vault_ok('vault_list').get('entries', [])
        require({entry['name'] for entry in entries} == {'TEST_CANARY'}, 'Short terminal canary was not removed')

        # An exact JSON-looking string, not a substring in prose, exercises
        # parse-before-redact behavior. The native window owns that exact title;
        # the upstream must still yield useful UIA results with a redacted title.
        name = 'TEST_JSON_SECRET'
        self.stage_clipboard(JSON_SECRET)
        require(self.local_vault_call('vault_capture_from_clipboard', name, 'audit', True).get('ok') is True,
                'Real DPAPI store did not capture the JSON secret')
        self.assert_clipboard_empty()
        try:
            with scratch() as (hwnd, _, title), scratch_title(hwnd, title, JSON_SECRET):
                frame, correlation = self.mcp.request_with_correlation(
                    *tool('desktop_observe', hwnd=str(hwnd), mode='text'))
                assert_no_images(frame)
                assert_observation(payload(frame), hwnd, f'[REDACTED:{name}]')
                require(frame['result']['content'] == [], 'UIA data was duplicated as MCP text')
                self.require_dispatch(correlation, 'native-uia-stdio', 'native_uia_observe')
                self.mcp.assert_observed('fresh-rust-uia-owned-title-redacted', correlation)
        finally:
            require(self.local_vault_call('vault_delete', name).get('ok') is True,
                    'Could not delete the JSON secret after the audit')
        self.assert_encrypted_files()

    def test_T12_paste(self):
        with event_window('T12'):
            correlation = self.check_owned_paste()
        record('t12_verified_completion', case='T12', correlation=correlation,
               editor='exact-match-then-cleared', clipboard='empty', event26='zero')

    def check_owned_paste(self):
        self.clipboard()
        self.capture('TEST_PASTE_CANARY', PASTE)
        with self.paste_fixture() as (hwnd, editor, owner):
            # Focus the blank fixture before entering blind mode. No observation
            # or desktop call follows activation of blind mode; paste is real.
            if not notepad_has_focus(hwnd, editor):
                self.call('desktop_windows', action='focus', hwnd=str(hwnd))
                focus_notepad_editor(hwnd, editor, owner)
            self.call('blind_mode_enter', reason=REASON)
            require(self.call('blind_mode_status').get('active') is True, 'Paste fixture did not enter blind mode')
            require(notepad_has_focus(hwnd, editor) and window_pid(hwnd) == owner and window_pid(editor) == owner,
                    'The owned Notepad editor must have focus immediately before paste')
            try:
                replacement = 'RP_AUDIT_PASTE_LOCK_DUMMY'
                self.stage_clipboard(replacement)
                with hold_clipboard():
                    failure, correlation = self.mcp.request_with_correlation(
                        *tool('vault_paste_into_focused', name='TEST_PASTE_CANARY', press_enter=False))
                assert_fixed_failure(failure, 'clipboard-locked paste')
                require(self.read_clipboard() == replacement, 'Failed paste did not preserve the prior dummy clipboard write')
                require(window_pid(hwnd) == owner and user32().IsChild(hwnd, editor) and window_pid(editor) == owner
                        and edit_matches(editor, ''), 'Failed paste changed the owned Notepad editor')
                self.require_paste_dispatch(correlation, allowed=False)
                self.mcp.assert_observed('clipboard-locked-failure-preserved-editor', correlation)
                self.final_clipboard_cleanup()
                require(notepad_has_focus(hwnd, editor) and window_pid(hwnd) == owner and window_pid(editor) == owner,
                        'The owned Notepad editor lost focus before the allowed paste')
                _, correlation = self.vault_ok_with_correlation(
                    'vault_paste_into_focused', name='TEST_PASTE_CANARY', press_enter=False)
            except Exception:
                # Keep the owned target open until the aggregator cannot send delayed input.
                self.mcp.close()
                raise
            self.assert_clipboard_empty()
            require(user32().IsChild(hwnd, editor) and window_pid(editor) == owner,
                    'The owned Notepad editor changed during paste')
            require(edit_matches(editor, PASTE), 'Independent Notepad read did not match the exact pasted canary')
            self.require_paste_dispatch(correlation, allowed=True)
            self.mcp.assert_observed('owned-editor-paste-verified', correlation)
        self.call('blind_mode_exit', clear_clipboard=True)
        self.assert_clipboard_empty()
        self.assert_encrypted_files()
        return correlation

    def require_no_dispatch(self, correlation):
        if os.environ.get(RECEIPT_ENV):
            from rustpilot_mcp.dispatch_audit import Outcome

            require(self.mcp.audit.matches.get((self.meter.label, correlation)) == (Outcome.DENIED, ()),
                    'Blind denial did not match a no-dispatch audit record')

    def require_dispatch(self, correlation, route, operation):
        if not os.environ.get(RECEIPT_ENV):
            return
        from rustpilot_mcp.dispatch_audit import Outcome, Route

        capture = self.mcp.audit
        match = capture.matches.get((self.meter.label, correlation)) if capture is not None else None
        legs = tuple(leg for leg in match[1] if leg[0] in (Route.DESKTOP_STDIO, Route.NATIVE_STDIO)) if match else ()
        # Result redaction may legitimately call DPAPI during a desktop exchange.
        require(match is not None and match[0] is Outcome.COMPLETE
                and legs == ((Route(route), operation, Outcome.ACK),),
                'Missing matching backend acknowledgment for the asserted result')

    def require_paste_dispatch(self, correlation, *, allowed):
        if not os.environ.get(RECEIPT_ENV):
            return
        from rustpilot_mcp.dispatch_audit import Outcome, Route

        capture = self.mcp.audit
        require(capture is not None and ('T12', correlation) in capture.matches,
                'Missing matched paste dispatch capture')
        _, legs = capture.matches['T12', correlation]
        require(all(leg[0] in (Route.INPUT, Route.DPAPI) for leg in legs),
                'Paste unexpectedly dispatched to a desktop child')
        actual = tuple(leg for leg in legs if leg[0] is Route.INPUT)
        expected = ((Route.INPUT, 'send_input', Outcome.ACK),) if allowed else ()
        require(actual == expected, 'Paste input dispatch did not match clipboard outcome')
        if allowed:
            before_input = legs[:legs.index(expected[0])]
            require((Route.DPAPI, 'unprotect', Outcome.ACK) in before_input,
                    'Missing acknowledged paste DPAPI dispatch before input')

    def test_T13_proxy_observe_batch(self):
        with scratch() as (hwnd, _, title):
            steps = steps_for(hwnd)
            assert_observation(self.call('desktop_observe', hwnd=str(hwnd), mode='text'), hwnd, title)
            assert_batch(self.call('desktop_batch', steps=steps), steps, hwnd, title)
            # Change owned UI after warming both routes. A cached warm reply cannot
            # contain this newly generated title. Persist only the assertion outcome.
            changed = f'RP freshness {uuid4().hex}'
            with scratch_title(hwnd, title, changed):
                self.meter.steady = True
                frame, correlation = self.mcp.request_with_correlation(
                    *tool('desktop_observe', hwnd=str(hwnd), mode='text'))
                assert_no_images(frame)
                result = payload(frame)
                assert_observation(result, hwnd, changed)
                require(title not in walk(result), 'Steady observation still contained the warm title')
                record('live_route', case='T13', correlation=correlation, method='tools/call',
                       tool='desktop_observe', mode='text', target='owned-scratch', transport='aggregator-stdio',
                       backend='rust-uia', fresh=True, freshness_check='post-warm-title-change-observed',
                       result='owned-scratch-uia-verified')
                frame, correlation = self.mcp.request_with_correlation(*tool('desktop_batch', steps=steps))
                assert_no_images(frame)
                result = payload(frame)
                assert_batch(result, steps, hwnd, changed)
                record('live_route', case='T13', correlation=correlation, method='tools/call',
                       tool='desktop_batch', mode='text', target='owned-scratch', transport='aggregator-stdio',
                       backend='rust-uia', verified_leg='screenshot', other_backend='unverified', fresh=True,
                       result='ordered-batch-with-owned-scratch-uia-verified')

    def check_stage2_cache(self):
        # The upstream cache home is a direct child of this fixture's TEMP.
        # Check before TemporaryDirectory could silently remove a leftover.
        try:
            require(not any(path.name.casefold().startswith('rustpilot-desktop-')
                            for path in self.directory.iterdir()),
                    'Stage 2 desktop cache home remained after child shutdown')
        except OSError:
            raise AuditFailure('Stage 2 desktop cache metadata unverified') from None
        type(self).cache_checked.add(self.directory)

    def verify_t14_prerequisites(self):
        prior = type(self).directories - {self.directory}
        for path in prior:
            try:
                path.lstat()
            except FileNotFoundError:
                continue
            except OSError:
                raise AuditFailure('Prior Stage 2 fixture removal unverified') from None
            raise AuditFailure('A previous Stage 2 temporary directory still exists')
        require(len(prior) == 6 and prior == type(self).cache_checked,
                'Stage 2 cache cleanup evidence is incomplete')
        require(not any(self.directory.iterdir()), 'T14 fixture was not empty before legacy startup')
        record('t14_private_cleanup', prior_fixtures_removed=len(prior), cache='no-stage2-cache-observed')

    def test_T14_regression_and_cleanup(self):
        require(type(self).passed == {'T8', 'T9', 'T10', 'T11', 'T12', 'T13'},
                'T14 requires T8–T13 to pass in the same live invocation with zero skips')
        self.verify_t14_prerequisites()
        with self.subtests_environment() as env:
            scan = self.local_check([sys.executable, '-u', '-B', 'scripts/secret_scan.py'], env, 30)
            require(scan == 0, 'Repository secret scan failed')
            script = ('import sys, unittest\n'
                      'sys.path.insert(0, "tests")\n'
                      'from stage2_live_support import run_stage1\n'
                      'import test_stage1_desktop_touch as stage1\n'
                      'stage1.t14_listener_pid = int(sys.stdin.buffer.readline(32))\n'
                      'run_stage1(unittest.defaultTestLoader.loadTestsFromName("test_stage1_desktop_touch.Live"), stream=True)\n')
            env['RUSTPILOT_STAGE1_LIVE'] = '1'
            if RECEIPT_ENV in os.environ:
                env[RECEIPT_ENV] = os.environ[RECEIPT_ENV]
            # An exclusive lab only: no public/tunnel process and no Stage 2
            # aggregator is running now. The old Stage 1 transport is not Stage 2 evidence.
            runner = [POWERSHELL, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
                      '-File', 'scripts/start_desktop_touch.ps1', '-Stage1LabOnly', '-Exclusive', '-Action']
            # Own Start before it or its detached worker can run, and keep the
            # Job live through regression. Closing it also covers partial start.
            from stage2_legacy_owner import LegacyOwner
            from stage2_receipts import tcp_rows

            lab = JobAudit()
            try:
                with owned_job([*runner, 'Start'], cwd=ROOT, env=env, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, lifetime_audit=lab) as start:
                    require(start.wait(timeout=15) == 0, 'Stage 1 lab runner did not start')
                    owner = LegacyOwner(lab, start.pid, ROOT, POWERSHELL, env)
                    pid = owner.verify(tcp_rows())
                    self.assert_lab_loopback('start')
                    regression = self.local_check([sys.executable, '-u', '-B', '-c', script], env, 60,
                                                  stage1_stream=True, private_input=f'{pid}\n'.encode('ascii'))
                    owner.verify(tcp_rows())
                    self.assert_lab_loopback('end')
                    require(regression == 0, 'Full live Stage 1 regression did not pass seven tests with zero skips')
                    record('t14_listener_identity', role='owned-pinned-release-listener',
                           proof='same-lab-job-retained-launch-chain-before-and-after')
            finally:
                failing = sys.exc_info()[0] is not None
                try:
                    self.verify_lab_stopped()
                except Exception:
                    if not failing:
                        raise
            record('t14_regression', transport='loopback-http', passed=7, native_t5='PASS_RUST_UIA',
                   native_t5_transport='local-native-verdict')
            print('T14 Stage 1: 7 passed, 0 failures, 0 skips; T5 PASS_RUST_UIA', flush=True)
        require(not any(path.exists() for path in type(self).directories if path != self.directory),
                'A previous Stage 2 temporary directory still exists')
        require(not any(self.directory.iterdir()), 'T14 left files in its temporary directory')
        self.assert_no_repo_state()
        print('T14 cleanup: prior temporary directories removed, no repository vault data, secret scan passed', flush=True)

    @staticmethod
    def verify_lab_stopped():
        try:
            deadline = time.monotonic() + 3
            while (remaining := listeners({'23847'})) and time.monotonic() < deadline:
                time.sleep(.05)
        except (OSError, subprocess.SubprocessError, AuditFailure):
            record('t14_loopback_sample', phase='after-stop', listener_count=UNVERIFIED,
                   listener_addresses=UNVERIFIED)
            raise AuditFailure('Owned Stage 1 lab listener sample unverified') from None
        record('t14_loopback_sample', phase='after-stop', listener_count=len(remaining),
               listener_addresses=[] if not remaining else UNVERIFIED)
        require(not remaining, 'Owned Stage 1 lab listener did not stop')

    @staticmethod
    def assert_lab_loopback(phase):
        sample = listeners({'23847'})
        verified = sample == ['127.0.0.1:23847']
        record('t14_loopback_sample', phase=phase, listener_count=len(sample),
               listener_addresses=sample if verified or not sample else UNVERIFIED)
        require(verified, 'Stage 1 lab listener is not exclusively IPv4 loopback')
        print(f'T14 lab {phase}: 127.0.0.1:23847 only', flush=True)

    @contextmanager
    def subtests_environment(self):
        with tempfile.TemporaryDirectory(prefix='stage1-', dir=self.directory) as value:
            yield child_env(Path(value) / 'state.json')
        require(not Path(value).exists(), 'Stage 1 temporary directory was not removed')

    def local_check(self, command, env, timeout, *, stage1=False, stage1_stream=False, private_input=None):
        observations_persisted = bool(env.get(RECEIPT_ENV))
        try:
            result = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, timeout=timeout, input=private_input,
                                    creationflags=subprocess.CREATE_NO_WINDOW)
        except subprocess.TimeoutExpired as error:
            if not stage1_stream:
                raise
            for pipe in (error.stdout or b'', error.stderr or b''):
                self.meter.count(pipe, local=True)
            self.meter.stage1_stream(error.stdout or b'', exited_successfully=False,
                                     observations_persisted=observations_persisted)
            require(not any(value in pipe for pipe in (error.stdout or b'', error.stderr or b'')
                            for value in SECRET_BYTES), 'Plaintext canary in regression output')
            raise AuditFailure('Stage 1 regression timed out') from None
        for stream in (result.stdout, result.stderr):
            require(not any(value in stream for value in SECRET_BYTES), 'Plaintext canary in regression output')
            self.meter.count(stream, local=True)
        if stage1_stream:
            self.meter.stage1_stream(result.stdout, exited_successfully=result.returncode == 0,
                                     observations_persisted=observations_persisted)
        elif stage1:
            if result.returncode == 0:
                self.meter.stage1(result.stdout)
            else:
                prefix = STAGE1_PARTIAL_PREFIX.encode('ascii')
                if result.stderr.startswith(prefix):
                    self.meter.stage1(result.stderr[len(prefix):], passed=False)
        return result.returncode

    def assert_no_repo_state(self):
        # Inspect names/metadata only, not the contents of any discovered data path.
        ignored = PROTECTED | {'.git', '.pi', '.venv', 'node_modules'}
        for parent, dirs, files in os.walk(ROOT, followlinks=False):
            dirs[:] = [name for name in dirs if name.casefold() not in ignored and not (
                getattr((Path(parent) / name).lstat(), 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)]
            for name in files:
                folded = name.casefold()
                require(not (folded.startswith('vault' + '.enc') or folded.endswith('.enc')
                             or ('vault' in folded and folded.endswith('.json'))), 'File resembling persisted vault state found in repository')
