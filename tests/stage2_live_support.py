"""Private stdio MCP and HWND-scoped helpers for the live Stage 2 gate."""

import base64
import ctypes
from ctypes import wintypes
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from contextvars import ContextVar
import http.client
import io
import json
import os
from pathlib import Path
from queue import Empty, Queue
import re
import subprocess
import sys
from threading import Event, Thread
import time
from traceback import walk_tb
import unittest

from stage2_owned_job import JobAudit, owned_job
from test_stage1_desktop_touch import (ROOT, SCRATCH_BUTTON, SCRATCH_LABEL, SYSTEM32, WM_CLOSE, WM_GETTEXT,
                                       user32, window_pid)

CANARY = 'RP_STAGE2_CANARY_9f8e7d6c5b4a_SECRET'
PASTE = 'RP_STAGE2_PASTE_2a4c6e8f_DUMMY'
SHORT_TERMINAL = 'm7ZQ4x'
JSON_KEY, JSON_VALUE = 'RP_AUDIT_JSON_KEY_42', 'RP_AUDIT_JSON_VALUE_53'
JSON_SECRET = json.dumps({JSON_KEY: JSON_VALUE}, separators=(',', ':'))
CAPTURE_FAILURE_SECRET = 'RP_AUDIT_FAILED_CAPTURE_641'
OVERSIZED_PREFIX = 'RP_AUDIT_OVERSIZED_CAPTURE_82'
SECRETS = (CANARY, PASTE, SHORT_TERMINAL, JSON_SECRET, CAPTURE_FAILURE_SECRET, OVERSIZED_PREFIX)
# A JSON secret can leak by being parsed into keys/values, even when no bytes
# represent the complete original string contiguously.
WIRE_CANARIES = (*SECRETS, JSON_KEY, JSON_VALUE)
SECRET_BYTES = tuple(value.encode(codec) for value in WIRE_CANARIES
                     for codec in ('ascii', 'utf-16-le', 'utf-16-be'))
STAGE1_PARTIAL_PREFIX = 'T14 partial response measurements: '


class AuditFailure(AssertionError):
    """Only fixed, payload-free diagnostics can use this exception."""


def require(condition, diagnostic):
    if not condition:
        raise AuditFailure(diagnostic) from None


_VERDICT_FILES = {ROOT / 'tests' / name: name for name in (
    'test_stage2_aggregator.py', 'test_stage2_gate.py', 'stage2_live_gate.py', 'stage2_live_support.py',
    'stage2_receipts.py', 'test_stage2_boundary.py', 'test_stage1_desktop_touch.py',
    'stage2_legacy_owner.py', 'stage2_dispatch_capture.py', 'stage2_owned_job.py', 'helium_check.py',
)}
_VERDICT_FILES[ROOT / 'src/rustpilot_mcp/store.py'] = 'store.py'


def failure_site(err):
    site = 'unverified'
    for frame, line in walk_tb(err[2]):
        code = frame.f_code
        name = _VERDICT_FILES.get(Path(code.co_filename))
        if name and code.co_name not in {'require', '_require'}:
            site = f'{name}:{line}'
    return site


def safe_test_error(err):
    # Never stringify even AuditFailure: callers can compose its message.
    site = failure_site(err)
    return AuditFailure, AuditFailure(f'Harness failure at {site}; details suppressed'), None


def http_partial_bytes(error):
    # CPython's chunked read reports previously completed chunks in the
    # outer exception, with the truncated chunk's bytes in the direct cause.
    partial = error.partial
    if isinstance(error.__cause__, http.client.IncompleteRead):
        partial += error.__cause__.partial
    return partial


def strict_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, 'A wire JSON object repeated a field')
            result[key] = value
        return result

    return json.loads(raw, object_pairs_hook=unique)


def walk(value):
    """Inspect JSON objects, including upstream results serialized as MCP text."""
    yield value
    if isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from walk(item)
    elif isinstance(value, list):
        for item in value:
            yield from walk(item)
    elif isinstance(value, str) and value.lstrip().startswith(('{', '[', '"')):
        try:
            item = json.loads(value)
        except ValueError:
            return
        if isinstance(item, (dict, list, str)):
            yield from walk(item)


def objects(value):
    return (node for node in walk(value) if isinstance(node, dict))


def assert_no_images(value):
    image_fields = {'image', 'images', 'imagedata', 'imagebase64', 'imageurl', 'imageuri',
                    'thumbnail', 'thumbnails', 'thumbnailurl', 'captureuri', 'captureid', 'blob'}
    for node in walk(value):
        if isinstance(node, dict):
            require(node.get('type') not in ('image', 'resource', 'resource_link', 'embedded_resource'),
                    'Unexpected MCP image or resource content')
            require(not any(re.sub('[^a-z0-9]', '', key.casefold()) in image_fields and item
                            for key, item in node.items()), 'Unexpected image field in the MCP reply')
        elif isinstance(node, str):
            require(not re.search(r'data\s*:\s*image/|image/(?:png|jpeg|gif|webp|bmp|svg)|'
                                  r'(?:screenshot|blob|file)://|iVBORw0KGgo|/9j/4AAQ|R0lGOD[dh]', node, re.I),
                    'Unexpected image bytes or screenshot reference')


def assert_observation(result, hwnd, title, *, batch_row=False):
    assert_no_images(result)
    observation = result.get('result') if batch_row and isinstance(result, dict) else result
    window = observation.get('window') if isinstance(observation, dict) else None
    require(isinstance(window, dict) and window.get('hwnd') == str(hwnd) and window.get('title') == title,
            'Observation lacked the owned scratch HWND or title')
    elements = observation.get('elements')
    require(isinstance(elements, list) and all(isinstance(element, dict) for element in elements)
            and all(any(element.get('name') == label for element in elements)
                    for label in (SCRATCH_BUTTON, SCRATCH_LABEL)),
            'Observation lacked the live scratch UIA button or label')
    provenance = observation.get('provenance')
    require(isinstance(provenance, dict) and provenance.keys() == {'engine', 'fresh'}
            and provenance['engine'] == 'rust-uia' and provenance['fresh'] is True,
            'Observation lacked fresh Rust UIA provenance')
    require(not any(item.get('ok') is False or item.get('ocrFallbackFired')
                    or item.get('uiaError') for item in objects(result)), 'Observation reported a UIA failure')


def assert_batch(result, steps, hwnd, title):
    assert_no_images(result)
    n = len(steps)
    require(n > 0 and isinstance(result, dict)
            and all(type(result.get(key)) is int and result[key] == n
                    for key in ('steps_total', 'steps_completed'))
            and isinstance(result.get('results'), list) and len(result['results']) == n,
            'Live batch did not complete all steps')
    rows = result['results']
    for i, (row, step) in enumerate(zip(rows, steps, strict=True)):
        require(isinstance(row, dict) and type(row.get('step')) is int and row['step'] == i
                and row.get('ok') is True and row.get('isError', False) is False and row.get('tool') == step['tool'],
                'Live batch did not report successful ordered results')
    require(steps[-1]['tool'] == 'screenshot' and steps[-1]['params'].get('hwnd') == str(hwnd),
            'Expected a final screenshot step for the owned scratch target')
    assert_observation(rows[-1], hwnd, title, batch_row=True)


def child_env(data_path):
    # Don't inherit arbitrary configuration, credentials, Python hooks, or a caller's vault path.
    allowed = {'SYSTEMROOT', 'WINDIR', 'SYSTEMDRIVE', 'COMSPEC', 'PATH', 'PATHEXT',
               'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'PROGRAMFILES', 'PROGRAMFILES(X86)',
               'PROGRAMDATA', 'NUMBER_OF_PROCESSORS', 'PROCESSOR_ARCHITECTURE',
               'RUSTPILOT_DESKTOP_TOUCH_RELEASE'}
    env = {key: value for key, value in os.environ.items() if key.upper() in allowed}
    env.update(RUSTPILOT_VAULT_PATH=str(data_path), PYTHONDONTWRITEBYTECODE='1',
               PYTHONPATH=str(ROOT / 'src'), PYTHONUTF8='1', APPDATA=str(data_path.parent / 'roaming'),
               TEMP=str(data_path.parent), TMP=str(data_path.parent))
    return env


_stage1_observer = ContextVar('stage1_observer', default=None)


def emit_stage1_observation(observation):
    observer = _stage1_observer.get()
    if observer is not None:
        observer(observation)


def run_stage1(suite, *, stream=False):
    cases = list(suite)
    from stage2_receipts import RECEIPT_ENV, UNVERIFIED, TimedResult, record

    require(len(cases) == 7
            and all(case._testMethodName.startswith(f'test_T{i}_') for i, case in enumerate(cases, 1)),
            'Unexpected Stage 1 test selection')
    output = io.StringIO()
    protocol = sys.stdout
    streamed = [[] for _ in cases]
    matches = [0] * len(cases)
    durable = stream and bool(os.environ.get(RECEIPT_ENV))
    indices = {id(case): i for i, case in enumerate(cases)}

    class StreamingResult(TimedResult):
        def startTest(self, test):
            super().startTest(test)
            i = indices[id(test)]

            def observe(item):
                size, label, boundary = WireMeter.stage1_item(item, matches[i])
                ordinal = len(streamed[i]) + 1
                if durable:
                    # Persist the frame before writing to the parent pipe. The
                    # enclosing phase job can kill both sides of that pipe.
                    case = f'T{i + 1}'
                    record('t14_http_oversize' if size > 8000 else 't14_http_observation',
                           case=case, transport='loopback-http', observation=ordinal, wire_B=size,
                           correlation=f'T14 {case} request={label}' if label is not None else UNVERIFIED,
                           response_boundary='complete' if boundary else UNVERIFIED)
                if label is not None:
                    matches[i] += 1
                streamed[i].append(item)
                print(json.dumps([i + 1, ordinal, item]), file=protocol, flush=True)

            self.observer_token = _stage1_observer.set(observe)

        def stopTest(self, test):
            _stage1_observer.reset(self.observer_token)
            super().stopTest(test)

    with redirect_stdout(output), redirect_stderr(output):
        result = unittest.TextTestRunner(verbosity=2, resultclass=StreamingResult if stream else TimedResult).run(suite)
    diagnostic_bytes = output.getvalue().encode('utf-8', errors='backslashreplace')
    require(not any(value in diagnostic_bytes for value in SECRET_BYTES),
            'Plaintext canary in Stage 1 diagnostic output')
    clients = [getattr(case, 'client', None) for case in cases]
    sizes = [getattr(client, 'response_observations', client.response_sizes) if client is not None else []
             for client in clients]
    if (result.testsRun != 7 or not result.wasSuccessful() or result.skipped or result.expectedFailures
            or not all(client is not None and getattr(client, 'request_labels', client.sequence)
                        == getattr(client, 'matched_responses', len(client.response_sizes)) for client in clients)):
        if not stream:
            print(STAGE1_PARTIAL_PREFIX + json.dumps(sizes), file=sys.stderr, flush=True)
        raise SystemExit(1)
    if stream:
        require(streamed == sizes, 'Stage 1 measurements did not reach the receipt stream')
        print('"complete"', file=protocol, flush=True)
    else:
        print(json.dumps(sizes), flush=True)


class WireMeter:
    """Only numbers and harness-selected operation labels, never response content."""

    def __init__(self, label, *, inert=False):
        self.label = label
        self.inert = inert
        self.received = self.text_chars = self.responses = self.local_bytes = 0
        self.steady = False
        self._request_labels = 0

    def correlation(self):
        self._request_labels += 1
        prefix = 'inert-' if self.inert else ''
        return f'{prefix}{self.label}-stdio-request-{self._request_labels:02d}'

    def stage1_stream(self, raw, *, exited_successfully, observations_persisted=False):
        """Accept complete sanitized frames before a timeout or protocol error exactly once."""
        rows = [[] for _ in range(7)]
        matched = [0] * len(rows)
        last_case = 0
        complete = False
        valid = False
        try:
            lines = raw.split(b'\n')
            for line in lines[:-1]:
                frame = strict_json(line)
                require(not complete, 'Unexpected data after Stage 1 completion')
                if frame == 'complete':
                    complete = True
                    continue
                require(type(frame) is list and len(frame) == 3, 'Invalid Stage 1 receipt frame')
                case, ordinal, item = frame
                require(type(case) is int and max(1, last_case) <= case <= 7
                        and type(ordinal) is int and ordinal == len(rows[case - 1]) + 1,
                        'Invalid Stage 1 receipt sequence')
                size, label, boundary = self.stage1_item(item, matched[case - 1])
                if label is not None:
                    matched[case - 1] += 1
                rows[case - 1].append([size, label] if boundary else [size, label, False])
                last_case = case
            valid = lines[-1] == b''
        except (AuditFailure, ValueError, RecursionError):
            pass
        passed = exited_successfully and complete and valid
        if passed and (not self.stage1_counts_valid(matched)
                       or any(len(item) == 3 for row in rows for item in row)):
            passed = False
        self.stage1(json.dumps(rows), passed=passed, observations_persisted=observations_persisted)
        require(not exited_successfully or passed, 'Stage 1 completion unverified')

    @staticmethod
    def stage1_item(item, seen):
        invalid = 'Missing or invalid Stage 1 response measurements'
        require(type(item) is list and (len(item) == 2 or len(item) == 3 and item[2] is False), invalid)
        size, label = item[:2]
        boundary = len(item) == 2
        require(type(size) is int and (size > 0 or size == 0 and boundary and label is None), invalid)
        require(label is None or boundary and type(label) is int and label == seen + 1, invalid)
        return size, label, boundary

    @staticmethod
    def stage1_counts_valid(counts):
        return counts[0] >= 2 and counts[1:] == [2, 2, 2, 1, 3, 0]

    def stage1(self, raw, *, passed=True, observations_persisted=False):
        from stage2_receipts import UNVERIFIED, record

        invalid = 'Missing or invalid Stage 1 response measurements'
        try:
            rows = strict_json(raw)
        except (ValueError, RecursionError):
            raise AuditFailure(invalid) from None
        require(type(rows) is list and len(rows) == 7, invalid)
        observations = []
        counts = []
        for row in rows:
            require(type(row) is list, invalid)
            seen = 0
            numeric = all(type(item) is int for item in row)
            items = []
            for item in row:
                # Older offline probe fixtures send sizes only, without a match.
                if numeric:
                    require(item > 0, invalid)
                    size, label, boundary = item, None, True
                else:
                    size, label, boundary = self.stage1_item(item, seen)
                    if label is not None:
                        seen += 1
                items.append((size, label, boundary))
            counts.append(len(items) if numeric else seen)
            observations.append(items)
        if passed:
            require(self.stage1_counts_valid(counts), invalid)

        print('T14 loopback HTTP: wire_B is the JSON body or SSE event, not local output', flush=True)
        for i, items in enumerate(observations, 1):
            case = f'T{i}'
            sizes = [size for size, _, _ in items]
            boundaries = ['complete' if boundary else UNVERIFIED for _, _, boundary in items]
            correlations = [f'T14 {case} request={label}' if label is not None else UNVERIFIED
                            for _, label, _ in items]
            if passed:
                fields = (dict(observation_count=len(items)) if observations_persisted else
                          dict(response_sizes_B=sizes, correlations=correlations, response_boundaries=boundaries))
                record('t14_http', case=case, transport='loopback-http', **fields)
                print(f'T14 {case} responses={len(items)} over_8000={sum(n > 8000 for n in sizes)}', flush=True)
            else:
                fields = (dict(validated_observation_count=len(items)) if observations_persisted else
                          dict(observed_sizes_B=sizes, correlations=correlations, response_boundaries=boundaries))
                record('t14_http_partial', case=case, transport='loopback-http', completion=UNVERIFIED,
                       missing_observations=UNVERIFIED, **fields)
            for j, (size, correlation, boundary) in enumerate(zip(sizes, correlations, boundaries), 1):
                if size > 8000 and not observations_persisted:
                    record('t14_http_oversize', case=case, correlation=correlation, transport='loopback-http',
                           wire_B=size, response_boundary=boundary)
                suffix = ' FLAG: MCP response exceeds 8000 bytes' if size > 8000 else ''
                subject = f'response={j}' if boundary != UNVERIFIED else f'observation={j} boundary={UNVERIFIED}'
                print(f'T14 {case} {subject} wire_B={size}{suffix}', flush=True)

    def count(self, raw, encoded=0, *, local=False):
        if local:
            self.local_bytes += len(raw)
            return
        self.observe_bytes(len(raw))
        self.flag_bytes(len(raw))
        return self.count_text(raw, encoded)

    def observe_bytes(self, size):
        self.received += size

    def flag_bytes(self, size, correlation='unverified'):
        if size > 8000:
            from stage2_receipts import record

            record('stdio_oversize', case=self.label, correlation=correlation, wire_B=size,
                   source='inert' if self.inert else 'live')
            print(f'FLAG: MCP response exceeds 8000 bytes: {size} B', flush=True)

    def count_text(self, raw, encoded=0):
        chars = len(raw.decode('utf-8', errors='replace')) - encoded
        self.text_chars += chars
        return (chars + 3) // 4

    def response(self, line, frame, operation, elapsed, *, correlation, accounted=False):
        if not accounted:
            self.observe_bytes(len(line))
            self.flag_bytes(len(line), correlation)
        encoded = png = 0
        try:
            for block in frame.get('result', {}).get('content', []):
                if block.get('type') == 'image':
                    data = block['data']
                    require(block.get('mimeType') == 'image/png' and data.encode('ascii') in line,
                            'Expected unescaped inline PNG data')
                    encoded += len(data)
                    png += len(base64.b64decode(data, validate=True))
        except (AttributeError, KeyError, TypeError, ValueError):
            raise AuditFailure('Invalid MCP image or content payload') from None
        estimate = self.count_text(line, encoded)
        self.responses += 1
        if self.label == 'T10':
            from stage2_receipts import record

            metrics = dict(wire_B=len(line), non_image_B=len(line) - encoded, est_text_tokens=estimate,
                           base64_B=encoded, raw_png_B=png, base64_overhead_B=encoded - png)
            record('t10_wire', correlation=correlation, source='inert' if self.inert else 'live',
                   wire_ms=round(elapsed * 1000, 2), **metrics)
            summary = ' '.join(f'{name}={value}' for name, value in metrics.items())
            print(f'T10 response={self.responses} correlation={correlation} {summary}', flush=True)
        elif operation and (self.label == 'T9' or self.label == 'T13' and self.steady):
            print(f'{self.label} {operation} correlation={correlation} wire_ms={elapsed * 1000:.2f} '
                  f'wire_B={len(line)} est_text_tokens={estimate}', flush=True)
            if self.label == 'T13' and operation in ('desktop_observe', 'desktop_batch'):
                from stage2_receipts import record

                record('t13_wire', tool=operation, correlation=correlation,
                       wire_ms=round(elapsed * 1000, 2), wire_B=len(line), est_text_tokens=estimate)


class Stdio:
    """One real FastMCP process, varied in-flight IDs, no subprocess stream logging."""

    def __init__(self, data_path, meter, *, command=None, env=None, audit=None):
        self.audit = audit
        self.requests = self.order = 0
        self.inflight = {}
        self.marks = Queue()
        self.meter = meter
        self.replies = Queue()
        self.leaked = Event()
        self.private_path_bytes = ()
        self.cleanup_exhausted = Event()
        self.closed = False
        self.proc = (audit.spawn if audit is not None else subprocess.Popen)(command or [sys.executable, '-m', 'rustpilot_mcp.server'], cwd=ROOT,
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, env=env or child_env(data_path),
                                     creationflags=subprocess.CREATE_NO_WINDOW)
        self.threads = [Thread(target=self._read, args=(pipe, wire), daemon=True)
                        for pipe, wire in ((self.proc.stdout, True), (self.proc.stderr, False))]
        for thread in self.threads:
            thread.start()

    def _read(self, pipe, wire):
        try:
            for raw in pipe:
                arrived = time.perf_counter()
                if (any(value in raw for value in SECRET_BYTES)
                        or any(value in raw.lower() for value in self.private_path_bytes)):
                    self.leaked.set()
                if wire:
                    self.replies.put((raw if not self.leaked.is_set() else len(raw), arrived))
                elif raw.startswith(b'GATE:'):
                    self.marks.put(raw.rstrip(b'\r\n'))
                elif raw.rstrip(b'\r\n') == b'Rustpilot clipboard cleanup incomplete':
                    self.cleanup_exhausted.set()  # Keep only the fixed, allowlisted verdict.
        except OSError:
            # Surface a closed stdout as a fixed error in the waiting test.
            pass
        finally:
            if wire:
                self.replies.put(None)

    def expect_marks(self, *events):
        for event in events:
            try:
                observed = self.marks.get(timeout=20)
            except Empty:
                raise AuditFailure('Missing gate witness: ' + event) from None
            require(observed == b'GATE:' + event.encode(), 'Gate event out of order: expected ' + event)

    def watch_private_path(self, path):
        # The path is allowed only in the request. Guard its native and JSON
        # spellings on both received streams without logging it.
        spellings = (str(path), path.as_posix(), json.dumps(str(path))[1:-1])
        self.private_path_bytes += tuple(spelling.lower().encode(codec) for spelling in spellings
                                         for codec in ('utf-8', 'utf-16-le', 'utf-16-be'))

    def send_many(self, calls):
        from stage2_receipts import exchange

        self._assertion_route = None
        self._assertion_candidate = None
        ids, lines, operations = [], [], {}
        for method, params in calls:
            frame = {'jsonrpc': '2.0', 'method': method, 'params': params}
            if not method.startswith('notifications/'):
                self.requests += 1
                ids.append(self.requests)
                frame['id'] = self.requests
                # The labels come from this harness, never the returned JSON.
                operation = params['name'] if method == 'tools/call' else None
                correlation = self.meter.correlation()
                operations[self.requests] = (operation, correlation, method, self.meter._request_labels)
                if not self.meter.inert:
                    exchange(self.meter.label, self.meter._request_labels, method, operation)
            lines.append(json.dumps(frame, separators=(',', ':')).encode() + b'\n')
        data = b''.join(lines)
        started = time.perf_counter()
        self.proc.stdin.write(data)
        self.proc.stdin.flush()
        if len(ids) == 1 and not self.inflight:
            self._assertion_candidate = ids[0]
        self.inflight.update({i: (*metadata, started) for i, metadata in operations.items()})
        return ids

    def receive(self, ids):
        from stage2_receipts import exchange

        self._assertion_route = None
        pending, replies = set(ids), {}
        candidate, self._assertion_candidate = getattr(self, '_assertion_candidate', None), None
        unambiguous = candidate is not None and len(ids) == len(self.inflight) == 1 and candidate in pending
        route = None
        deadline = time.monotonic() + 55
        while pending:
            try:
                received = self.replies.get(timeout=max(0, deadline - time.monotonic()))
            except Empty:
                raise AuditFailure('Timed out waiting for the aggregator') from None
            if received is None:
                require(not self.leaked.is_set(), 'Protected fixture data appeared on a subprocess stream')
                raise AuditFailure('Aggregator closed stdout before replying')
            line, arrived = received
            size = line if type(line) is int else len(line)
            self.meter.observe_bytes(size)
            correlation = 'unverified'
            try:
                require(not self.leaked.is_set(), 'Protected fixture data appeared on a subprocess stream')
                try:
                    frame = strict_json(line)
                except (ValueError, RecursionError):
                    raise AuditFailure('Invalid MCP frame') from None
                require(isinstance(frame, dict) and frame.get('jsonrpc') == '2.0', 'Invalid MCP frame')
                require(not any(secret in node for node in walk(frame) if isinstance(node, str)
                                for secret in WIRE_CANARIES), 'Plaintext secret appeared in decoded MCP content')
                require(not any('screenshot://by-ref/' in node.casefold()
                                for node in walk(frame) if isinstance(node, str)),
                        'Stage 2 reply contained a capture cache reference')
                if 'id' not in frame:
                    require('method' in frame, 'Invalid unsolicited MCP frame')
                    self.meter.count_text(line)
                    continue
                ident = frame['id']
                require(type(ident) is int and ident in pending and ('result' in frame) != ('error' in frame),
                        'Invalid or unexpected MCP response ID')
                operation, correlation, method, ordinal, started = self.inflight.pop(ident)
            finally:
                self.meter.flag_bytes(size, correlation)
            self.meter.response(line, frame, operation, arrived - started, correlation=correlation, accounted=True)
            if not self.meter.inert:
                result = frame.get('result')
                outcome = ('rpc-error' if 'error' in frame else
                           'tool-error' if isinstance(result, dict) and result.get('isError') is True else 'result')
                route = exchange(self.meter.label, ordinal, method, operation, outcome=outcome)
                if getattr(self, 'audit', None) is not None and method in ('tools/call', 'tools/list'):
                    self.audit.observe(ident, self.meter.label, correlation, operation or method, outcome)
            self.order += 1
            replies[ident] = (frame, self.order, correlation)
            pending.remove(ident)
        if unambiguous:
            self._assertion_route = route
        return replies

    def request(self, method, params):
        return self.request_with_correlation(method, params)[0]

    def request_with_correlation(self, method, params):
        ident, = self.send_many([(method, params)])
        frame, _, correlation = self.receive([ident])[ident]
        return frame, correlation

    def assert_observed(self, result, correlation):
        from stage2_receipts import RECEIPT_ENV, assertion

        if not self.meter.inert and os.environ.get(RECEIPT_ENV):
            route = getattr(self, '_assertion_route', None)
            self._assertion_route = None
            assertion(self.meter.label, correlation, result, route)

    def initialize(self):
        info = self.request('initialize', {'protocolVersion': '2025-11-25', 'capabilities': {},
                                          'clientInfo': {'name': 'rustpilot-stage2-audit', 'version': '1'}})
        value = info.get('result', {})
        require(value.get('protocolVersion') in ('2025-11-25', '2025-06-18', '2025-03-26')
                and 'tools' in value.get('capabilities', {}), 'Incompatible aggregator initialization')
        self.send_many([('notifications/initialized', {})])

    def close(self, *, graceful=False):
        if self.closed:
            return
        self.closed = True
        try:
            try:
                self.proc.stdin.close()
            except BrokenPipeError:
                pass
            forced = False
            try:
                status = self.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                forced = True
                self.proc.kill()
                status = self.proc.wait(timeout=5)
            for thread in self.threads:
                thread.join(timeout=3)
                require(not thread.is_alive(), 'Aggregator left a subprocess pipe open')
            require(not self.leaked.is_set(), 'Protected fixture data appeared on a subprocess stream')
            if graceful:
                require(not forced and status == 0, 'Aggregator did not exit cleanly on stdio EOF')
                require(not self.inflight and self.replies.qsize() == 1 and self.replies.get_nowait() is None,
                        'Pending request or duplicate MCP reply after EOF')
        finally:
            self.proc.stdout.close()
            self.proc.stderr.close()


def assert_second_process_rejected(data_path, meter):
    # Keep stdin open: a second instance that merely waits for input, rather
    # than refusing startup, must fail. Do not send it any request or desktop input.
    with subprocess.Popen([sys.executable, '-m', 'rustpilot_mcp.server'], cwd=ROOT,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env=child_env(data_path), creationflags=subprocess.CREATE_NO_WINDOW) as proc:
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate(timeout=5)
            raise AuditFailure('A second aggregator did not reject startup while the first was alive') from None
        stdout, stderr = proc.communicate(timeout=5)
        meter.count(stdout)
        require(proc.returncode == 2 and not stdout and stderr.rstrip(b'\r\n') == b'RUSTPILOT_ALREADY_RUNNING',
                'Second aggregator did not emit only the documented refusal and exit code')
        require(not data_path.exists(), 'Rejected second aggregator created its isolated state file')


@contextmanager
def pin_test_file(path, *, lock_byte=None, shared=False):
    """Deny write opens, or use a real exclusive/shared Win32 byte-range lock."""
    class Overlapped(ctypes.Structure):
        _fields_ = [('internal', ctypes.c_size_t), ('internal_high', ctypes.c_size_t),
                    ('offset', wintypes.DWORD), ('offset_high', wintypes.DWORD), ('event', wintypes.HANDLE)]

    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.CreateFileW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                   wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.LockFileEx.argtypes = (wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
                                  wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(Overlapped))
    kernel.UnlockFileEx.argtypes = (wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
                                    wintypes.DWORD, ctypes.POINTER(Overlapped))
    # A read-only handle is compatible with the exporter's write-sharing policy.
    share = 1 if lock_byte is None else 3  # FILE_SHARE_READ [| FILE_SHARE_WRITE]
    handle = kernel.CreateFileW(str(path), 0x80000000, share, None, 3, 0x00200000, None)
    require(handle and handle != ctypes.c_void_p(-1).value, 'Could not acquire the owned test-file handle')
    try:
        if lock_byte is None:
            yield
        else:
            require(0 <= lock_byte < 2**32, 'Owned export lock offset was out of bounds')
            offset = Overlapped(offset=lock_byte)
            # Shared allows both the original reader and exporter to read this
            # byte, but forbids writes to it through other handles.
            flags = 1 if shared else (1 | 2)  # FAIL_IMMEDIATELY [| EXCLUSIVE_LOCK]
            require(kernel.LockFileEx(handle, flags, 0, 1, 0, ctypes.byref(offset)),
                    'Could not lock a byte in the owned export destination')
            try:
                yield
            finally:
                require(kernel.UnlockFileEx(handle, 0, 1, 0, ctypes.byref(offset)),
                        'Could not unlock the byte in the owned export destination')
    finally:
        require(kernel.CloseHandle(handle), 'Could not release the owned test-file handle')


@contextmanager
def scratch_title(hwnd, original, changed):
    """Set an exact synthetic title only on the already-owned WinForms window."""
    api = user32()
    owner = window_pid(hwnd)
    require(owner and api.FindWindowW(None, original) == hwnd, 'Scratch title fixture lost its target')

    def set_title(title):
        result = ctypes.c_size_t()
        buf = ctypes.create_unicode_buffer(title)
        require(window_pid(hwnd) == owner and api.SendMessageTimeoutW(
            hwnd, 0x000C, 0, ctypes.cast(buf, ctypes.c_void_p), 0x0002, 1000, ctypes.byref(result)),
            'Could not set the owned scratch window title')
        require(result.value and api.FindWindowW(None, title) == hwnd, 'Owned scratch title did not update')

    try:
        set_title(changed)
        yield
    finally:
        set_title(original)


def tool(tool_name, /, **args):
    return 'tools/call', {'name': tool_name, 'arguments': args}


@contextmanager
def clipboard_open(owner=None):
    api = user32()
    api.OpenClipboard.argtypes = (wintypes.HWND,)
    deadline = time.monotonic() + .4
    while not api.OpenClipboard(owner):
        require(time.monotonic() < deadline, 'Could not open the live audit clipboard')
        time.sleep(.01)
    try:
        yield api
    finally:
        api.CloseClipboard()


@contextmanager
def hold_clipboard():
    api = user32()
    api.CreateWindowExW.argtypes = (wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                                   ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND,
                                   wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID)
    api.CreateWindowExW.restype = wintypes.HWND
    api.DestroyWindow.argtypes = (wintypes.HWND,)
    api.GetOpenClipboardWindow.restype = wintypes.HWND
    owner = api.CreateWindowExW(0, 'STATIC', None, 0, 0, 0, 0, 0, None, None, None, None)
    require(owner, 'Could not create the owned hidden clipboard lock window')
    try:
        with clipboard_open(owner):
            require(api.GetOpenClipboardWindow() == owner, 'Clipboard fault injector did not own the open clipboard')
            yield
            require(api.GetOpenClipboardWindow() == owner, 'Clipboard fault injector lost the open clipboard')
    finally:
        api.DestroyWindow(owner)


@contextmanager
def threaded_clipboard_hold():
    """Own the real Win32 clipboard on a separate fixture thread until signalled."""
    acquired, release, status = Event(), Event(), Queue(maxsize=1)

    def lock_worker():
        try:
            with hold_clipboard():
                acquired.set()
                if not release.wait(timeout=15):
                    raise AuditFailure('Clipboard lock fixture exceeded its safety timeout')
            status.put(True)
        except Exception:
            status.put(False)

    thread = Thread(target=lock_worker, daemon=True)
    thread.start()
    try:
        require(acquired.wait(timeout=2), 'Separate fixture thread could not acquire the clipboard lock')
        yield
    finally:
        release.set()
        thread.join(timeout=3)
        require(not thread.is_alive() and not status.empty() and status.get_nowait() is True,
                'Separate fixture thread could not cleanly release its clipboard lock')


def clipboard_format_count():
    with clipboard_open():
        count_formats = ctypes.WinDLL('user32', use_last_error=True).CountClipboardFormats
        ctypes.set_last_error(0)
        count = count_formats()
        require(count > 0 or count == 0 and not ctypes.get_last_error(), 'Clipboard format count unverified')
        return count


def clipboard_empty():
    return clipboard_format_count() == 0


def contended_replacement_format(*, publish=False):
    """Publish or verify a synthetic, non-text replacement owned by the fixture.

    On publish, the caller already holds the clipboard across the timer deadline;
    replacing it before release makes the race deterministic.
    """
    api = user32()
    api.RegisterClipboardFormatW.argtypes = (wintypes.LPCWSTR,)
    api.RegisterClipboardFormatW.restype = wintypes.UINT
    api.IsClipboardFormatAvailable.argtypes = (wintypes.UINT,)
    fmt = api.RegisterClipboardFormatW('RustpilotStage2AuditSyntheticReplacement')
    require(fmt, 'Could not register the synthetic replacement format')
    if not publish:
        with clipboard_open():
            return api.CountClipboardFormats() == 1 and api.IsClipboardFormatAvailable(fmt)

    require(api.EmptyClipboard(), 'Could not clear the clipboard for a synthetic replacement')
    _publish_owned_format(api, fmt, b'\0' * 4)


def _publish_owned_format(api, fmt, data):
    kernel = ctypes.windll.kernel32
    kernel.GlobalAlloc.argtypes = (wintypes.UINT, ctypes.c_size_t)
    kernel.GlobalAlloc.restype = wintypes.HGLOBAL
    kernel.GlobalFree.argtypes = (wintypes.HGLOBAL,)
    kernel.GlobalFree.restype = wintypes.HGLOBAL
    kernel.GlobalLock.argtypes = (wintypes.HGLOBAL,)
    kernel.GlobalLock.restype = ctypes.c_void_p
    kernel.GlobalUnlock.argtypes = (wintypes.HGLOBAL,)
    api.SetClipboardData.argtypes = (wintypes.UINT, wintypes.HANDLE)
    api.SetClipboardData.restype = wintypes.HANDLE
    # GMEM_MOVEABLE | GMEM_ZEROINIT; the OS owns the buffer after successful publication.
    handle = kernel.GlobalAlloc(0x42, len(data))
    require(handle, 'Could not allocate the synthetic clipboard format')
    try:
        address = kernel.GlobalLock(handle)
        require(address, 'Could not write the synthetic clipboard format')
        try:
            ctypes.memmove(address, data, len(data))
        finally:
            kernel.GlobalUnlock(handle)
        require(api.SetClipboardData(fmt, handle), 'Could not publish the synthetic clipboard format')
        handle = None
    finally:
        if handle:
            kernel.GlobalFree(handle)


def stage_oversized_clipboard():
    """Publish bounded synthetic Unicode too large for the public capture reader."""
    api = user32()
    api.RegisterClipboardFormatW.argtypes = (wintypes.LPCWSTR,)
    api.RegisterClipboardFormatW.restype = wintypes.UINT
    api.IsClipboardFormatAvailable.argtypes = (wintypes.UINT,)
    # Above both the documented 65,536 UTF-16 units and the reader's larger
    # defensive byte cap. The normal test-side write helper rejects this input.
    text = (OVERSIZED_PREFIX + 'X' * (256 * 1024) + '\0').encode('utf-16-le')
    with hold_clipboard():
        require(api.EmptyClipboard(), 'Could not prepare the oversized capture fixture')
        for name in ('ExcludeClipboardContentFromMonitorProcessing', 'CanIncludeInClipboardHistory',
                     'CanUploadToCloudClipboard'):
            fmt = api.RegisterClipboardFormatW(name)
            require(fmt, 'Could not register the oversized capture opt-out format')
            _publish_owned_format(api, fmt, b'\0' * 4)
        _publish_owned_format(api, 13, text)  # CF_UNICODETEXT
    with clipboard_open():
        require(api.IsClipboardFormatAvailable(13), 'Oversized capture fixture was not published as Unicode text')


def assert_os_clipboard_receipt(write):
    """Confirm the actual OS owner and bytes for this fixture's receipt only."""
    api = user32()
    api.GetClipboardOwner.restype = wintypes.HWND
    api.GetClipboardData.argtypes = (wintypes.UINT,)
    api.GetClipboardData.restype = wintypes.HANDLE
    kernel = ctypes.windll.kernel32
    kernel.GlobalSize.argtypes = (wintypes.HGLOBAL,)
    kernel.GlobalSize.restype = ctypes.c_size_t
    kernel.GlobalLock.argtypes = (wintypes.HGLOBAL,)
    kernel.GlobalLock.restype = ctypes.c_void_p
    kernel.GlobalUnlock.argtypes = (wintypes.HGLOBAL,)
    with clipboard_open():
        require(api.GetClipboardOwner() == write.owner, 'The published receipt did not own the audit clipboard')
        handle = api.GetClipboardData(write.format_id)
        require(handle and kernel.GlobalSize(handle) >= len(write.nonce), 'The OS clipboard lacked the published receipt')
        address = kernel.GlobalLock(handle)
        require(address, 'Could not read the OS clipboard receipt')
        try:
            require(ctypes.string_at(address, len(write.nonce)) == write.nonce,
                    'The OS clipboard receipt did not match the registered audit receipt')
        finally:
            kernel.GlobalUnlock(handle)


def clipboard_history_flags():
    """Inspect only opt-out metadata for the test's own prior vault copy."""
    api = user32()
    kernel = ctypes.windll.kernel32
    api.RegisterClipboardFormatW.argtypes = (wintypes.LPCWSTR,)
    api.RegisterClipboardFormatW.restype = wintypes.UINT
    api.GetClipboardData.argtypes = (wintypes.UINT,)
    api.GetClipboardData.restype = wintypes.HANDLE
    kernel.GlobalLock.argtypes = (wintypes.HGLOBAL,)
    kernel.GlobalLock.restype = ctypes.c_void_p
    kernel.GlobalSize.argtypes = (wintypes.HGLOBAL,)
    kernel.GlobalSize.restype = ctypes.c_size_t
    kernel.GlobalUnlock.argtypes = (wintypes.HGLOBAL,)
    with clipboard_open():
        for name in ('ExcludeClipboardContentFromMonitorProcessing', 'CanIncludeInClipboardHistory',
                     'CanUploadToCloudClipboard'):
            handle = api.GetClipboardData(api.RegisterClipboardFormatW(name))
            require(handle and kernel.GlobalSize(handle) >= 4, 'Missing clipboard history/cloud opt-out format')
            pointer = kernel.GlobalLock(handle)
            require(pointer, 'Could not read clipboard history/cloud opt-out format')
            try:
                require(ctypes.c_uint32.from_address(pointer).value == 0,
                        'Copied secret did not opt out of history/cloud sync')
            finally:
                kernel.GlobalUnlock(handle)


def notepad_pids():
    # Filter names/PIDs only. Never inspect Notepad window titles or read a restored tab.
    result = subprocess.run([str(SYSTEM32 / 'tasklist.exe'), '/FI', 'IMAGENAME eq notepad.exe',
                             '/FO', 'CSV', '/NH'], capture_output=True, timeout=5,
                            creationflags=subprocess.CREATE_NO_WINDOW)
    require(result.returncode == 0, 'Could not verify Notepad process isolation')
    return {int(match) for match in re.findall(rb'^"notepad\.exe","([0-9]+)"',
                                              result.stdout, flags=re.M | re.I)}


def edit_matches(editor, expected, *, clear=False):
    """Compare the owned editor in memory, never materializing its full text as a Python value."""
    buf = ctypes.create_unicode_buffer(128)
    length = ctypes.c_size_t()
    api = user32()
    try:
        if clear:
            for message, data in ((0x000C, ctypes.cast(buf, ctypes.c_void_p)),
                                  (0x00CD, None), (0x00B9, None)):  # SETTEXT, EMPTYUNDOBUFFER, SETMODIFY
                require(api.SendMessageTimeoutW(editor, message, 0, data, 0x0002, 1000, ctypes.byref(length)),
                        'Owned editor cleanup message failed')
        require(api.SendMessageTimeoutW(editor, WM_GETTEXT, len(buf), buf, 0x0002, 1000, ctypes.byref(length)),
                'Notepad editor did not respond to scoped WM_GETTEXT')
        return (len(expected) < len(buf) - 1 and length.value == len(expected)
                and all(buf[i] == value for i, value in enumerate(expected)) and buf[length.value] == '\0')
    finally:
        ctypes.memset(ctypes.addressof(buf), 0, ctypes.sizeof(buf))


def notepad_has_focus(hwnd, editor):
    class GuiThreadInfo(ctypes.Structure):
        _fields_ = [('cbSize', wintypes.DWORD), ('flags', wintypes.DWORD),
                    *((name, wintypes.HWND) for name in ('active', 'focus', 'capture', 'menu', 'move', 'caret')),
                    ('rect', wintypes.RECT)]

    api = user32()
    api.GetForegroundWindow.restype = wintypes.HWND
    api.GetGUIThreadInfo.argtypes = (wintypes.DWORD, ctypes.POINTER(GuiThreadInfo))
    info = GuiThreadInfo(cbSize=ctypes.sizeof(GuiThreadInfo))
    return (api.GetForegroundWindow() == hwnd and api.GetGUIThreadInfo(0, ctypes.byref(info))
            and info.active == hwnd and (info.focus == editor or api.IsChild(editor, info.focus)))


def focus_notepad_editor(hwnd, editor, owner):
    """Set focus only within the already foreground, PID-pinned fixture."""
    if notepad_has_focus(hwnd, editor):
        return
    api = user32()
    api.AttachThreadInput.argtypes = (wintypes.DWORD, wintypes.DWORD, wintypes.BOOL)
    api.PeekMessageW.argtypes = (ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT,
                                 wintypes.UINT, wintypes.UINT)
    api.SetFocus.argtypes = (wintypes.HWND,)
    api.SetFocus.restype = wintypes.HWND

    def is_owned_foreground():
        return (api.GetForegroundWindow() == hwnd and window_pid(hwnd) == owner
                and api.IsChild(hwnd, editor) and window_pid(editor) == owner)

    require(is_owned_foreground(), 'The scoped Notepad focus request did not foreground its owned window')
    # PeekMessage creates the current thread's message queue if necessary. Attach
    # only to the known editor's GUI thread and detach before any paste request.
    api.PeekMessageW(ctypes.byref(wintypes.MSG()), None, 0, 0, 0)
    local = ctypes.windll.kernel32.GetCurrentThreadId()
    target = api.GetWindowThreadProcessId(editor, None)
    require(target and api.AttachThreadInput(local, target, True), 'Could not bind the owned Notepad input queue')
    try:
        require(is_owned_foreground(), 'Owned Notepad changed before focusing the editor')
        api.SetFocus(editor)
    finally:
        require(api.AttachThreadInput(local, target, False), 'Could not detach from the owned Notepad input queue')
    deadline = time.monotonic() + .5
    while is_owned_foreground() and not notepad_has_focus(hwnd, editor) and time.monotonic() < deadline:
        time.sleep(.02)
    require(is_owned_foreground() and notepad_has_focus(hwnd, editor),
            'Could not establish focus in the owned Notepad text editor')


@contextmanager
def notepad(directory):
    require(not notepad_pids(), 'Close all Notepad processes before the isolated live test')
    doc = directory / (directory.name + '.txt')
    doc.touch(exist_ok=False)
    api = user32()
    audit = JobAudit(grace=5)
    try:
        with owned_job([str(SYSTEM32 / 'notepad.exe'), str(doc)], audit=audit, cwd=directory,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL):
            hwnd = editor = owner = None
            wiped = False
            try:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    # Only match the unique new filename; do not enumerate window titles.
                    hwnd = (api.FindWindowW('Notepad', doc.name + ' - Notepad')
                            or api.FindWindowW('Notepad', doc.stem + ' - Notepad'))
                    if hwnd:
                        candidate = window_pid(hwnd)
                        require(audit.owns_live(candidate) and candidate in notepad_pids()
                                and window_pid(hwnd) == candidate, 'Notepad window is not in the owned fixture job')
                        owner = candidate
                        break
                    time.sleep(.05)
                require(owner, 'Did not find an isolated Notepad window for the test file')
                callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
                api.EnumChildWindows.argtypes = (wintypes.HWND, callback_type, wintypes.LPARAM)
                api.GetClassNameW.argtypes = (wintypes.HWND, wintypes.LPWSTR, ctypes.c_int)
                editors = []

                @callback_type
                def visit(child, _):
                    name = ctypes.create_unicode_buffer(128)
                    api.GetClassNameW(child, name, len(name))
                    if window_pid(child) == owner and name.value.casefold() in ('edit', 'richeditd2dpt'):
                        editors.append(child)
                    return True

                api.EnumChildWindows(hwnd, visit, 0)
                require(len(editors) == 1, 'Isolated Notepad does not have one unambiguous native editor')
                editor = editors[0]
                require(edit_matches(editor, ''), 'Isolated Notepad file was not initially blank')
                yield hwnd, editor, owner
            finally:
                if owner and audit.owns_live(owner) and window_pid(hwnd) == owner:
                    try:
                        if editor and api.IsChild(hwnd, editor) and window_pid(editor) == owner:
                            if not edit_matches(editor, ''):
                                undo = ctypes.c_size_t()
                                api.SendMessageTimeoutW(editor, 0x0304, 0, None, 0x0002, 1000, ctypes.byref(undo))
                            wiped = edit_matches(editor, '', clear=True)
                    finally:
                        api.PostMessageW(hwnd, WM_CLOSE, 0, 0)
        require(wiped, 'Owned Notepad editor wipe unverified')
        require(audit.summary.get('forced_cleanup') is False and audit.summary.get('owned_alive') == 0
                and audit.summary.get('owned_windows') == 0, 'Owned Notepad fixture did not close cleanly')
    finally:
        doc.unlink(missing_ok=True)
