"""Windows Stage 2 boundary checks. Desktop access requires explicit live opt-in."""
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from queue import Queue
import shutil
import socket
import subprocess
import sys
import tempfile
from threading import Event, Thread
import time
import unittest
import uuid
from contextlib import contextmanager

from stage2_live_support import AuditFailure, assert_batch, assert_observation, http_partial_bytes, require, strict_json, walk
from stage2_receipts import UNVERIFIED, record

ROOT = Path(__file__).resolve().parents[1]
TEST_BEARER = 'dummy-test-authorization' + '_' * 22
NATIVE_FAIL = 'UPSTREAM_ERROR'
HTTP_BODY_LIMIT = 1024 * 1024

# Test process only: request normal HTTP shutdown through its inherited
# stdin, not a network route. Abruptly killing the parent races Windows
# directory cleanup while its children are still processing EOF.
HTTP_EOF = '''
import sys, threading, uvicorn
serve = uvicorn.Server.serve
async def fixture_serve(self, *args, **kwargs):
    def stop():
        sys.stdin.buffer.read(1)
        self.should_exit = True
    threading.Thread(target=stop, daemon=True).start()
    return await serve(self, *args, **kwargs)
uvicorn.Server.serve = fixture_serve
'''

DESKTOP_BACKEND = '''
const { createInterface } = require('node:readline');
if (process.argv.length !== 2 || process.env.RUSTPILOT_MCP_HTTP_BEARER) process.exit(2);
for (const stdout of [process.stdout]) {
  const lines = createInterface({ input: process.stdin });
  lines.on('line', line => {
    const { id, method, params } = JSON.parse(line);
    if (id === undefined) return;
    const send = result => stdout.write(JSON.stringify({ jsonrpc: '2.0', id, result }) + '\\n');
    if (method === 'initialize') send({ protocolVersion: params.protocolVersion, capabilities: { tools: {} },
      serverInfo: { name: 'desktop-touch', version: '2.4.6' } });
    else if (method === 'tools/call' && params.name === 'run_macro'
      && params.arguments.steps.every(step => step.tool === 'sleep')) {
      const results = params.arguments.steps.map(({tool}, step) => ({step, tool, ok: true, text: ['slept']}));
      send({ content: [], structuredContent: { backend: 'dummy-private-pipe', results,
        steps_total: results.length, steps_completed: results.length } });
    } else send({ content: [], isError: true });
  });
}
'''

NATIVE_BACKEND = '''
let tasks = 0;
let reads = 0;
export const nativeUia = process.env.DESKTOP_TOUCH_DISABLE_NATIVE_UIA === '1' ? null : {
    win32GetWindowThreadProcessId: () => ({ processId: 9, threadId: 10 }),
    win32GetProcessIdentity: () => ({ pid: 9, processStartTimeMs: 180, processName: 'dummy' }),
    uiaEngineEvidence: () => ({ tasksSent: tasks, tasksDone: tasks, uiaCoreLoaded: true }),
    uiaGetElements: async ({ hwnd, windowTitle }) => {
        if (windowTitle !== '') throw new Error();
        if (hwnd === '41' && ++reads >= 3) throw new Error('dummy native failure not for wire');
        if (hwnd !== '42') tasks++;
        return { windowHwnd: hwnd === '43' ? '44' : hwnd, windowTitle: 'dummy-read-' + reads,
            elements: [{ name: 'dummy button', controlType: 'Button', automationId: '' }] };
    },
};
'''


def dummy_release(directory):
    root = directory / 'dummy-runtime'
    (root / 'dist' / 'engine').mkdir(parents=True)
    (root / 'package.json').write_text(json.dumps({'name': '@harusame64/desktop-touch-mcp', 'version': '2.4.6'}))
    (root / 'dist' / 'index.js').write_text(DESKTOP_BACKEND, encoding='utf-8')
    (root / 'dist' / 'engine' / 'package.json').write_text('{"type":"module"}', encoding='utf-8')
    (root / 'dist' / 'engine' / 'native-engine.js').write_text(NATIVE_BACKEND, encoding='utf-8')
    (root / 'dist' / 'engine' / 'screenshot-cache.js').write_text('throw new Error("real cache loaded")')
    return root


def child_env(directory, release):
    allow = {'SYSTEMROOT', 'WINDIR', 'SYSTEMDRIVE', 'COMSPEC', 'PATH', 'PATHEXT', 'LOCALAPPDATA',
             'PROGRAMFILES', 'PROGRAMFILES(X86)', 'PROGRAMDATA', 'NUMBER_OF_PROCESSORS', 'PROCESSOR_ARCHITECTURE'}
    env = {k: v for k, v in os.environ.items() if k.upper() in allow}
    env.update(PYTHONPATH=str(ROOT / 'src'), PYTHONUTF8='1', PYTHONDONTWRITEBYTECODE='1',
               RUSTPILOT_VAULT_PATH=str(directory / 'dummy-state.json'), RUSTPILOT_DESKTOP_TOUCH_RELEASE=str(release),
               APPDATA=str(directory), USERPROFILE=str(directory), TEMP=str(directory), TMP=str(directory))
    return env


def publish_boundary_row(kind, fields):
    record(kind, **fields)
    if kind == 'boundary_http_oversize':
        print(f'FLAG: MCP response exceeds 8000 bytes: correlation={fields["correlation"]} '
              f'http_body_B={fields["http_body_B"]}', flush=True)


def boundary_row(evidence, kind, **fields):
    if evidence is None:
        publish_boundary_row(kind, fields)
    else:
        evidence.append((kind, fields))


def reject_partial_boundary_body(data, evidence, *, transport):
    size = len(data)
    boundary_row(evidence, 'boundary_http_oversize' if size > 8000 else 'boundary_http_partial',
                 correlation=UNVERIFIED, transport=transport, http_body_B=size, response_boundary=UNVERIFIED)
    require(TEST_BEARER.encode() not in data, 'Dummy authorization appeared in an HTTP body')
    raise AuditFailure('Boundary HTTP body framing unverified') from None


def read_boundary_body(response, evidence, *, transport):
    try:
        # Read one byte beyond the limit to distinguish a complete body from
        # a prefix. Bounded reads may return early even with Content-Length.
        data = response.read(HTTP_BODY_LIMIT + 1)
    except http.client.IncompleteRead as error:
        reject_partial_boundary_body(http_partial_bytes(error), evidence, transport=transport)
    except http.client.HTTPException:
        raise AuditFailure('Boundary HTTP body framing unverified') from None
    if len(data) > HTTP_BODY_LIMIT:
        boundary_row(evidence, 'boundary_http_oversize', correlation=UNVERIFIED, transport=transport,
                     http_body_B=UNVERIFIED, exceeds_B=HTTP_BODY_LIMIT)
        require(TEST_BEARER.encode() not in data, 'Dummy authorization appeared in an HTTP body')
        return None
    if response.length not in (None, 0):
        reject_partial_boundary_body(data, evidence, transport=transport)
    return data


def exchange(port, body, *, authorized=True, session=None, path='/mcp', sizes=None, metrics=None,
             evidence=None, correlation=UNVERIFIED):
    headers = {'Accept': 'application/json, text/event-stream', 'Content-Type': 'application/json'}
    if authorized:
        headers['Authorization'] = 'Bearer ' + TEST_BEARER
    if session:
        headers.update({'Mcp-Session-Id': session, 'Mcp-Protocol-Version': '2025-11-25'})
    with_connection = http.client.HTTPConnection('127.0.0.1', port, timeout=24)
    try:
        with_connection.request('POST', path, json.dumps(body), headers)
        try:
            response = with_connection.getresponse()
        except http.client.HTTPException:
            raise AuditFailure('Boundary HTTP status or headers unverified') from None
        data = read_boundary_body(response, evidence, transport='loopback-http')
        require(data is not None, 'Boundary HTTP response exceeded the body limit')
        if sizes is not None:
            sizes.append(len(data))
        matched = UNVERIFIED
        try:
            require(TEST_BEARER.encode() not in data, 'Dummy authorization appeared in an HTTP body')
            try:
                frame = strict_json(data) if data else None
            except (ValueError, RecursionError):
                raise AuditFailure('Invalid boundary HTTP body') from None
            require(not any(TEST_BEARER in node for node in walk(frame) if isinstance(node, str)),
                    'Dummy authorization appeared in decoded HTTP content')
            if (response.status == 200 and isinstance(frame, dict) and frame.get('jsonrpc') == '2.0'
                    and type(frame.get('id')) is int and frame['id'] == body.get('id')
                    and ('result' in frame) != ('error' in frame)):
                matched = correlation
        finally:
            if len(data) > 8000:
                boundary_row(evidence, 'boundary_http_oversize', correlation=matched, transport='loopback-http',
                             http_body_B=len(data))
        if metrics is not None:
            metrics.update(http_body_B=len(data), est_text_tokens=(len(data.decode('utf-8', errors='replace')) + 3) // 4)
        return response.status, response.getheader('Mcp-Session-Id'), frame
    finally:
        with_connection.close()


def request(method, params, seq=1):
    return {'jsonrpc': '2.0', 'method': method, 'params': params, 'id': seq}


INIT = request('initialize', {'protocolVersion': '2025-11-25', 'capabilities': {},
                             'clientInfo': {'name': 'dummy-boundary-check', 'version': '0'}})
SLEEP = {'steps': [{'tool': 'sleep', 'params': {'ms': 10}}]}


class MCP:
    def __init__(self, test, port, *, evidence=None):
        self.test, self.port, self.seq = test, port, 1
        self.sizes = []
        self.evidence = evidence
        self._request_labels = 0
        status, self.session, frame = exchange(port, INIT, evidence=evidence)
        test.assertEqual(status, 200)
        test.assertIsNotNone(self.session)
        test.assertTrue(frame['result']['serverInfo']['name'] == 'rustpilot-mcp', 'Unexpected boundary server')
        status, _, _ = exchange(port, {'jsonrpc': '2.0', 'method': 'notifications/initialized'},
                                session=self.session, evidence=evidence)
        test.assertEqual(status, 202)

    def call(self, tool, **args):
        return self.rpc('tools/call', {'name': tool, 'arguments': args})

    def call_with_correlation(self, tool, **args):
        return self.rpc_with_correlation('tools/call', {'name': tool, 'arguments': args})

    def rpc(self, method, params):
        return self.rpc_with_correlation(method, params)[0]

    def rpc_with_correlation(self, method, params):
        self.seq += 1
        self._request_labels += 1
        correlation = f'boundary-http-request-{self._request_labels:02d}'
        req = request(method, params, self.seq)
        metrics = {}
        capture = getattr(self.test, '_dispatch_capture', None)
        observed = method == 'tools/call' and capture is not None
        if observed:
            fields = dict(case='boundary', correlation=correlation, method=method,
                          transport='loopback-http-relay' if self.evidence is not None else 'loopback-http',
                          tool=params['name'])
            record('live_request_attempt', **fields)
        status, _, frame = exchange(self.port, req, session=self.session, sizes=self.sizes, metrics=metrics,
                                    evidence=self.evidence, correlation=correlation)
        self.test.assertEqual(status, 200)
        self.test.assertTrue(isinstance(frame, dict) and frame.get('jsonrpc') == '2.0'
                             and type(frame.get('id')) is int and frame['id'] == self.seq
                             and 'result' in frame and 'error' not in frame,
                             'Invalid or unexpected boundary RPC response ID')
        result = frame['result']
        if observed:
            outcome = 'tool-error' if result.get('isError') else 'result'
            capture.observe(self.seq, 'boundary', correlation, params['name'], outcome)
            record('live_route', **fields, result=outcome)
        if self.evidence is not None:
            boundary_row(self.evidence, 'boundary_http', correlation=correlation, method=method,
                         http_status=status, **metrics)
        return result, correlation


@contextmanager
def fixed_route_relay(aggregator_port, *, evidence=None):
    failed = Event()

    class RelayServer(ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            failed.set()

    class Relay(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            if self.path != '/mcp':  # Closed route table; no upstream target option.
                self.send_error(404)
                return
            connection = http.client.HTTPConnection('127.0.0.1', aggregator_port, timeout=25)
            try:
                approved = ('Accept', 'Content-Type', 'Authorization', 'Mcp-Session-Id', 'Mcp-Protocol-Version')
                outbound = {key: self.headers[key] for key in approved if self.headers.get(key) is not None}
                connection.request('POST', '/mcp', self.rfile.read(int(self.headers['Content-Length'])), outbound)
                response = connection.getresponse()
                try:
                    data = read_boundary_body(response, evidence, transport='loopback-http-relay')
                except AuditFailure:
                    data = None
                if data is None:
                    failed.set()
                    self.send_response(502)
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return
                require(TEST_BEARER.encode() not in data, 'Dummy authorization appeared in an HTTP body')
                self.send_response(response.status)
                for key in ('Content-Type', 'Mcp-Session-Id'):
                    if value := response.getheader(key):
                        self.send_header(key, value)
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            finally:
                connection.close()

    with RelayServer(('127.0.0.1', 0), Relay) as server:
        runner = Thread(target=server.serve_forever, daemon=True)
        runner.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            runner.join(2)
            require(not failed.is_set(), 'Boundary relay failed; details suppressed')


def free_fixture_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


@unittest.skipUnless(sys.platform == 'win32' and shutil.which('node.exe'), 'requires Windows and Node')
class BoundaryFixture(unittest.TestCase):
    fixture_timeout = None

    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='rp-boundary-')))
        self.release = dummy_release(self.directory)
        self.port = free_fixture_port()
        self.retired = free_fixture_port()
        while self.retired == self.port:
            self.retired = free_fixture_port()

    def launch(self, release, *, http=False, configured=True, native_disabled=False, capture_stdout=False, audit=None):
        env = child_env(self.directory, release)
        if http and configured:
            env['RUSTPILOT_MCP_HTTP_BEARER'] = TEST_BEARER
        if native_disabled:
            env['DESKTOP_TOUCH_DISABLE_NATIVE_UIA'] = '1'
        # Test-process-only port substitution: ordinary hosts may already have
        # listeners on the production ports. Never stop or query those services.
        timeout = '' if self.fixture_timeout is None else f'u._CALL_TIMEOUT={self.fixture_timeout}; '
        code = ('import rustpilot_mcp.upstream as u; from rustpilot_mcp import server as s; '
                f'u.LEGACY_PORT={self.retired}; s._HTTP_PORT={self.port}; {timeout}s.main()')
        if http:
            code = HTTP_EOF + code
        args = [sys.executable, '-c', code] + (['--http'] if http else [])
        spawn = audit.spawn if audit is not None else subprocess.Popen
        return spawn(args, env=env, cwd=ROOT, stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE if capture_stdout else subprocess.DEVNULL, stderr=subprocess.PIPE,
                                creationflags=subprocess.CREATE_NO_WINDOW)

    @contextmanager
    def server(self, release, *, native_disabled=False, evidence=None, audit=None):
        self._dispatch_capture = audit
        if audit is not None:
            self.addCleanup(audit.close)
        with self.launch(release, http=True, native_disabled=native_disabled, audit=audit) as proc:
            try:
                stop = time.monotonic() + 12
                while time.monotonic() < stop and proc.poll() is None:
                    try:
                        status, _, _ = exchange(self.port, INIT, authorized=False, evidence=evidence)
                    except OSError:
                        time.sleep(0.1)
                        continue
                    self.assertEqual(status, 401)
                    break
                else:
                    self.fail('The fixture aggregator did not start')
                yield
            finally:
                if proc.poll() is None:
                    proc.stdin.close()
                    try:
                        self.assertEqual(proc.wait(timeout=15), 0, 'fixture failed graceful HTTP shutdown')
                    except subprocess.TimeoutExpired:
                        proc.terminate()
                        proc.wait(timeout=5)
                        self.fail('fixture did not shut down after EOF')
                require(TEST_BEARER.encode() not in proc.stderr.read(),
                        'Dummy authorization appeared on the HTTP fixture diagnostic stream')
                if evidence is not None:
                    for kind, fields in evidence:
                        publish_boundary_row(kind, fields)

    def assert_retired_closed(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(3)
            with self.assertRaises(OSError):
                sock.connect(('127.0.0.1', self.retired))
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as competing:
            competing.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            with self.assertRaises(OSError):
                competing.bind(('127.0.0.1', self.retired))

    def result(self, reply):
        self.assertFalse(reply.get('isError', False), 'allowed request failed')
        self.assertTrue(reply.get('content') == [], 'expected only structured data')
        return reply['structuredContent']

    def error(self, reply, code):
        self.assertTrue(reply.get('isError'))
        self.assertTrue(reply['structuredContent'] == {'ok': False, 'code': code})
        self.assertEqual(len(reply['content']), 1)
        block = reply['content'][0]
        self.assertTrue(block['type'] == 'text' and block['text'] and code not in block['text'])
        self.assertTrue('dummy native failure' not in json.dumps(reply))


class Boundary(BoundaryFixture):
    def test_http_requires_configuration(self):
        with self.launch(self.release, http=True, configured=False) as proc:
            _, diagnostic = proc.communicate(timeout=8)
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(diagnostic.strip(), b'RUSTPILOT_HTTP_AUTH_REQUIRED')

    def test_conflicting_legacy_binding_stops_startup(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
            occupied.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            occupied.bind(('127.0.0.1', self.retired))  # No listener, even for this fixture.
            with self.launch(self.release) as proc:
                _, diagnostic = proc.communicate(timeout=8)
                self.assertNotEqual(proc.returncode, 0)
                self.assertEqual(diagnostic.strip(), b'RUSTPILOT_RETIRED_ENDPOINT_CONFLICT')

    def test_http_pipe_routes_auth_and_native_freshness(self):
        from stage2_dispatch_capture import Capture

        with self.server(self.release, audit=Capture()), fixed_route_relay(self.port) as relay:
            self.assert_retired_closed()
            self.assertEqual(exchange(relay, INIT, authorized=False)[0], 401)
            self.assertEqual(self._denied_route_status(relay), 404)
            mcp = MCP(self, relay)
            batch = self.result(mcp.call('desktop_batch', **SLEEP))
            self.assertEqual(batch['steps_completed'], 1)
            self.assertNotIn('backend', batch)
            reply, correlation = mcp.call_with_correlation('desktop_observe', hwnd='00041')
            read = self.result(reply)
            self.require_boundary_dispatch(correlation, native=True)
            self.assertEqual(read['provenance'], {'engine': 'rust-uia', 'fresh': True})
            self.assertEqual(read['window']['title'], 'dummy-read-1')
            steps = [{'tool': 'screenshot', 'params': {'hwnd': '41'}}]
            batch = self.result(mcp.call('desktop_batch', steps=steps))
            self.assertEqual(batch['results'][0]['result']['window']['title'], 'dummy-read-2')
            for hwnd in ('41', '42', '43'):
                self.error(mcp.call('desktop_observe', hwnd=hwnd), NATIVE_FAIL)
            self.error(mcp.call('desktop_batch', steps=steps), NATIVE_FAIL)
            self.result(mcp.call('blind_mode_enter', reason='dummy-boundary-check'))
            before = self.result(mcp.call('blind_mode_status'))['upstream_dispatch_count']
            for tool, args in (('desktop_observe', {'hwnd': '41'}), ('desktop_batch', {'steps': steps})):
                reply, correlation = mcp.call_with_correlation(tool, **args)
                self.error(reply, 'BLIND_MODE_ACTIVE')
                self.require_boundary_dispatch(correlation, native=False)
            self.assertEqual(self.result(mcp.call('blind_mode_status'))['upstream_dispatch_count'], before)
            self.assert_retired_closed()

    def test_stdio_pipe_and_graceful_eof(self):
        from rustpilot_mcp.dispatch_audit import Outcome, Route
        from stage2_dispatch_capture import Capture

        audit = Capture()
        self.addCleanup(audit.close)
        with self.launch(self.release, capture_stdout=True, audit=audit) as proc:
            queue = Queue()

            def read():
                for line in proc.stdout:
                    queue.put(line)

            worker = Thread(target=read, daemon=True)
            worker.start()

            def send(message):
                proc.stdin.write(json.dumps(message).encode() + b'\n')
                proc.stdin.flush()

            try:
                send(INIT)
                self.assertEqual(json.loads(queue.get(timeout=10))['result']['serverInfo']['name'], 'rustpilot-mcp')
                send({'jsonrpc': '2.0', 'method': 'notifications/initialized'})
                send(request('tools/call', {'name': 'desktop_batch', 'arguments': SLEEP}, 2))
                frame = json.loads(queue.get(timeout=10))
                self.assertEqual(frame['id'], 2)
                self.assertEqual(self.result(frame['result'])['results'][0]['tool'], 'sleep')
                self.assertEqual(audit.observe(2, 'boundary', 'boundary-stdio-request-01', 'desktop_batch', 'result'),
                                 (Outcome.COMPLETE, ((Route.DESKTOP_STDIO, 'run_macro', Outcome.ACK),)))
                self.assert_retired_closed()
                proc.stdin.close()
                self.assertEqual(proc.wait(timeout=10), 0)
                self.assertFalse(list(self.directory.glob('rustpilot-desktop-*')))
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=5)
                worker.join(3)

    def test_native_missing_or_disabled_rejects_no_fallback(self):
        for disabled in (True, False):
            with self.subTest(disabled=disabled):
                if not disabled:
                    (self.release / 'dist' / 'engine' / 'native-engine.js').unlink()
                    self.port, self.retired = free_fixture_port(), free_fixture_port()
                with self.server(self.release, native_disabled=disabled):
                    mcp = MCP(self, self.port)
                    self.error(mcp.call('desktop_observe', hwnd='41'), NATIVE_FAIL)
                    steps = [{'tool': 'screenshot', 'params': {'hwnd': '41'}}]
                    self.error(mcp.call('desktop_batch', steps=steps), NATIVE_FAIL)
                    self.assertEqual(self.result(mcp.call('blind_mode_status'))['upstream_dispatch_count'], 0)

    @unittest.skipUnless(os.environ.get('RUSTPILOT_BOUNDARY_REAL') == '1', 'opt-in exclusive test desktop only')
    def test_real_backend_and_uia_on_exclusive_test_desktop(self):
        from test_stage1_desktop_touch import scratch

        # Explicit operator authorization and an exclusive dummy Windows
        # desktop are required before running this test.
        release = Path(os.environ['RUSTPILOT_DESKTOP_TOUCH_RELEASE'])
        self.assertTrue(release.is_absolute() and (release / 'dist' / 'index.js').is_file())
        from stage2_dispatch_capture import Capture

        evidence = []
        self._verify_boundary_routes(
            evidence, scratch_scope=scratch(), server_scope=self.server(release, evidence=evidence, audit=Capture()),
            relay_scope=fixed_route_relay(self.port, evidence=evidence),
        )

    def _verify_boundary_routes(self, evidence, *, scratch_scope, server_scope, relay_scope):
        with (scratch_scope as (hwnd, _, title), server_scope, relay_scope as relay):
            hwnd = str(hwnd)
            self.assert_retired_closed()
            self.assertEqual(self._denied_route_status(relay), 404)
            mcp = MCP(self, relay, evidence=evidence)
            batch = self.result(mcp.call('desktop_batch', **SLEEP))
            self.assertTrue(batch['steps_completed'] == 1, 'Boundary sleep batch did not complete')
            direct, direct_label = mcp.call_with_correlation('desktop_observe', hwnd=hwnd)
            steps = [{'tool': 'screenshot', 'params': {'hwnd': hwnd}}]
            mixed, batch_label = mcp.call_with_correlation('desktop_batch', steps=steps)
            for reply, correlation, tool, leg in ((direct, direct_label, 'desktop_observe', 'direct'),
                                                  (mixed, batch_label, 'desktop_batch', 'screenshot')):
                data = self.result(reply)
                if leg == 'screenshot':
                    assert_batch(data, steps, hwnd, title)
                else:
                    assert_observation(data, hwnd, title)
                self.require_boundary_dispatch(correlation, native=True)
                boundary_row(evidence, 'live_route', case='boundary', correlation=correlation, method='tools/call',
                             tool=tool, verified_leg=leg, mode='text', target='owned-scratch',
                             transport='loopback-http-relay-to-aggregator', backend='rust-uia', fresh=True,
                             result='owned-scratch-uia-verified')
            self.error(mcp.call('desktop_observe', hwnd=str(2**64 - 1)), NATIVE_FAIL)
            reply, lock = mcp.call_with_correlation('blind_mode_enter', reason='dummy-boundary-check')
            self.result(reply)
            capture = getattr(self, '_dispatch_capture', None)
            if capture is not None:
                from rustpilot_mcp.dispatch_audit import Outcome, Route

                require(capture.matches.get(('boundary', lock)) ==
                        (Outcome.COMPLETE, ((Route.CONTROL, 'blind_mode_enter', Outcome.ACK),)),
                        'Boundary blind enter did not reach local control')
            denied, correlation = mcp.call_with_correlation('desktop_observe', hwnd=hwnd)
            self.error(denied, 'BLIND_MODE_ACTIVE')
            self.require_boundary_dispatch(correlation, native=False)
            self.assert_retired_closed()

    def require_boundary_dispatch(self, correlation, *, native):
        from rustpilot_mcp.dispatch_audit import Outcome, Route

        capture = getattr(self, '_dispatch_capture', None)
        if capture is not None:
            expected = ((Outcome.COMPLETE, ((Route.NATIVE_STDIO, 'native_uia_observe', Outcome.ACK),))
                        if native else (Outcome.DENIED, ()))
            require(capture.matches.get(('boundary', correlation)) == expected,
                    'Boundary dispatch did not match independently checked outcome')

    @staticmethod
    def _denied_route_status(relay):
        conn = http.client.HTTPConnection('127.0.0.1', relay, timeout=2)
        try:
            conn.request('POST', '/upstream/mcp', b'{}')
            return conn.getresponse().status
        finally:
            conn.close()
