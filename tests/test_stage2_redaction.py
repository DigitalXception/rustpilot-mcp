"""Offline evidence-sink checks with dummy identifiers and disposable processes."""
from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
import io
from pathlib import Path
import tempfile
import json
import os
from queue import Queue
import signal
import subprocess
import sys
from threading import Event
import time
import traceback
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import stage2_live_gate as gate
import stage2_receipts as receipts
import test_stage2_aggregator as aggregator
import test_stage2_boundary as boundary
from stage2_live_support import AuditFailure, Stdio, WireMeter, run_stage1, tool
from stage2_owned_job import owned_job
from test_stage1_desktop_touch import Client, SCRATCH_BUTTON, SCRATCH_LABEL
from test_stage2_boundary import MCP

RPC_FIXTURE = 810_000_090
EVENT_FIXTURE = 920_000_080


_T14_BLOCKED_CHILD = '''import os, sys, time, unittest
from unittest.mock import patch
sys.path.insert(0, 'tests')
import test_stage2_redaction as fixture
from stage2_live_support import run_stage1
from test_stage1_desktop_touch import Client

def exercise(case):
    case.client = Client()
    case.client.sequence = fixture.RPC_FIXTURE
    with patch.object(fixture.boundary.http.client, 'HTTPConnection') as connect:
        response = connect.return_value.getresponse.return_value.__enter__.return_value
        response.status = 200
        response.headers.get_content_type.return_value = 'application/json'
        response.read.return_value = fixture.rpc_line(fixture.RPC_FIXTURE + 1).ljust(8001)
        case.client.request('tools/list', {})
        response.read.return_value = fixture.rpc_line(fixture.RPC_FIXTURE + 2).ljust(8000)
        case.client.request('tools/list', {})
        print(f'private child diagnostic {fixture.RPC_FIXTURE}', file=sys.stderr)
        os.write(2, f'raw child diagnostic {fixture.RPC_FIXTURE}'.encode())
        connect.return_value.getresponse.side_effect = lambda: time.sleep(30)
        case.client.request('tools/list', {})

cases = type('Fixture', (unittest.TestCase,), {f'test_T{i}_fixture': exercise for i in range(1, 8)})
run_stage1(unittest.defaultTestLoader.loadTestsFromTestCase(cases), stream=True)
'''


@contextmanager
def memory_sinks():
    ledger, stdout, stderr = io.StringIO(), io.StringIO(), io.StringIO()
    with (patch.dict(os.environ, {receipts.RECEIPT_ENV: 'memory-only'}),
          patch.object(receipts, 'open', lambda *args, **kwargs: nullcontext(ledger), create=True),
          redirect_stdout(stdout), redirect_stderr(stderr)):
        yield ledger, stdout, stderr


def rows(ledger):
    return [json.loads(line) for line in ledger.getvalue().splitlines()]


def transport(label):
    client = Stdio.__new__(Stdio)
    client.requests, client.order, client.inflight = RPC_FIXTURE, 0, {}
    client.meter = WireMeter(label, inert=True)
    client.meter.steady = True
    client.replies, client.marks, client.leaked = Queue(), Queue(), Event()
    client.proc = SimpleNamespace(stdin=io.BytesIO())
    return client


def rpc_line(ident, *, payload=None):
    return json.dumps({'jsonrpc': '2.0', 'id': ident, 'result': payload or {}},
                      ensure_ascii=False).encode() + b'\r\n'


def observation(hwnd, title):
    return {'window': {'hwnd': str(hwnd), 'title': title},
            'elements': [{'name': SCRATCH_BUTTON}, {'name': SCRATCH_LABEL}],
            'provenance': {'engine': 'rust-uia', 'fresh': True}}


def structured(data):
    return {'content': [], 'structuredContent': data}


class Redaction(unittest.TestCase):
    def assert_absent(self, sinks, *identifiers):
        # Avoid assertion helpers which include the entire sink on failure.
        self.assertFalse(any(str(ident) in sink.getvalue() for sink in sinks for ident in identifiers),
                         'An identifier reached an evidence sink')

    def test_live_stdio_receipts_correlate_only_allowlisted_requests_and_matched_replies(self):
        with memory_sinks() as sinks:
            client = transport('T12')
            client.meter.inert = False  # Exercise live labels on in-memory pipes only.
            ids = client.send_many([tool('vault_paste_into_focused', name='private-request'),
                                    tool('private-unlisted-tool')])
            client.replies.put((rpc_line(ids[1], payload={'fixture': 'private-response'}), 10.0))
            client.replies.put((rpc_line(ids[0], payload={'isError': True}), 10.0))
            client.receive(ids)
            with self.assertRaises(AuditFailure):
                client.assert_observed('clipboard-locked-failure-preserved-editor', 'T12-stdio-request-01')
            entries = rows(sinks[0])
            self.assertEqual([row['kind'] for row in entries], ['live_request_attempt', 'live_route'])
            self.assertEqual({row['correlation'] for row in entries}, {'T12-stdio-request-01'})
            self.assertEqual(entries[1]['transport'], 'aggregator-stdio')
            self.assertEqual(entries[1]['result'], 'tool-error')
            self.assertNotIn('backend', entries[1])
            self.assert_absent(sinks, 'private-request', 'private-unlisted-tool', 'private-response', *ids)

    def test_nested_http_receipt_requires_matched_response(self):
        client = Client()
        client.receipt_case = 'T14 T2'
        client.sequence = RPC_FIXTURE
        response = Mock(status=200)
        response.headers.get_content_type.return_value = 'application/json'
        with memory_sinks() as sinks, patch('http.client.HTTPConnection') as connection:
            connection.return_value.getresponse.return_value = nullcontext(response)
            response.read.return_value = rpc_line(RPC_FIXTURE + 1, payload={'fixture': 'private-http'})
            _, correlation = client.request_with_correlation(*tool('screenshot', hwnd='private-target', detail='text'))
            client.assert_observed('owned-uia-text-verified', correlation)
            response.read.return_value = rpc_line(RPC_FIXTURE + 99)
            with self.assertRaises(RuntimeError):
                client.request(*tool('screenshot'))
            with self.assertRaises(AuditFailure):
                client.assert_observed('owned-uia-text-verified', 'T14 T2 request=2')
            all_entries = rows(sinks[0])
            backend = [row for row in all_entries if row['kind'] == 'backend_dispatch']
            self.assertEqual([row['outcome'] for row in backend],
                             ['attempt', 'sent', 'ack', 'complete', 'attempt', 'sent', 'reply-failed', 'complete'])
            self.assertEqual({row['route'] for row in backend}, {'legacy-lab-http-client', 'none'})
            entries = [row for row in all_entries if row['kind'] != 'backend_dispatch']
            self.assertEqual([row['kind'] for row in entries],
                             ['live_request_attempt', 'live_route', 'live_assertion', 'live_request_attempt'])
            self.assertEqual([row['correlation'] for row in entries],
                             ['T14 T2 request=1'] * 3 + ['T14 T2 request=2'])
            self.assertTrue(all(row['transport'] == 'loopback-http' for row in entries if row['kind'] != 'live_assertion'))
            self.assert_absent(sinks, 'private-http', 'private-target', RPC_FIXTURE + 1, RPC_FIXTURE + 99)

    def test_stdio_assertion_requires_current_matching_route_and_consumes_it(self):
        paste = 'owned-editor-paste-verified'
        with memory_sinks() as sinks:
            client = transport('T12')
            client.meter.inert = False

            def single(name):
                client.replies.put((rpc_line(client.requests + 1), 10.0))
                return client.request_with_correlation(*tool(name))[1]

            stale = single('vault_paste_into_focused')
            single('vault_paste_into_focused')
            with self.assertRaises(AuditFailure):
                client.assert_observed(paste, stale)
            wrong = single('blind_mode_status')
            with self.assertRaises(AuditFailure):
                client.assert_observed(paste, wrong)
            current = single('vault_paste_into_focused')
            client.assert_observed(paste, current)
            with self.assertRaises(AuditFailure):
                client.assert_observed(paste, current)
            self.assertEqual([row['correlation'] for row in rows(sinks[0]) if row['kind'] == 'live_assertion'],
                             [current])

    def test_failed_sends_emit_only_attempts_and_invalidate_prior_route(self):
        with memory_sinks() as sinks, patch('http.client.HTTPConnection') as connect:
            stdio = transport('T12')
            stdio.meter.inert = False
            stdio.replies.put((rpc_line(stdio.requests + 1), 10.0))
            _, prior = stdio.request_with_correlation(*tool('vault_paste_into_focused'))
            stdio.proc.stdin = Mock()
            stdio.proc.stdin.flush.side_effect = BrokenPipeError('private-pipe')
            with self.assertRaises(BrokenPipeError):
                stdio.request_with_correlation(*tool('vault_paste_into_focused'))
            with self.assertRaises(AuditFailure):
                stdio.assert_observed('owned-editor-paste-verified', prior)
            self.assertFalse(stdio.inflight)

            http = Client()
            http.receipt_case = 'T14 T2'
            connect.return_value.request.side_effect = OSError('private-http-send')
            with self.assertRaises(OSError):
                http.request_with_correlation(*tool('screenshot', detail='text'))
            with self.assertRaises(AuditFailure):
                http.assert_observed('owned-uia-text-verified', 'T14 T2 request=1')
            entries = rows(sinks[0])
            self.assertEqual([row['kind'] for row in entries[:4]],
                             ['live_request_attempt', 'live_route', 'live_request_attempt', 'live_request_attempt'])
            self.assertEqual([row['outcome'] for row in entries[4:]], ['attempt', 'send-failed', 'complete'])
            self.assert_absent(sinks, 'private-pipe', 'private-http-send')

    def test_http_assertions_reject_wrong_screenshot_tier(self):
        with memory_sinks() as sinks, patch('http.client.HTTPConnection') as connect:
            client = Client()
            client.receipt_case = 'T14 T6'
            response = Mock(status=200)
            response.headers.get_content_type.return_value = 'application/json'
            connect.return_value.getresponse.return_value = nullcontext(response)
            response.read.return_value = rpc_line(1)
            _, correlation = client.request_with_correlation(*tool('screenshot', detail='image'))
            with self.assertRaises(AuditFailure):
                client.assert_observed('owned-uia-text-verified', correlation)
            entries = rows(sinks[0])
            self.assertEqual([row['kind'] for row in entries[:2]], ['live_request_attempt', 'live_route'])
            self.assertEqual([row['outcome'] for row in entries[2:]], ['attempt', 'sent', 'ack', 'complete'])

    def test_t12_matches_paste_dispatch_to_the_response_and_rejects_absence_or_blocked_input(self):
        from rustpilot_mcp.dispatch_audit import Outcome, Route

        with memory_sinks():
            case = aggregator.Live('test_T12_paste')
            case.mcp = transport('T12')
            case.mcp.meter.inert = False
            matches = {}

            def observe(ident, label, correlation, operation, outcome):
                self.assertEqual((ident, label, operation),
                                 (RPC_FIXTURE + 1, 'T12', 'vault_paste_into_focused'))
                self.assertEqual(outcome, 'result')
                matches[label, correlation] = (Outcome.COMPLETE, (
                    (Route.DPAPI, 'unprotect', Outcome.ACK), (Route.INPUT, 'send_input', Outcome.ACK)))

            case.mcp.audit = SimpleNamespace(observe=observe, matches=matches)
            case.mcp.replies.put((rpc_line(RPC_FIXTURE + 1), 10.0))
            _, label = case.mcp.request_with_correlation(*tool('vault_paste_into_focused'))
            case.require_paste_dispatch(label, allowed=True)
            with self.assertRaises(AuditFailure):
                case.require_paste_dispatch(label, allowed=False)
            with self.assertRaises(AuditFailure):
                case.require_paste_dispatch('unmatched', allowed=True)
            matches['T12', label] = (Outcome.NO_DISPATCH, ())
            case.require_paste_dispatch(label, allowed=False)
            with self.assertRaises(AuditFailure):
                case.require_paste_dispatch(label, allowed=True)

    def test_t14_terminal_reports_listener_internal_hop_as_unverified(self):
        with memory_sinks() as sinks, patch('http.client.HTTPConnection') as connect:
            client = Client()
            client.receipt_case = 'T14 T3'
            response = Mock(status=200)
            response.headers.get_content_type.return_value = 'application/json'
            connect.return_value.getresponse.return_value = nullcontext(response)
            response.read.return_value = rpc_line(1)
            _, correlation = client.request_with_correlation(*tool('terminal', input='private-terminal-request'))
            coverage, = (row for row in rows(sinks[0]) if row['kind'] == 'backend_coverage')
            self.assertEqual(coverage['listener_internal_dispatch'], 'unverified')
            self.assertEqual(coverage['correlation'], correlation)
            self.assert_absent(sinks, 'private-terminal-request')

    def test_native_sample_receipt_is_local_and_requires_successful_probe(self):
        from test_stage1_desktop_touch import Live

        case = Live('test_T5_helium')
        case.client = Client()
        with memory_sinks() as sinks, patch('helium_check.check_helium') as probe:
            probe.side_effect = AssertionError('private-native-output')
            with self.assertRaises(AssertionError):
                case.test_T5_helium()
            self.assertEqual([row['kind'] for row in rows(sinks[0]) if row['kind'].startswith('live_')],
                             ['live_request_attempt'])
            probe.side_effect = None
            case.test_T5_helium()
            request, route, assertion = [row for row in rows(sinks[0]) if row['kind'].startswith('live_')][-3:]
            self.assertEqual(request['correlation'], route['correlation'])
            self.assertEqual(route['correlation'], assertion['correlation'])
            self.assertEqual((route['transport'], route['backend'], route['result']),
                             ('local-subprocess', 'rust-uia', 'PASS_RUST_UIA'))
            self.assert_absent(sinks, 'private-native-output')

    def test_stdio_labels_follow_matching_requests_instead_of_response_order(self):
        for label, kind in (('T10', 't10_wire'), ('T13', 't13_wire')):
            with self.subTest(case=label), memory_sinks() as sinks:
                client = transport(label)
                with patch('stage2_live_support.time.perf_counter', return_value=10.0):
                    ids = client.send_many([tool('desktop_observe'), tool('desktop_batch')])
                expected = {'desktop_observe': rpc_line(ids[0]),
                            'desktop_batch': rpc_line(ids[1], payload={'fixture': 'ø'})}
                client.replies.put((expected['desktop_batch'], 10.125))
                client.replies.put((expected['desktop_observe'], 10.25))
                replies = client.receive(ids)
                self.assertTrue(list(replies) == ids[::-1] and not client.inflight,
                                'The transport did not preserve actual matching and reply order')
                self.assert_absent(sinks, *ids)
                observed = rows(sinks[0])
                self.assertEqual([row['kind'] for row in observed], [kind, kind])
                for row, operation, ordinal, ms in zip(
                        observed, ('desktop_batch', 'desktop_observe'), (2, 1), (125.0, 250.0), strict=True):
                    self.assertEqual(row['correlation'], f'inert-{label}-stdio-request-{ordinal:02d}')
                    self.assertEqual(row['wire_B'], len(expected[operation]))
                    self.assertEqual(row['est_text_tokens'], (len(expected[operation].decode()) + 3) // 4)
                    self.assertEqual(row['wire_ms'], ms)
                    self.assertTrue(row['correlation'] in sinks[1].getvalue())
                    self.assertTrue('response_id' not in row)
                    if label == 'T13':
                        self.assertEqual(row['tool'], operation)

    def test_unmatched_or_duplicate_response_never_gets_a_correlation(self):
        for duplicate in (False, True):
            with self.subTest(duplicate=duplicate), memory_sinks() as sinks:
                client = transport('T10')
                with patch('stage2_live_support.time.perf_counter', return_value=10.0):
                    ids = client.send_many([tool('desktop_observe'), tool('desktop_batch')])
                if duplicate:
                    client.replies.put((rpc_line(ids[0]), 10.125))
                invalid = ids[0] if duplicate else RPC_FIXTURE
                client.replies.put((rpc_line(invalid), 10.25))
                with self.assertRaisesRegex(AuditFailure, 'Invalid or unexpected MCP response ID'):
                    client.receive(ids)
                self.assert_absent(sinks, *ids, invalid)
                self.assertEqual(len(rows(sinks[0])), int(duplicate))
                self.assertTrue(ids[1] in client.inflight, 'Unexpected reply removed an unmatched request')

    def test_t13_route_evidence_joins_only_after_the_owned_fixture_assertions(self):
        hwnd, warm, changed = 41, 'fixture-warm', 'RP freshness fixture-changed'

        def batch(title):
            return {'steps_total': 2, 'steps_completed': 2, 'results': [
                {'step': 0, 'tool': 'focus_window', 'ok': True},
                {'step': 1, 'tool': 'screenshot', 'ok': True, 'result': observation(hwnd, title)},
            ]}

        for defect, failure in ((None, None), ('stale', 'lacked the owned scratch'),
                                ('detached', 'lacked the owned scratch'),
                                ('elements', 'lacked the live scratch UIA'),
                                ('provenance', 'lacked fresh Rust UIA'),
                                ('batch', 'lacked the owned scratch')):
            with (self.subTest(defect=defect), memory_sinks() as sinks,
                  patch.object(aggregator, 'scratch', return_value=nullcontext((hwnd, None, warm))),
                  patch.object(aggregator, 'scratch_title', return_value=nullcontext()),
                  patch.object(aggregator, 'uuid4', return_value=SimpleNamespace(hex='fixture-changed')),
                  patch('stage2_live_support.time.perf_counter', return_value=10.0)):
                case = aggregator.Live('test_T13_proxy_observe_batch')
                case.mcp = transport('T13')
                case.meter = case.mcp.meter
                case.meter.steady = False
                direct = observation(hwnd, warm if defect == 'stale' else changed)
                mixed = batch(changed)
                if defect == 'detached':
                    direct = {'window': {'hwnd': '51', 'title': 'other-fixture'}, 'aux': direct}
                elif defect in ('elements', 'provenance'):
                    direct['aux'] = {defect: direct.pop(defect)}
                elif defect == 'batch':
                    row = mixed['results'][-1]
                    row['aux'] = row.pop('result')
                ids = [RPC_FIXTURE + i for i in range(1, 5)]
                for ident, data in zip(ids, (observation(hwnd, warm), batch(warm), direct, mixed), strict=True):
                    case.mcp.replies.put((rpc_line(ident, payload=structured(data)), 10.125))
                outcome = self.assertRaisesRegex(AuditFailure, failure) if failure else nullcontext()
                with outcome:
                    case.test_T13_proxy_observe_batch()
                self.assert_absent(sinks, *ids, warm, changed, 'other-fixture')
                observed = rows(sinks[0])
                if defect:
                    expected = ['t13_wire', 'live_route', 't13_wire'] if defect == 'batch' else ['t13_wire']
                    self.assertEqual([row['kind'] for row in observed], expected)
                else:
                    self.assertEqual([row['kind'] for row in observed], ['t13_wire', 'live_route'] * 2)
                    for timing, route in zip(observed[::2], observed[1::2], strict=True):
                        self.assertEqual(route['correlation'], timing['correlation'])
                        self.assertEqual(route['tool'], timing['tool'])
                        self.assertEqual((route['backend'], route['fresh']), ('rust-uia', True))

    def test_t10_race_routes_join_the_matched_batch_timings_only_after_verification(self):
        hwnd, title = 41, 'fixture-race-title'
        witness = ('acquired-batch', 'write-native', 'contended', 'matched', 'write-native', 'matched',
                   'leaving-batch-open', 'acquired-enter', 'leaving-enter-blind', 'acquired-exit', 'leaving-exit-open',
                   'acquired-enter', 'contended', 'leaving-enter-blind', 'acquired-batch', 'leaving-batch-blind',
                   'write-capture', 'matched')
        for defect, failure in ((None, 'Scoped screenshot did not return MCP content'),
                                ('target', 'lacked the owned scratch'), ('dispatch', 'Expected exactly two')):
            with (self.subTest(defect=defect), memory_sinks() as sinks,
                  patch.object(aggregator, 'scratch', return_value=nullcontext((hwnd, None, title))),
                  patch.object(aggregator, 'scratch_console', return_value=nullcontext((None, None))),
                  patch('stage2_live_support.time.perf_counter', return_value=10.0)):
                case = aggregator.Live('test_T10_blind_gate')
                case.clipboard = case.assert_clipboard_empty = Mock()
                case.mcp = transport('T10')
                case.meter = case.mcp.meter
                case.meter.inert = False
                for mark in witness:
                    case.mcp.marks.put(b'GATE:' + mark.encode())
                allowed = {'steps_total': 2, 'steps_completed': 2, 'results': [
                    {'step': i, 'tool': 'screenshot', 'ok': True,
                     'result': observation(51 if defect == 'target' and i == 0 else hwnd, title)}
                    for i in range(2)]}
                denied = {**structured({'ok': False, 'code': 'BLIND_MODE_ACTIVE'}), 'isError': True}
                active, inactive = structured({'active': True}), structured({'active': False})
                status = structured({'active': True, 'upstream_dispatch_count': 3 if defect == 'dispatch' else 2})
                exited = structured({'active': False, 'upstream_dispatch_count': 2})
                payloads = (structured(allowed), active, inactive, active, denied, status, inactive, exited, {})
                ids = [RPC_FIXTURE + i for i in range(1, len(payloads) + 1)]
                from rustpilot_mcp.dispatch_audit import Outcome

                matches = {}

                def observe(ident, label, correlation, operation, outcome):
                    if ident == ids[4]:
                        self.assertEqual((operation, outcome), ('desktop_batch', 'tool-error'))
                        matches[label, correlation] = (Outcome.DENIED, ())

                case.mcp.audit = SimpleNamespace(observe=observe, matches=matches)
                for i, (ident, payload) in enumerate(zip(ids, payloads, strict=True), 1):
                    case.mcp.replies.put((rpc_line(ident, payload=payload), 10 + i / 100))
                # The rest of live T10 deliberately stays unexercised; the
                # inert image reply terminates the case after the race checks.
                with self.assertRaisesRegex(AuditFailure, failure):
                    case.test_T10_blind_gate()
                self.assert_absent(sinks, *ids, title)
                observed = rows(sinks[0])
                routes = [row for row in observed if row['kind'] == 'live_route']
                if defect:
                    self.assertFalse(routes, 'Unverified race produced a route')
                else:
                    wire = [row for row in observed if row['kind'] == 't10_wire']
                    self.assertEqual([row['correlation'] for row in routes],
                                     [wire[i]['correlation'] for i in (0, 4)])
                    self.assertEqual([(row['backend'], row['result']) for row in routes],
                                     [('rust-uia', 'ordered-batch-with-owned-scratch-uia-verified'),
                                      ('blocked-dispatch', 'BLIND_MODE_ACTIVE')])
                    self.assertEqual(routes[1]['unchanged_dispatch_count'], 2)

    def test_event_window_captures_pinned_counts_but_not_records(self):
        opening = SimpleNamespace(stdout=json.dumps({'System': EVENT_FIXTURE, 'Application': EVENT_FIXTURE + 1}))
        for application in (0, 2):
            with (self.subTest(count=application), memory_sinks() as sinks,
                  patch.object(subprocess, 'CREATE_NO_WINDOW', 0, create=True),
                  patch.object(receipts.subprocess, 'run') as run):
                def query(args, **kwargs):
                    if run.call_count == 1:
                        self.assertIsNone(kwargs['input'])
                        return opening
                    script = args[-1]
                    self.assertTrue(all(str(ident) not in arg for arg in args
                                        for ident in (EVENT_FIXTURE, EVENT_FIXTURE + 1)),
                                    'Closing bookmarks entered audited process arguments')
                    self.assertTrue(json.loads(kwargs['input']) == json.loads(opening.stdout),
                                    'Closing query did not receive both original channel boundaries privately')
                    self.assertTrue('[Console]::ReadLine()' in script)
                    self.assertTrue('EventRecordID > $start and EventRecordID <= $end' in script)
                    self.assertTrue('$_.RecordId' not in script,
                                    'Matching record identifiers should not leave the query')
                    return SimpleNamespace(stdout=json.dumps({'System': 0, 'Application': application}))

                run.side_effect = query
                outcome = self.assertRaisesRegex(AuditFailure, 'New Application Popup Event 26') if application else nullcontext()
                with outcome, receipts.event_window('fixture-window'):
                    self.assertEqual(run.call_count, 1)
                self.assertEqual(run.call_count, 2)
                self.assert_absent(sinks, EVENT_FIXTURE, EVENT_FIXTURE + 1)
                start, end = rows(sinks[0])
                self.assertEqual(start['utc_start'], end['utc_start'])
                self.assertTrue(end['utc_end'] >= start['utc_start'])
                self.assertEqual((end['system_event26'], end['application_event26']), (0, application))

    def test_event_query_failure_never_exposes_query_command_or_fabricates_zero(self):
        opening = SimpleNamespace(stdout=json.dumps({'System': EVENT_FIXTURE, 'Application': EVENT_FIXTURE + 1}))

        def query(args, **kwargs):
            if run.call_count == 1:
                return opening
            self.assertTrue(all(str(ident) not in arg for arg in args
                                for ident in (EVENT_FIXTURE, EVENT_FIXTURE + 1)),
                            'Timed-out query exposed private bookmarks in process arguments')
            raise subprocess.TimeoutExpired(args, 8, output=str(EVENT_FIXTURE), stderr=str(EVENT_FIXTURE + 1))

        with (memory_sinks() as sinks, patch.object(subprocess, 'CREATE_NO_WINDOW', 0, create=True),
              patch.object(receipts.subprocess, 'run', side_effect=query) as run):
            try:
                with receipts.event_window('fixture-window'):
                    pass
            except AuditFailure as exc:
                sinks[2].write(''.join(traceback.format_exception(exc)))
            else:
                self.fail('Failed Event query was accepted')
            self.assert_absent(sinks, EVENT_FIXTURE, EVENT_FIXTURE + 1)
            end = rows(sinks[0])[-1]
            self.assertEqual((end['system_event26'], end['application_event26']), ('unverified', 'unverified'))

    def test_event_window_rejects_rollover_in_either_channel_before_or_during_count(self):
        opening = {'System': EVENT_FIXTURE, 'Application': EVENT_FIXTURE + 1}
        for channel in opening:
            for during_query in (False, True):
                def query(args, **kwargs):
                    if kwargs['input'] is None:
                        return SimpleNamespace(stdout=json.dumps(opening))
                    self.assertTrue(all(str(ident) not in arg for arg in args for ident in opening.values()),
                                    'Closing bookmarks entered audited process arguments')
                    bookmarks = json.loads(kwargs['input'])
                    oldest = bookmarks[channel] + 1
                    # Model a window whose newest record advanced but whose
                    # matching Event 26 records could already be gone.
                    before, after = args[-1].split('Get-WinEvent -LogName $log -FilterXPath', 1)
                    coverage = after if during_query else before
                    if ('-Oldest -MaxEvents 1' in coverage and '$oldest -gt $start' in coverage
                            and oldest > bookmarks[channel]):
                        raise subprocess.CalledProcessError(1, args, stderr=str(oldest))
                    return SimpleNamespace(stdout='{"System":0,"Application":0}')

                with (self.subTest(channel=channel, during_query=during_query), memory_sinks() as sinks,
                      patch.object(subprocess, 'CREATE_NO_WINDOW', 0, create=True),
                      patch.object(receipts.subprocess, 'run', side_effect=query),
                      self.assertRaisesRegex(AuditFailure, 'Event window query unverified')):
                    try:
                        with receipts.event_window('fixture-window'):
                            pass
                    finally:
                        self.assert_absent(sinks, EVENT_FIXTURE, EVENT_FIXTURE + 1, EVENT_FIXTURE + 2)
                        end = rows(sinks[0])[-1]
                        self.assertEqual((end['system_event26'], end['application_event26']),
                                         ('unverified', 'unverified'))

    def test_runtime_result_suppresses_chained_diagnostics(self):
        def fixture(case):
            try:
                raise ValueError(str(RPC_FIXTURE))
            except ValueError as exc:
                raise AuditFailure('Fixed fixture diagnostic') from exc

        with memory_sinks() as sinks:
            class Fixture(unittest.TestCase):
                test_fixture = fixture

            cases = unittest.defaultTestLoader.loadTestsFromTestCase(Fixture)
            result = unittest.TextTestRunner(stream=sinks[2], resultclass=receipts.TimedResult).run(cases)
            self.assertFalse(result.wasSuccessful())
            self.assert_absent(sinks, RPC_FIXTURE)
            self.assertNotIn('Fixed fixture diagnostic', sinks[2].getvalue())

    def test_http_reports_exact_body_bytes_only_after_response_match(self):
        with memory_sinks() as sinks, patch('test_stage2_boundary.http.client.HTTPConnection') as connect:
            client = MCP.__new__(MCP)
            client.test, client.port, client.seq = self, 0, RPC_FIXTURE
            client.session, client.sizes, client.evidence, client._request_labels = 'fixture-session', [], [], 0
            response = connect.return_value.getresponse.return_value
            response.status, response.length = 200, 0
            data = rpc_line(RPC_FIXTURE + 1, payload={'fixture': 'ø'})[:-2]
            response.read.return_value = data
            _, correlation = client.call_with_correlation('desktop_observe')
            self.assertTrue(correlation == 'boundary-http-request-01', 'Unexpected symbolic HTTP correlation')
            response.read.return_value = rpc_line(RPC_FIXTURE + 3)
            with self.assertRaisesRegex(AssertionError, 'Invalid or unexpected boundary RPC response ID'):
                client.call_with_correlation('desktop_observe')
            response.length = 1  # A complete-looking JSON prefix with a missing last HTTP byte.
            with self.assertRaisesRegex(AuditFailure, 'HTTP body framing unverified'):
                client.call_with_correlation('desktop_observe')
            self.assert_absent(sinks, RPC_FIXTURE + 1, RPC_FIXTURE + 2, RPC_FIXTURE + 3, 'fixture-session')
            self.assertFalse(rows(sinks[0]), 'HTTP timing was published before diagnostics')
            self.assertTrue(client.evidence == [('boundary_http', {'correlation': correlation,
                            'method': 'tools/call', 'http_status': 200, 'http_body_B': len(data),
                            'est_text_tokens': (len(data.decode()) + 3) // 4}),
                            ('boundary_http_partial', {'correlation': 'unverified', 'transport': 'loopback-http',
                             'http_body_B': len(response.read.return_value), 'response_boundary': 'unverified'})],
                            'Expected only the matched timing and the uncorrelated partial byte count')

    def test_boundary_relay_never_forwards_an_oversized_prefix_as_a_complete_result(self):
        prefix = rpc_line(RPC_FIXTURE, payload={'fixture': 'reply'}).ljust(boundary.HTTP_BODY_LIMIT)
        for oversized, incomplete in ((False, False), (True, False), (False, True)):
            with (self.subTest(oversized=oversized, incomplete=incomplete), memory_sinks() as sinks,
                  patch.object(boundary, 'Thread'),
                  patch.object(boundary.ThreadingHTTPServer, '__init__', autospec=True) as server_init,
                  patch.multiple(boundary.ThreadingHTTPServer, shutdown=Mock(), server_close=Mock()),
                  patch.object(boundary.http.client, 'HTTPConnection') as connect):
                def stub_init(server, address, handler):
                    server.server_port = 0

                server_init.side_effect = stub_init
                response_data = prefix + (b' ' if oversized else b'')
                upstream = connect.return_value.getresponse.return_value
                upstream.status, upstream.length = 200, 0
                upstream.read.side_effect = io.BytesIO(response_data).read
                if incomplete:
                    upstream.read.side_effect = boundary.http.client.IncompleteRead(prefix[:8011], 1)
                upstream.getheader.return_value = None
                outcome = self.assertRaisesRegex(AuditFailure, 'Boundary relay failed') if oversized or incomplete else nullcontext()
                with outcome, boundary.fixed_route_relay(0):
                    handler_type = server_init.call_args.args[2]
                    handler = object.__new__(handler_type)
                    handler.path, handler.headers, handler.rfile = '/mcp', {'Content-Length': '2'}, io.BytesIO(b'{}')
                    handler.send_response, handler.send_header, handler.end_headers = Mock(), Mock(), Mock()
                    handler.wfile = io.BytesIO()
                    handler.do_POST()
                    handler.send_response.assert_called_once_with(502 if oversized or incomplete else 200)
                    if oversized or incomplete:
                        self.assertEqual(handler.wfile.tell(), 0)
                        handler.send_header.assert_called_once_with('Content-Length', '0')
                    else:
                        self.assertTrue(handler.wfile.getvalue() == prefix, 'Relay truncated a complete body')
                        handler.send_header.assert_called_once_with('Content-Length', str(len(prefix)))
                self.assert_absent(sinks, RPC_FIXTURE)
                if oversized:
                    self.assertEqual(rows(sinks[0]), [{'kind': 'boundary_http_oversize', 'correlation': 'unverified',
                                     'transport': 'loopback-http-relay', 'http_body_B': 'unverified',
                                     'exceeds_B': boundary.HTTP_BODY_LIMIT}])
                    self.assertEqual(sinks[1].getvalue().count('FLAG:'), 1)
                elif incomplete:
                    self.assertEqual(rows(sinks[0]), [{'kind': 'boundary_http_oversize',
                                     'correlation': 'unverified', 'transport': 'loopback-http-relay',
                                     'http_body_B': 8011, 'response_boundary': 'unverified'}])
                    self.assertEqual(sinks[1].getvalue().count('FLAG:'), 1)
                else:
                    self.assertFalse(rows(sinks[0]))

    def test_boundary_flushes_matched_results_only_after_clean_diagnostics_and_verifies_the_batch_row(self):
        hwnd, title, session = '41', 'fixture-boundary-title', 'fixture-boundary-session'
        for defect, failure in ((None, None), ('diagnostic', 'Dummy authorization appeared'),
                                ('tool', 'successful ordered results'), ('position', 'successful ordered results'),
                                ('success', 'successful ordered results'), ('count', 'did not complete all steps')):
            with (self.subTest(defect=defect), memory_sinks() as sinks,
                  patch.object(boundary.http.client, 'HTTPConnection') as connect):
                case = boundary.Boundary()
                case.port, case.assert_retired_closed = 0, Mock()
                case._denied_route_status = Mock(return_value=404)
                ids, lengths = [], {}

                def diagnostic():
                    self.assertFalse(rows(sinks[0]), 'Boundary evidence preceded the fixture diagnostic check')
                    return f'{boundary.TEST_BEARER} {RPC_FIXTURE + 1}'.encode() if defect == 'diagnostic' else b''

                process = SimpleNamespace(poll=lambda: None, wait=lambda timeout: 0, stdin=io.BytesIO(),
                                          stderr=SimpleNamespace(read=diagnostic))
                case.launch = Mock(return_value=nullcontext(process))
                conn = connect.return_value
                blind = False

                def response():
                    nonlocal blind
                    _, _, raw, headers = conn.request.call_args.args
                    req = json.loads(raw)
                    status, data = 200, b''
                    if 'Authorization' not in headers:
                        status = 401
                    elif req['method'] == 'notifications/initialized':
                        status = 202
                    elif req['method'] == 'initialize':
                        data = rpc_line(req['id'], payload={'serverInfo': {'name': 'rustpilot-mcp'}})
                    else:
                        ident, params = req['id'], req['params']
                        ids.append(ident)
                        name, args = params['name'], params['arguments']
                        if name == 'desktop_batch':
                            if args == boundary.SLEEP:
                                reply = structured({'steps_completed': 1})
                            else:
                                row = {'step': 1 if defect == 'position' else 0, 'ok': defect != 'success',
                                       'tool': 'sleep' if defect == 'tool' else 'screenshot',
                                       'result': observation(hwnd, title)}
                                reply = structured({'steps_total': 1, 'steps_completed': 0 if defect == 'count' else 1,
                                                    'results': [row]})
                        elif name == 'blind_mode_enter':
                            blind = True
                            reply = structured({'active': True})
                        elif blind or args['hwnd'] != hwnd:
                            code = 'BLIND_MODE_ACTIVE' if blind else boundary.NATIVE_FAIL
                            reply = {'isError': True, 'structuredContent': {'ok': False, 'code': code},
                                     'content': [{'type': 'text', 'text': 'Fixed refusal'}]}
                        else:
                            reply = structured(observation(hwnd, title))
                        data = rpc_line(ident, payload=reply)
                        lengths[f'boundary-http-request-{len(ids):02d}'] = len(data)
                    return SimpleNamespace(status=status, length=0, read=io.BytesIO(data).read,
                                           getheader=lambda key: session)

                def make_client(*args, **kwargs):
                    client = MCP(*args, **kwargs)
                    client.seq = RPC_FIXTURE
                    return client

                conn.getresponse.side_effect = response
                outcome = self.assertRaisesRegex(AuditFailure, failure) if failure else nullcontext()
                evidence = []
                with patch.object(boundary, 'MCP', side_effect=make_client), outcome:
                    case._verify_boundary_routes(
                        evidence, scratch_scope=nullcontext((hwnd, None, title)),
                        server_scope=case.server('dummy-release', evidence=evidence), relay_scope=nullcontext(0),
                    )
                self.assert_absent(sinks, *ids, title, session, boundary.TEST_BEARER)
                observed = rows(sinks[0])
                if defect == 'diagnostic':
                    self.assertFalse(observed)
                    self.assertFalse(sinks[1].getvalue())
                else:
                    timing = {row['correlation']: row['http_body_B'] for row in observed if row['kind'] == 'boundary_http'}
                    self.assertEqual(timing, lengths)
                    routes = [row for row in observed if row['kind'] == 'live_route']
                    expected = [('boundary-http-request-02', 'direct')]
                    if not defect:
                        expected.append(('boundary-http-request-03', 'screenshot'))
                    self.assertEqual([(row['correlation'], row['verified_leg']) for row in routes], expected)

    def test_t14_passes_only_response_sizes_and_rejects_legacy_id_shaped_rows(self):
        sizes = [[80] * n for n in (2, 2, 2, 2, 1, 3, 0)]

        def fixture(case):
            measured = sizes[int(case._testMethodName[6]) - 1]
            case.client = SimpleNamespace(sequence=len(measured), response_sizes=measured)
            print(f'in-memory reply: {RPC_FIXTURE}')

        cases = type('Fixture', (unittest.TestCase,), {f'test_T{i}_fixture': fixture for i in range(1, 8)})
        with memory_sinks() as sinks:
            run_stage1(unittest.defaultTestLoader.loadTestsFromTestCase(cases))
            self.assert_absent(sinks, RPC_FIXTURE)
            self.assertEqual(json.loads(sinks[1].getvalue()), sizes)
            meter = WireMeter('T14')
            meter.stage1(sinks[1].getvalue())
            before = sinks[0].getvalue()
            legacy = [[RPC_FIXTURE, values] for values in sizes]
            with self.assertRaisesRegex(AuditFailure, 'Missing or invalid Stage 1 response measurements'):
                meter.stage1(json.dumps(legacy))
            self.assert_absent(sinks, RPC_FIXTURE)
            self.assertTrue(sinks[0].getvalue() == before, 'Invalid receipt changed the runtime ledger')
            self.assertEqual(len([row for row in rows(sinks[0]) if row['kind'] == 't14_http']), 7)

    def test_t14_keeps_exact_partial_sizes_without_a_success_receipt_on_failure_or_skip(self):
        for skipped in (False, True):
            def fixture(case):
                case.client = Client()
                if case._testMethodName.startswith('test_T1_'):
                    case.client.sequence = 3
                    for size in (8001, 8000, 8100):
                        case.client._response(size)
                    print(f'private fixture console: {RPC_FIXTURE}')
                    if not skipped:
                        raise AuditFailure('Fixed Stage 1 assertion')
                elif skipped and case._testMethodName.startswith('test_T5_'):
                    case.skipTest('Fixed Stage 1 skip')

            cases = type('Fixture', (unittest.TestCase,), {f'test_T{i}_fixture': fixture for i in range(1, 8)})
            with self.subTest(skipped=skipped), memory_sinks() as sinks:
                child_stdout, child_stderr = io.StringIO(), io.StringIO()
                private = (RPC_FIXTURE, 'private fixture console', 'Fixed Stage 1 assertion', 'Fixed Stage 1 skip')
                with (redirect_stdout(child_stdout), redirect_stderr(child_stderr),
                      self.assertRaises(SystemExit) as failed):
                    run_stage1(unittest.defaultTestLoader.loadTestsFromTestCase(cases))
                self.assertEqual(failed.exception.code, 1)
                self.assert_absent((child_stdout, child_stderr), *private)
                self.assertFalse(child_stdout.getvalue(), 'An incomplete run produced a success receipt')
                case = aggregator.Live('test_T14_regression_and_cleanup')
                case.meter = WireMeter('T14')
                child_result = SimpleNamespace(returncode=failed.exception.code, stdout=child_stdout.getvalue().encode(),
                                               stderr=child_stderr.getvalue().encode())
                with (patch.object(subprocess, 'CREATE_NO_WINDOW', 0, create=True),
                      patch.object(aggregator.subprocess, 'run', return_value=child_result)):
                    self.assertEqual(case.local_check(['dummy-fixture'], {}, 1, stage1=True), 1)
                self.assert_absent(sinks, *private)
                observations = [row for row in rows(sinks[0]) if row['kind'] == 't14_http_partial']
                self.assertEqual(observations[0]['observed_sizes_B'], [8001, 8000, 8100])
                self.assertTrue(all(row['completion'] == row['missing_observations'] == 'unverified'
                                    for row in observations))
                self.assertFalse(any(row['kind'] == 't14_http' for row in rows(sinks[0])))
                flags = [row for row in rows(sinks[0]) if row['kind'] == 't14_http_oversize']
                self.assertEqual([(row['kind'], row['correlation'], row['wire_B']) for row in flags],
                                 [('t14_http_oversize', 'unverified', 8001),
                                  ('t14_http_oversize', 'unverified', 8100)])
                self.assertEqual(sinks[1].getvalue().count('FLAG:'), 2)

    def test_boundary_bad_status_line_is_redacted_by_plain_runner(self):
        def fixture(case):
            boundary.exchange(0, boundary.INIT)

        with (memory_sinks() as sinks, patch.object(boundary.http.client, 'HTTPConnection') as connect):
            connect.return_value.getresponse.side_effect = boundary.http.client.BadStatusLine(str(RPC_FIXTURE))
            case = type('Fixture', (unittest.TestCase,), {'runTest': fixture})()
            result = unittest.TextTestRunner(stream=sinks[2]).run(unittest.TestSuite([case]))
            self.assertEqual(len(result.failures), 1)
            self.assertIn('Boundary HTTP status or headers unverified', sinks[2].getvalue())
            self.assert_absent(sinks, RPC_FIXTURE)

    def test_boundary_exact_oversize_only_correlates_valid_matching_reply(self):
        for defect in ('unmatched', 'malformed', None):
            with (self.subTest(defect=defect), memory_sinks() as sinks,
                  patch.object(boundary.http.client, 'HTTPConnection') as connect):
                client = MCP.__new__(MCP)
                client.test, client.port, client.seq, client.session = self, 0, RPC_FIXTURE, None
                client.sizes, client.evidence, client._request_labels = [], [], 0
                data = (str(RPC_FIXTURE).encode() + b' !' if defect == 'malformed' else
                        rpc_line(RPC_FIXTURE if defect else RPC_FIXTURE + 1)).ljust(8137)
                connect.return_value.getresponse.return_value = SimpleNamespace(
                    status=200, length=0, read=io.BytesIO(data).read, getheader=lambda _: None)
                outcome = self.assertRaises(AssertionError) if defect else nullcontext()
                with outcome:
                    client.rpc_with_correlation('tools/list', {})
                self.assertEqual(client.sizes, [len(data)])
                for kind, fields in client.evidence:
                    boundary.publish_boundary_row(kind, fields)
                if not defect:
                    self.assertEqual(rows(sinks[0])[1]['kind'], 'boundary_http')
                row = rows(sinks[0])[0]
                self.assertEqual(len(rows(sinks[0])), 1 if defect else 2)
                self.assertEqual((row['kind'], row['http_body_B'], row['correlation']),
                                 ('boundary_http_oversize', 8137,
                                  'unverified' if defect else 'boundary-http-request-01'))
                self.assert_absent(sinks, RPC_FIXTURE, RPC_FIXTURE + 1)

    def test_stdio_counts_exact_oversize_before_frame_or_image_validation(self):
        for defect in ('unmatched', 'malformed', 'invalid-image', 'cache-reference'):
            with self.subTest(defect=defect), memory_sinks() as sinks:
                client = transport('T10')
                ident, = client.send_many([tool('desktop_observe')])
                data = {
                    'unmatched': rpc_line(ident + 1),
                    'malformed': str(ident).encode() + b' !',
                    'cache-reference': rpc_line(ident, payload={'uri': 'screenshot://by-ref/fixture'}),
                    'invalid-image': rpc_line(ident, payload={'content': [
                        {'type': 'image', 'mimeType': 'image/png', 'data': '!!'}]}),
                }[defect].ljust(8249)
                client.replies.put((data, 1.0))
                with self.assertRaises(AuditFailure):
                    client.receive([ident])
                self.assertEqual(client.meter.received, len(data))
                row, = rows(sinks[0])
                self.assertEqual((row['kind'], row['wire_B'], row['correlation']),
                                 ('stdio_oversize', 8249, 'inert-T10-stdio-request-01'
                                  if defect == 'invalid-image' else 'unverified'))
                self.assert_absent(sinks, ident, ident + 1)

    def test_t14_http_carries_only_labels_for_matched_replies(self):
        for defect in ('unmatched', 'malformed', None):
            with (self.subTest(defect=defect), memory_sinks() as sinks,
                  patch.object(boundary.http.client, 'HTTPConnection') as connect):
                client = Client()
                client.sequence = RPC_FIXTURE
                response = connect.return_value.getresponse.return_value.__enter__.return_value
                response.status = 200
                response.headers.get_content_type.return_value = 'application/json'
                response.read.return_value = (str(RPC_FIXTURE).encode() + b' !' if defect == 'malformed' else
                                              rpc_line(RPC_FIXTURE if defect else RPC_FIXTURE + 1)).ljust(8001)
                with self.assertRaises(RuntimeError) if defect else nullcontext():
                    client.request('tools/list', {})
                WireMeter('T14').stage1(json.dumps([client.response_observations, *([[]] * 6)]), passed=False)
                observed = rows(sinks[0])
                expected = 'unverified' if defect else 'T14 T1 request=1'
                self.assertEqual(observed[0]['correlations'], [expected])
                self.assertEqual((observed[1]['wire_B'], observed[1]['correlation']), (8001, expected))
                self.assert_absent(sinks, RPC_FIXTURE, RPC_FIXTURE + 1)

    def test_event_channel_failure_keeps_verified_nonzero_other_count(self):
        def query(args, **kwargs):
            if kwargs['input'] is None:
                return SimpleNamespace(stdout=json.dumps({'System': EVENT_FIXTURE, 'Application': EVENT_FIXTURE + 1}))
            self.assertTrue('catch{$r[$log]=$null;}' in args[-1], 'Query must isolate channel failures')
            return SimpleNamespace(stdout='{"System":3,"Application":null}', stderr=str(EVENT_FIXTURE + 1))

        with (memory_sinks() as sinks, patch.object(subprocess, 'CREATE_NO_WINDOW', 0, create=True),
              patch.object(receipts.subprocess, 'run', side_effect=query),
              self.assertRaisesRegex(AuditFailure, 'Event window query unverified')):
            try:
                with receipts.event_window('fixture-window'):
                    pass
            finally:
                end = rows(sinks[0])[-1]
                self.assertEqual((end['system_event26'], end['application_event26']), (3, 'unverified'))
                self.assert_absent(sinks, EVENT_FIXTURE, EVENT_FIXTURE + 1)

    def test_t14_prerequisite_failure_prevents_legacy_start(self):
        for defect in ('remaining-directory', 'missing-cache-check', 'leftover-cache-home'):
            with self.subTest(defect=defect), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                case = aggregator.Live('test_T14_regression_and_cleanup')
                case.directory = root / 'current'
                case.directory.mkdir()
                prior = {root / f'case-{n}' for n in range(6)}
                checked = set(prior)
                first = min(prior)
                if defect == 'remaining-directory':
                    first.mkdir()
                elif defect == 'missing-cache-check':
                    checked.remove(first)
                else:
                    (case.directory / 'rustpilot-desktop-fixture').mkdir()
                with (patch.object(aggregator.Live, 'passed', {f'T{i}' for i in range(8, 14)}),
                      patch.object(aggregator.Live, 'directories', prior | {case.directory}),
                      patch.object(aggregator.Live, 'cache_checked', checked),
                      patch.object(case, 'local_check') as local_check,
                      patch.object(aggregator, 'owned_job') as start,
                      self.assertRaises(AuditFailure)):
                    if defect == 'leftover-cache-home':
                        with self.assertRaisesRegex(AuditFailure, 'desktop cache home remained'):
                            case.check_stage2_cache()
                    case.test_T14_regression_and_cleanup()
                local_check.assert_not_called()
                start.assert_not_called()

    def test_t14_samples_after_job_exit_and_keeps_original_failure(self):
        for unavailable in (False, True):
            with self.subTest(unavailable=unavailable), memory_sinks() as sinks:
                case = aggregator.Live('test_T14_regression_and_cleanup')
                job_closed = False
                original = subprocess.TimeoutExpired(['dummy-fixture'], 1)

                @contextmanager
                def job(*args, **kwargs):
                    nonlocal job_closed
                    try:
                        yield SimpleNamespace(wait=lambda timeout: 0, pid=123)
                    finally:
                        job_closed = True

                def sample(_):
                    self.assertTrue(job_closed, 'Listener sampled before owned job closed')
                    if unavailable:
                        raise subprocess.TimeoutExpired(['dummy-sample'], 1)
                    return []

                with (patch.object(aggregator.Live, 'passed', {f'T{i}' for i in range(8, 14)}),
                      patch.object(case, 'verify_t14_prerequisites'), patch.object(case, 'assert_lab_loopback'),
                      patch.object(case, 'subtests_environment', return_value=nullcontext({})),
                      patch.object(case, 'local_check', side_effect=[0, original]),
                      patch.object(aggregator, 'owned_job', side_effect=job),
                      patch('stage2_legacy_owner.LegacyOwner') as owner,
                      patch('stage2_receipts.tcp_rows', return_value=[]),
                      patch.object(aggregator, 'listeners', side_effect=sample),
                      self.assertRaises(subprocess.TimeoutExpired) as failure):
                    owner.return_value.verify.return_value = 456
                    case.test_T14_regression_and_cleanup()
                self.assertIs(failure.exception, original)
                row, = rows(sinks[0])
                self.assertEqual((row['phase'], row['listener_count'], row['listener_addresses']),
                                 ('after-stop', 'unverified', 'unverified') if unavailable else ('after-stop', 0, []))

    def test_t14_sse_counts_unmatched_event_without_label_before_matched_event(self):
        with memory_sinks() as sinks, patch.object(boundary.http.client, 'HTTPConnection') as connect:
            client = Client()
            client.sequence = RPC_FIXTURE
            response = connect.return_value.getresponse.return_value.__enter__.return_value
            response.status = 200
            response.headers.get_content_type.return_value = 'text/event-stream'
            unmatched = b'data: ' + rpc_line(RPC_FIXTURE).rstrip().ljust(8000) + b'\r\n'
            matched = b'data: ' + rpc_line(RPC_FIXTURE + 1)
            response.__iter__.return_value = [unmatched, b'\r\n', matched, b'\r\n']
            self.assertEqual(client.request('tools/list', {}), {})
            WireMeter('T14').stage1(json.dumps([client.response_observations, *([[]] * 6)]), passed=False)
            measured, flag, *_ = rows(sinks[0])
            self.assertEqual(measured['observed_sizes_B'], [len(unmatched) + 2, len(matched) + 2])
            self.assertEqual(measured['correlations'], ['unverified', 'T14 T1 request=1'])
            self.assertEqual((flag['correlation'], flag['wire_B']), ('unverified', len(unmatched) + 2))
            self.assert_absent(sinks, RPC_FIXTURE, RPC_FIXTURE + 1)

    def test_t14_flushed_http_observation_survives_actual_child_timeout(self):
        with memory_sinks() as sinks, tempfile.TemporaryDirectory() as folder:
            receipt = Path(folder) / 'receipt.jsonl'
            case = aggregator.Live('test_T14_regression_and_cleanup')
            case.meter = WireMeter('T14')
            with self.assertRaisesRegex(AuditFailure, 'Stage 1 regression timed out') as failure:
                case.local_check([sys.executable, '-B', '-c', _T14_BLOCKED_CHILD],
                                 dict(os.environ, RUSTPILOT_GATE_RECEIPT=str(receipt)), 4, stage1_stream=True)
            self.assertTrue(failure.exception.__suppress_context__)
            parent = rows(sinks[0])
            self.assertFalse(any(row['kind'] in ('t14_http', 't14_http_observation', 't14_http_oversize')
                                 for row in parent))
            self.assertEqual(parent[0]['validated_observation_count'], 2)
            ledger = io.StringIO(receipt.read_text(encoding='utf-8'))
            self.assert_absent((ledger, *sinks), RPC_FIXTURE, RPC_FIXTURE + 1, RPC_FIXTURE + 2,
                               'private child diagnostic', 'raw child diagnostic')
            flag, = [row for row in rows(ledger) if row['kind'] == 't14_http_oversize']
            self.assertEqual((flag['wire_B'], flag['correlation']), (8001, 'T14 T1 request=1'))
            self.assertEqual(sinks[1].getvalue().count('FLAG:'), 1)

    def test_t14_disk_observations_survive_outer_watchdog_termination(self):
        leader = '''import os, sys
sys.path.insert(0, 'tests')
from test_stage2_aggregator import Live, WireMeter
case = Live('test_T14_regression_and_cleanup')
case.meter = WireMeter('T14')
case.local_check([sys.executable, '-B', '-c', sys.argv[1]], os.environ.copy(), 20, stage1_stream=True)
'''

        @contextmanager
        def phase_job(command, env):
            options = dict(env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if sys.platform == 'win32':
                with owned_job(command, **options) as process:
                    yield process
            else:
                with subprocess.Popen(command, start_new_session=True, **options) as process:
                    try:
                        yield process
                    finally:
                        os.killpg(process.pid, signal.SIGKILL)

        with tempfile.TemporaryDirectory() as folder:
            receipt = Path(folder) / 'receipt.jsonl'
            env = dict(os.environ, RUSTPILOT_GATE_RECEIPT=str(receipt))
            with (self.assertRaisesRegex(TimeoutError, 'injected outer watchdog'),
                  phase_job([sys.executable, '-B', '-c', leader, _T14_BLOCKED_CHILD], env) as phase):
                deadline = time.monotonic() + 5
                before_stop = ''
                while phase.poll() is None and time.monotonic() < deadline:
                    if receipt.exists():
                        text = receipt.read_text(encoding='utf-8')
                        if '"kind":"t14_http_observation"' in text and text.endswith('\n'):
                            before_stop = text
                            break
                    time.sleep(0.01)
                self.assertIsNone(phase.poll(), 'Phase returned before the watchdog injection')
                self.assertTrue(before_stop, 'Observations were not durable before the parent returned')
                raise TimeoutError('injected outer watchdog')
            phase.wait(timeout=5)
            after_stop = receipt.read_text(encoding='utf-8')
            self.assertTrue(after_stop == before_stop, 'Watchdog changed already persisted observations')
            durable = rows(io.StringIO(after_stop))
            self.assertEqual([(row['kind'], row['wire_B'], row['correlation']) for row in durable
                              if row['kind'].startswith('t14_')],
                             [('t14_http_oversize', 8001, 'T14 T1 request=1'),
                              ('t14_http_observation', 8000, 'T14 T1 request=2')])
            self.assert_absent((io.StringIO(after_stop),), RPC_FIXTURE, RPC_FIXTURE + 1, RPC_FIXTURE + 2,
                               'private child diagnostic', 'raw child diagnostic')

    def test_t14_stream_rejects_duplicate_or_forged_completion_without_duplicate_flags(self):
        counts = [2, 2, 2, 2, 1, 3, 0]
        frames = [[case, label, [8001 if (case, label) == (1, 1) else 8000, label]]
                  for case, count in enumerate(counts, 1) for label in range(1, count + 1)]
        for mode in ('duplicate', 'early-completion', 'trailing-fragment', 'timeout', 'complete'):
            with self.subTest(mode=mode), memory_sinks() as sinks:
                raw = {
                    'duplicate': [frames[0], *frames, 'complete'],
                    'early-completion': [frames[0], 'complete'],
                    'trailing-fragment': [*frames, 'complete'],
                    'timeout': [*frames, 'complete'],
                    'complete': [*frames, 'complete'],
                }[mode]
                wire = ''.join(json.dumps(frame) + '\n' for frame in raw).encode()
                if mode == 'trailing-fragment':
                    wire += str(RPC_FIXTURE).encode()
                exited = mode != 'timeout'
                error = (self.assertRaisesRegex(AuditFailure, 'Stage 1 completion unverified')
                         if mode not in ('timeout', 'complete') else nullcontext())
                with error:
                    WireMeter('T14').stage1_stream(wire, exited_successfully=exited)
                observed = rows(sinks[0])
                self.assertEqual(sum(row['kind'] == 't14_http' for row in observed), 7 if mode == 'complete' else 0)
                self.assertEqual(sum(row['kind'] == 't14_http_oversize' for row in observed), 1)
                self.assert_absent(sinks, RPC_FIXTURE)

    def test_t14_sse_eof_retains_exact_incomplete_event_bytes_without_correlation(self):
        for ending in (b'\r\n', b''):
            with (self.subTest(ending=ending), memory_sinks() as sinks,
                  patch.object(boundary.http.client, 'HTTPConnection') as connect):
                client = Client()
                response = connect.return_value.getresponse.return_value.__enter__.return_value
                response.status = 200
                response.headers.get_content_type.return_value = 'text/event-stream'
                line = b'data: ' + str(RPC_FIXTURE).encode().ljust(8101) + ending
                response.__iter__.return_value = [line]
                with self.assertRaisesRegex(RuntimeError, 'Missing MCP response event'):
                    client.request('tools/list', {})
                WireMeter('T14').stage1(json.dumps([client.response_observations, *([[]] * 6)]), passed=False)
                measured, flag, *_ = rows(sinks[0])
                self.assertEqual((measured['observed_sizes_B'], measured['response_boundaries']),
                                 ([len(line)], ['unverified']))
                self.assertEqual((flag['correlation'], flag['wire_B'], flag['response_boundary']),
                                 ('unverified', len(line), 'unverified'))
                self.assert_absent(sinks, RPC_FIXTURE)

    def test_listener_sample_distinguishes_verified_zero_from_unknown_tcp_state(self):
        header = b'\r\nActive Connections\r\n\r\n  Proto  Local Address  Foreign Address  State  PID\r\n'
        for label, payload, expected in (
            ('empty', header, []),
            ('known nonlistener', header + b' TCP 127.0.0.1:23847 127.0.0.1:12345 ESTABLISHED 1\r\n', []),
            ('known listener', header + b' TCP [::1]:23847 [::]:0 LISTENING 1\r\n', ['[::1]:23847']),
            ('localized state', header + b' TCP 127.0.0.1:23847 0.0.0.0:0 ECOUTE 1\r\n', None),
            ('missing state', header + b' TCP 127.0.0.1:23847 0.0.0.0:0 1\r\n', None),
            ('localized header', header.replace(b'Active Connections', b'Connexions actives'), None),
            ('missing table', b'', None),
        ):
            with (self.subTest(case=label), patch.object(subprocess, 'CREATE_NO_WINDOW', 0, create=True),
                  patch.object(receipts.subprocess, 'run', return_value=SimpleNamespace(stdout=payload))):
                if expected is None:
                    with self.assertRaisesRegex(AuditFailure, 'TCP listener sample unverified'):
                        receipts.listeners({'23847'})
                else:
                    self.assertEqual(receipts.listeners({'23847'}), expected)

    def test_gate_teardown_never_records_unknown_listener_sample_as_clean(self):
        header = b'Active Connections\n Proto Local Address Foreign Address State PID\n'
        unknown = header + b' TCP 127.0.0.1:23847 0.0.0.0:0 ECOUTE 1\n'
        for output in (unknown, header):
            with (self.subTest(verified=output == header), memory_sinks() as sinks,
                  patch.object(gate.sys, 'platform', 'win32'),
                  patch.object(gate.sys, 'argv', ['fixture', '--live']),
                  patch.object(gate, 'processes', return_value=set()), patch.object(gate, 'phase') as phase,
                  patch.object(gate, 'observed_revision', return_value=('a' * 40, 'modified')),
                  patch.object(gate, 'clipboard_format_count', return_value=0),
                  patch.object(gate, 'event_window', return_value=nullcontext()),
                  patch.object(subprocess, 'CREATE_NO_WINDOW', 0, create=True),
                  patch.object(receipts.subprocess, 'run', side_effect=[SimpleNamespace(stdout=header),
                                                                       SimpleNamespace(stdout=output)])):
                def fixture_phase(name, count, env, deadline, ownership, **mode):
                    # Isolate listener parsing; phase ownership is an independent gate.
                    ownership[name] = {'owned_alive': 0, 'owned_windows': 0, 'forced_cleanup': False}

                phase.side_effect = fixture_phase
                outcome = (self.assertRaisesRegex(AuditFailure, 'Live gate teardown unverified')
                           if output == unknown else nullcontext())
                with outcome:
                    gate.main()
                start, *_, teardown = rows(sinks[0])
                self.assertEqual((start['kind'], start['revision'], start['tracked_tree']),
                                 ('gate_start', 'a' * 40, 'modified'))
                self.assertEqual(teardown['kind'], 'teardown')
                self.assertEqual((teardown['listener_count'], teardown['listener_addresses']),
                                 ('unverified', 'unverified') if output == unknown else (0, []))
                self.assertEqual(phase.call_count, 3)

    @staticmethod
    def truncated_http(data, *, status=200, media='application/json', chunked=False):
        headers = f'HTTP/1.1 {status} Fixture\r\nContent-Type: {media}\r\n'.encode()
        if chunked:
            # One complete chunk and a truncated second one. Neither the
            # transfer framing nor an unreceived byte belongs in the count.
            prefix, tail = data[:17], data[17:]
            wire = (headers + b'Transfer-Encoding: chunked\r\n\r\n' +
                    f'{len(prefix):x}\r\n'.encode() + prefix + b'\r\n' + f'{len(tail) + 1:x}\r\n'.encode() + tail)
        else:
            wire = headers + f'Content-Length: {len(data) + 1}\r\n\r\n'.encode() + data
        response = boundary.http.client.HTTPResponse(SimpleNamespace(makefile=lambda *args: io.BytesIO(wire)))
        response.begin()
        return response

    def test_t14_http_incomplete_read_retains_exact_bytes_without_disclosing_body(self):
        for path, size in (('json', 8000), ('json', 8001), ('notification', 8099), ('status', 8210),
                           ('chunked-json', 8220), ('chunked-sse', 8230)):
            with (self.subTest(path=path, size=size), memory_sinks() as sinks,
                  patch.object(boundary.http.client, 'HTTPConnection') as connect):
                client = Client()
                client.sequence = RPC_FIXTURE
                prefix = rpc_line(RPC_FIXTURE + 1).rstrip()
                sse = path == 'chunked-sse'
                if sse:
                    prefix = b'event: message\r\ndata: ' + prefix
                response = self.truncated_http(prefix.ljust(size), status=403 if path == 'status' else 200,
                                               chunked=path.startswith('chunked'),
                                               media='text/event-stream' if sse else 'application/json')
                connect.return_value.getresponse.return_value = response
                with self.assertRaisesRegex(RuntimeError, '^Stage 1 HTTP response unverified$') as failed:
                    client.request('tools/list', {}, notification=path == 'notification')
                sinks[2].write(''.join(traceback.format_exception(failed.exception)))
                self.assertEqual(client.matched_responses, 0)
                self.assertEqual(client.response_observations, [[size, None, False]])
                WireMeter('T14').stage1(json.dumps([client.response_observations, *([[]] * 6)]), passed=False)
                observed = rows(sinks[0])
                self.assertFalse(any(row['kind'] == 't14_http' for row in observed))
                flags = [row for row in observed if row['kind'] == 't14_http_oversize']
                self.assertEqual([(row['wire_B'], row['correlation'], row['response_boundary']) for row in flags],
                                 [(size, 'unverified', 'unverified')] if size > 8000 else [])
                self.assert_absent(sinks, RPC_FIXTURE + 1)

    def test_boundary_incomplete_read_never_reports_a_complete_matched_body(self):
        for chunked, size in ((False, 8000), (False, 8001), (True, 8321)):
            with (self.subTest(chunked=chunked, size=size), memory_sinks() as sinks,
                  patch.object(boundary.http.client, 'HTTPConnection') as connect):
                data = rpc_line(RPC_FIXTURE).ljust(size)
                connect.return_value.getresponse.return_value = self.truncated_http(data, chunked=chunked)
                evidence, sizes, metrics = [], [], {}
                with self.assertRaisesRegex(AuditFailure, '^Boundary HTTP body framing unverified$') as failed:
                    boundary.exchange(0, boundary.request('tools/list', {}, RPC_FIXTURE), evidence=evidence,
                                      sizes=sizes, metrics=metrics, correlation='boundary-http-request-01')
                sinks[2].write(''.join(traceback.format_exception(failed.exception)))
                self.assertEqual(sizes, [])
                self.assertEqual(metrics, {})
                (kind, fields), = evidence
                boundary.publish_boundary_row(kind, fields)
                self.assertEqual(rows(sinks[0]), [dict(kind='boundary_http_oversize' if size > 8000 else
                                                     'boundary_http_partial', correlation='unverified',
                                                     transport='loopback-http', http_body_B=size,
                                                     response_boundary='unverified')])
                self.assertEqual(sinks[1].getvalue().count('FLAG:'), int(size > 8000))
                self.assert_absent(sinks, RPC_FIXTURE)
