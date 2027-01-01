"""Offline tests of retained Job identity and T14 socket/receipt binding."""
from contextlib import nullcontext
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import stage2_legacy_owner as proof
from stage2_live_support import AuditFailure
from stage2_owned_job import JobAudit, owned_job
import test_stage1_desktop_touch as stage1


ROOT = Path(__file__).resolve().parents[1]
LISTEN = ('127.0.0.1:23847', '0.0.0.0:0', 'LISTENING', 40501)
ACTIVE = ('127.0.0.1:23847', '127.0.0.1:49152', 'ESTABLISHED', 40501)


class LegacyTests(unittest.TestCase):
    def test_exact_retained_chain_and_handle_replacement(self):
        node = str(ROOT / 'synthetic' / 'node.exe')
        ps = str(ROOT / 'synthetic' / 'powershell.exe')
        handles = {40501: 50, 40502: 60, 40503: 70, 40504: 80}
        job = SimpleNamespace(handles=handles, owns_live=lambda pid: pid in handles)
        identity = {}
        with patch.object(proof.shutil, 'which', return_value=node):
            owner = proof.LegacyOwner(job, 40504, ROOT, ps, {}, identity=identity.__getitem__)
        identity.update({
            50: (40502, owner.node, (node, owner.runtime, '--http', '--port', '23847')),
            60: (40503, owner.node, (node, owner.launcher, '--http', '--port', '23847')),
            70: (40504, owner.powershell, (ps, '-NoProfile', '-NonInteractive', '-File',
                                           owner.runner, '-Action', 'Worker', '-Stage1LabOnly')),
        })
        self.assertEqual(owner.verify([LISTEN]), 40501)
        self.assertEqual(owner.verify([LISTEN]), 40501)
        original = identity[50]
        for wrong in ((40502, owner.node, (node, owner.launcher, '--http', '--port', '23847')),
                      (49999, *original[1:]), (40502, owner.powershell, original[2])):
            identity[50] = wrong
            with self.assertRaises(AuditFailure):
                owner.verify([LISTEN])
        identity[51] = original
        handles[40501] = 51
        with self.assertRaises(AuditFailure):
            owner.verify([LISTEN])

    def test_socket_requires_exclusive_bind_and_matching_established_owner(self):
        proof.verify_connection([LISTEN, ACTIVE], 40501, 49152)
        for rows in ([LISTEN], [LISTEN, (*ACTIVE[:-1], 40502)],
                     [LISTEN, ('[::]:23847', '[::]:0', 'LISTENING', 40502), ACTIVE]):
            with self.assertRaises(AuditFailure):
                proof.verify_connection(rows, 40501, 49152)

    def test_receipt_requires_checked_connection_and_matching_response(self):
        for broken in (None, 'connection', 'rebind', 'wire-id'):
            with self.subTest(broken=broken):
                client = stage1.Client()
                client.receipt_case = 'T14 T3'
                conn = Mock()
                conn.sock.getsockname.return_value = ('127.0.0.1', 49152)
                conn.sock.getpeername.return_value = ('127.0.0.1', 23847)
                response = Mock(status=200)
                response.headers.get_content_type.return_value = 'application/json'
                response.read.return_value = json.dumps({'jsonrpc': '2.0', 'id': 2 if broken == 'wire-id' else 1,
                                                         'result': {}}).encode()
                conn.getresponse.return_value = nullcontext(response)
                checked = Mock(side_effect=[[LISTEN] if broken == 'connection' else [LISTEN, ACTIVE],
                                            [(*LISTEN[:-1], 40502)] if broken == 'rebind' else [LISTEN]])
                conn.request.side_effect = lambda *args: self.assertEqual(checked.call_count, 1)
                with (patch.object(stage1, 't14_listener_pid', 40501),
                      patch('http.client.HTTPConnection', return_value=conn),
                      patch('stage2_receipts.tcp_rows', checked), patch('stage2_receipts.record') as record,
                      patch.dict('os.environ', {'RUSTPILOT_GATE_RECEIPT': 'memory-only'})):
                    with (self.assertRaises((AuditFailure, RuntimeError)) if broken else nullcontext()):
                        _, label = client.request_with_correlation(
                            'tools/call', {'name': 'terminal', 'arguments': {'input': 'private-marker'}})
                        client.assert_observed('owned-terminal-uia-pattern-verified', label)
                self.assertEqual(conn.request.call_count, int(broken != 'connection'))
                rows = [call.kwargs for call in record.call_args_list if call.args == ('backend_listener_route',)]
                outcomes = [call.kwargs for call in record.call_args_list if call.args == ('t14_owned_terminal_outcome',)]
                self.assertEqual(len(rows), int(broken is None))
                self.assertEqual(len(outcomes), len(rows))
                if rows:
                    self.assertEqual(outcomes[0]['correlation'], rows[0]['correlation'])
                    self.assertEqual(rows[0]['correlation'], 'T14 T3 request=1')
                    self.assertEqual(rows[0]['listener_internal_dispatch'], 'unverified')
                    self.assertNotIn('40501', repr(rows))
                    self.assertNotIn('private-marker', repr(rows))

    def test_t14_session_exchange_receipts_cover_handshake_and_cleanup(self):
        client = stage1.Client()
        client.receipt_case = 'T14 T1'
        conn = Mock()
        initialize = Mock(status=200)
        initialize.headers.get_content_type.return_value = 'application/json'
        initialize.getheader.return_value = 'private-session-marker'
        initialize.read.return_value = json.dumps({'jsonrpc': '2.0', 'id': 1, 'result': {
            'protocolVersion': '2025-11-25', 'capabilities': {'tools': {}},
        }}).encode()
        notification = Mock(status=202)
        notification.read.return_value = b''
        conn.getresponse.side_effect = [nullcontext(r) for r in (initialize, notification, Mock(status=204))]
        with (patch.object(stage1, 't14_listener_pid', 40501),
              patch('http.client.HTTPConnection', return_value=conn),
              patch.object(proof.LegacyOwner, 'before_send') as before,
              patch.object(proof.LegacyOwner, 'after_reply') as after,
              patch('stage2_receipts.record') as record,
              patch.dict('os.environ', {'RUSTPILOT_GATE_RECEIPT': 'memory-only'})):
            client.initialize()
            client.close()
        self.assertEqual((before.call_count, after.call_count), (3, 3))
        self.assertEqual([c.args[0] for c in conn.request.call_args_list], ['POST', 'POST', 'DELETE'])
        for correlation in ('T14 T1 request=1', 'T14 T1 notifications/initialized', 'T14 T1 session-close'):
            rows = [(c.args[0], c.kwargs) for c in record.call_args_list if c.kwargs.get('correlation') == correlation]
            self.assertEqual([k for k, _ in rows].count('live_request_attempt'), 1)
            self.assertEqual([k for k, _ in rows].count('backend_listener_route'), 1)
            self.assertEqual([k for k, _ in rows].count('live_route'), 1)
            self.assertEqual([v['outcome'] for k, v in rows if k == 'backend_dispatch'],
                             ['attempt', 'sent', 'ack', 'complete'])
            self.assertNotIn('private-session-marker', repr(rows))
            self.assertNotIn('40501', repr(rows))

    @unittest.skipUnless(sys.platform == 'win32', 'requires Windows job and process metadata APIs')
    def test_kernel_queries_actual_retained_job_member(self):
        job = JobAudit()
        marker = 'synthetic-marker'
        with owned_job([sys._base_executable, '-I', '-S', '-c', 'import time; time.sleep(10)', marker],
                       lifetime_audit=job) as child:
            self.assertTrue(job.owns_live(child.pid))
            parent, image, argv = proof._identity(job.handles[child.pid])
            self.assertGreater(parent, 0)
            self.assertTrue(image.endswith('python.exe'))
            self.assertEqual(argv[-1], marker)
        self.assertFalse(job.handles)
