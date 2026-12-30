"""T14 receipts from synthetic Stage 1 HTTP responses, without a listener."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import subprocess
import unittest
from unittest.mock import MagicMock, patch

import test_stage2_aggregator as audit
from scripts.mcp_probe import Client
from stage2_live_support import AuditFailure, WireMeter, run_stage1


def synthetic_suite(*, skip=False):
    def exercise(case):
        i = int(case._testMethodName[6])
        if skip and i == 5:
            case.skipTest('fixture')
        case.client = Client()
        for seq in range(1, (3, 2, 2, 2, 1, 3, 0)[i - 1] + 1):
            response = MagicMock(status=200)
            raw = json.dumps({'jsonrpc': '2.0', 'id': seq, 'result': 'private-ø'}, ensure_ascii=False).encode()
            if i == 6 and seq == 3:
                # No individual line exceeds the limit. Exclude the preceding
                # event; include framing and the terminating CRLF of this one.
                response.headers.get_content_type.return_value = 'text/event-stream'
                lines = [b'event: message\r\n', b'data: ' + raw[:-1] + b' ' * 4000 + b'\r\n',
                         b'data: ' + b' ' * 4000 + b'}\r\n', b'\r\n']
                response.__iter__.return_value = [b'data: {"id":99}\n', b'\n', *lines]
                expected = sum(map(len, lines))
            else:
                response.headers.get_content_type.return_value = 'application/json'
                expected = (8000, 8001, 12000)[seq - 1] if i == 1 else 80
                response.read.return_value = raw.ljust(expected)
            with patch('scripts.mcp_probe.http.client.HTTPConnection') as connection:
                connection.return_value.getresponse.return_value.__enter__.return_value = response
                case.client.request('tools/list', {})
            case.assertEqual(case.client.response_sizes[-1], expected)
        case.client._count(b'local-only' * 1500)
        print('private nested output' * 500)

    fixture = type('Synthetic', (unittest.TestCase,), {f'test_T{i}_fake': exercise for i in range(1, 8)})
    return unittest.defaultTestLoader.loadTestsFromTestCase(fixture)


class NestedMeter(unittest.TestCase):
    def test_only_numeric_receipt_propagates_and_large_responses_only_flag(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            run_stage1(synthetic_suite())
        result = subprocess.CompletedProcess([], 0, out.getvalue().encode(), err.getvalue().encode())
        parent = audit.Live('test_T14_regression_and_cleanup')
        parent.meter = WireMeter('T14')
        evidence = io.StringIO()
        with patch.object(subprocess, 'run', return_value=result), redirect_stdout(evidence):
            self.assertEqual(parent.local_check([], {}, 1, stage1=True), 0)
        report = evidence.getvalue()
        self.assertEqual(report.count('FLAG:'), 3)
        self.assertIn('T14 T1 responses=3 over_8000=2', report)
        self.assertIn('T14 T1 response=1 wire_B=8000\n', report)
        self.assertIn('T14 T1 response=2 wire_B=8001 FLAG:', report)
        self.assertIn('T14 T2 responses=2 over_8000=0', report)
        self.assertIn('T14 T6 responses=3 over_8000=1', report)
        self.assertIn('T14 T7 responses=0 over_8000=0', report)
        self.assertNotIn('private', report)
        self.assertNotIn('local-only', report)

    def test_missing_malformed_and_skipped_evidence_cannot_pass(self):
        meter = WireMeter('T14')
        rows = [[n, [80] * n] for n in (2, 2, 2, 2, 1, 3, 0)]
        for raw in (b'', b'not JSON', b'[]', json.dumps(rows[:-1]),
                    json.dumps([[2, [80]], *rows[1:]]), json.dumps([[2, [80, True]], *rows[1:]]),
                    json.dumps([[1, [80]], *rows[1:]])):
            with self.assertRaises(AuditFailure):
                meter.stage1(raw)
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            run_stage1(synthetic_suite(skip=True))
        self.assertEqual(out.getvalue(), '')
