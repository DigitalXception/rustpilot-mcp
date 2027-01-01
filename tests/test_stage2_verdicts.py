"""Offline regression for failed-phase receipts and bounded T12 editor reads."""
import ctypes
from contextlib import redirect_stdout
import io
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import stage2_live_support as support
import stage2_receipts as receipts
import test_stage2_aggregator as aggregator


class VerdictTests(unittest.TestCase):
    def test_aggregator_wrapper_preserves_allowlisted_site_on_nonzero(self):
        def fail(case):
            try:
                raise ValueError('private-exception-argument')
            except ValueError:
                live = aggregator.Live('test_T10_blind_gate')
                live.meter = SimpleNamespace(label='T10')
                live.mcp = SimpleNamespace(audit=SimpleNamespace(matches={}))
                live.require_no_dispatch('private-missing-correlation')

        fixture = type('Fixture', (unittest.TestCase,), {'test_T10_blind_gate': fail})
        out = io.StringIO()
        runner = unittest.TextTestRunner(stream=out, resultclass=receipts.TimedResult)
        with patch.dict('os.environ', {'RUSTPILOT_GATE_RECEIPT': 'memory-only'}), patch.object(receipts, 'record') as rec:
            result = runner.run(lambda result: fixture('test_T10_blind_gate').run(aggregator.MeteredResult(result)))
        self.assertFalse(result.wasSuccessful())
        verdict, = [call.kwargs for call in rec.call_args_list if call.args == ('case_verdict',)]
        self.assertEqual((verdict['case'], verdict['outcome']), ('test_T10_blind_gate', 'fail'))
        self.assertRegex(verdict['site'], r'^test_stage2_aggregator\.py:\d+$')
        self.assertNotIn('private-', out.getvalue() + repr(rec.call_args_list))

    def test_nested_nonzero_retains_pass_fail_and_error_without_subtest_parameters(self):
        names = ('test_T1_manifest', 'test_T2_text', 'test_T3_terminal', 'test_T4_macro', 'test_T5_helium',
                 'test_T6_payload', 'test_T7_scan')

        def body(case):
            case.client = SimpleNamespace(sequence=0, response_sizes=[])
            if case._testMethodName == names[2]:
                with case.subTest(value='private-subtest-parameter'):
                    case.fail('private-failure')
            if case._testMethodName == names[4]:
                raise RuntimeError('private-error')

        cls = type('Fixture', (unittest.TestCase,), dict.fromkeys(names, body))
        with redirect_stdout(io.StringIO()), patch.object(receipts, 'record') as rec:
            with self.assertRaises(SystemExit) as stop:
                support.run_stage1(unittest.TestSuite(cls(name) for name in names), stream=True)
        self.assertEqual(stop.exception.code, 1)
        verdicts = {call.kwargs['case']: call.kwargs['outcome'] for call in rec.call_args_list
                    if call.args == ('case_verdict',)}
        self.assertEqual(verdicts, dict(zip(names, ('pass', 'pass', 'fail', 'pass', 'error', 'pass', 'pass'))))
        self.assertNotIn('private-', repr(rec.call_args_list))

    def test_editor_exact_length_and_wipe_on_match_mismatch_and_read_failure(self):
        for value, success, matches in (('dummy', True, True), ('dummy+', True, False), ('dummy', False, False)):
            with self.subTest(success=success, matches=matches):
                buffers = []

                def read(hwnd, msg, count, buf, flags, timeout, length):
                    buffers.append(buf)
                    buf.value = value
                    ctypes.cast(length, ctypes.POINTER(ctypes.c_size_t))[0] = len(value)
                    return success

                with patch.object(support, 'user32', return_value=SimpleNamespace(SendMessageTimeoutW=read)):
                    if success:
                        self.assertIs(support.edit_matches(1, 'dummy'), matches)
                    else:
                        with self.assertRaises(support.AuditFailure):
                            support.edit_matches(1, 'dummy')
                self.assertTrue(buffers and not any(ctypes.string_at(ctypes.addressof(buffers[0]), ctypes.sizeof(buffers[0]))))

    def test_matched_ingress_summary_distinguishes_control_denial_and_actual_local_send(self):
        from rustpilot_mcp import dispatch_audit as audit
        from stage2_dispatch_capture import Capture

        for tool, category, outcome in (
            ('blind_mode_enter', 'local-control-no-audited-dispatch', 'result'),
            ('desktop_observe', 'policy-denied', 'tool-error'),
            ('vault_paste_into_focused', 'local-backend-dispatch', 'result'),
        ):
            gate = Capture()
            gate._key = key = bytes(32)
            private_id = 'private-id'
            rows = []
            with audit.capture(rows.append, key=key), audit.exchange(private_id, tool):
                if tool == 'desktop_observe':
                    audit.denied()
                elif tool == 'vault_paste_into_focused':
                    with audit.dispatch(audit.Route.INPUT, 'send_input') as attempt:
                        attempt.sent()
                        attempt.ack()
            gate._groups[audit.wire_label(key, private_id)] = rows
            with patch.object(receipts, 'record') as rec:
                gate.observe(private_id, 'T12', 'matched-request', tool, outcome)
            rec.assert_any_call('backend_exchange', case='T12', correlation='matched-request', ingress_tool=tool,
                                backend=category, wire_outcome=outcome,
                                dispatch_count=int(tool == 'vault_paste_into_focused'))
            self.assertNotIn(private_id, repr(rec.call_args_list))

    def test_event_closing_probe_does_not_replace_original_case_failure(self):
        with patch.object(receipts, 'record'), patch.object(receipts, 'event_log', side_effect=[{}, OSError()]), redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(support.AuditFailure, 'primary fixture failure'):
                with receipts.event_window('T12'):
                    raise support.AuditFailure('primary fixture failure')
