"""T10 deterministic stdio exercises with an inert child, never the live runtime."""
import base64
from contextlib import contextmanager, redirect_stdout
import io
import json
import os
import sys
import unittest

from stage2_live_support import Stdio, WireMeter, assert_no_images, tool
from test_stage2_aggregator import (REASON, assert_denied, assert_scoped_png, exercise_gate,
                                    payload, race_pair, steps_for)
from test_stage2_boundary import BoundaryFixture, NATIVE_BACKEND, ROOT, child_env
from test_stage2_payload import BACKEND


class Gate(BoundaryFixture):
    def setUp(self):
        super().setUp()
        # Record actual reads independently inside the dummy native module.
        # Only fixed synthetic HWNDs; never install this in a real release.
        self.log = self.release / 'reads'
        native = NATIVE_BACKEND.replace('if (windowTitle', '''
        appendFileSync('reads', hwnd + '\\n');
        if (windowTitle''')
        (self.release / 'dist/engine/native-engine.js').write_text(
            "import {appendFileSync} from 'node:fs';\n" + native, encoding='utf-8')
        (self.release / 'dist/index.js').write_text(BACKEND, encoding='utf-8')
        self.meter = WireMeter('T10', inert=True)

    @contextmanager
    def process(self, scenario):
        env = child_env(self.directory, self.release)
        env['PYTHONPATH'] += os.pathsep + str(ROOT / 'tests')
        # Use the same private stdio CLI and observer as live T10; reserve only
        # a fixture-selected port, never query an existing desktop listener.
        code = ('from rustpilot_mcp import upstream; import stage2_gate_driver as driver; '
                f'upstream.LEGACY_PORT={self.retired}; driver.run({scenario!r})')
        client = Stdio(None, self.meter, command=[sys.executable, '-c', code], env=env)
        try:
            client.initialize()
            yield client
        finally:
            client.close(graceful=True)
            client.expect_marks('closed')
            self.assertTrue(client.marks.empty())
            self.assertFalse(list(self.directory.glob('rustpilot-desktop-*')))

    def test_both_orders_and_disposable_png(self):
        with self.process('race') as client:
            data, steps, _, _ = exercise_gate(client, 41, clear_clipboard=False)
            self.assertEqual((data['steps_total'], data['steps_completed']), (2, 2))
            for index, (row, step) in enumerate(zip(data['results'], steps, strict=True)):
                self.assertEqual((row['step'], row['tool'], row['ok']), (index, step['tool'], True))
                self.assertEqual(row['result']['window'], {'hwnd': '41', 'title': f'dummy-read-{index + 1}'})
                self.assertEqual(row['result']['provenance'], {'engine': 'rust-uia', 'fresh': True})
            self.assertEqual(self.log.read_text().splitlines(), ['41', '41'])
            # The old alias is absent, even outside blind mode. Only an
            # explicit image observe should reach the inert capture child.
            self.error(client.request(*tool('desktop_screenshot'))['result'], 'UNKNOWN_TOOL')
            image = client.request(*tool('desktop_observe', hwnd='45', mode='image'))
            client.expect_marks('write-capture', 'matched')
            assert_scoped_png(image, 45, 'dummy')
            self.assertFalse(list(self.directory.glob('rustpilot-desktop-*')))
            state = payload(client.request(*tool('blind_mode_status')))
            self.assertFalse(state['active'])
            self.assertEqual(state['upstream_dispatch_count'], 3)
        self.assertEqual(self.log.read_text().splitlines(), ['41', '41'])

    def test_post_write_timeout_quarantines_until_clean_process_restart(self):
        with self.process('timeout') as client:
            # The second step, a queued enter, a newly issued read and another
            # enter must not dispatch after loss of the first acknowledgement.
            steps = [steps_for(n)[-1] for n in (71, 72)]
            enter = tool('blind_mode_enter', reason=REASON)
            (batch, _), (waiting, _) = race_pair(client, tool('desktop_batch', steps=steps), enter,
                                                 'acquired-batch', 'write-native')
            client.expect_marks('matched', 'timeout', 'leaving-batch-uncertain',
                                'acquired-enter', 'leaving-enter-uncertain')
            for frame in (batch, waiting, client.request(*tool('desktop_observe', hwnd='73')),
                          client.request(*enter)):
                assert_no_images(frame)
                self.error(frame['result'], 'DESKTOP_STATE_UNCERTAIN')
            state = payload(client.request(*tool('blind_mode_status')))
            self.assertFalse(state['active'])
            self.assertEqual(state['upstream_dispatch_count'], 1)
        self.assertEqual(self.log.read_text().splitlines(), ['71'])
        with self.process('restart') as client:
            state = payload(client.request(*tool('blind_mode_status')))
            self.assertFalse(state['active'])
            self.assertEqual(state['upstream_dispatch_count'], 0)
            self.assertTrue(payload(client.request(*enter))['active'])
            for call in (tool('desktop_observe', hwnd='74'), tool('desktop_screenshot'),
                         tool('desktop_observe', hwnd='74', mode='image'),
                         tool('desktop_observe', hwnd='74', mode='ocr')):
                assert_denied(client.request(*call), 'after restart')
            self.assertFalse(payload(client.request(*tool('blind_mode_exit', clear_clipboard=False)))['active'])
            observation = payload(client.request(*tool('desktop_observe', hwnd='75')))
            client.expect_marks('write-native', 'matched')
            self.assertEqual(observation['window']['hwnd'], '75')
            self.assertEqual(payload(client.request(*tool('blind_mode_status')))['upstream_dispatch_count'], 1)
        self.assertEqual(self.log.read_text().splitlines(), ['71', '75'])


class Measurements(unittest.TestCase):
    def test_png_accounting_is_independent_of_payload_and_never_prints_content(self):
        meter = WireMeter('T10', inert=True)
        evidence = io.StringIO()
        with redirect_stdout(evidence):
            for n in (3, 6001):
                encoded = base64.b64encode(b'x' * n).decode()
                frame = {'id': 1, 'result': {'content': [
                    {'type': 'image', 'mimeType': 'image/png', 'data': encoded}], 'title': 'omit-ø'}}
                raw = json.dumps(frame, ensure_ascii=False).encode() + b'\r\n'
                meter.response(raw, frame, 'desktop_observe', 0, correlation=meter.correlation())
                expected = len(raw) - len(encoded)
                self.assertIn(f'wire_B={len(raw)} non_image_B={expected} est_text_tokens={(expected - 1 + 3) // 4} '
                              f'base64_B={len(encoded)} raw_png_B={n} base64_overhead_B={len(encoded) - n}',
                              evidence.getvalue())
                self.assertNotIn(encoded, evidence.getvalue())
        self.assertNotIn('omit', evidence.getvalue())
        self.assertEqual(evidence.getvalue().count('FLAG:'), 1)
        self.assertEqual(meter.text_chars, 2 * (expected - 1))

    def test_t9_and_steady_t13_measure_each_call_not_the_warmup(self):
        output = io.StringIO()
        with redirect_stdout(output):
            for label in ('T9', 'T13'):
                meter = WireMeter(label)
                meter.response(b'{}', {}, None, 3, correlation=meter.correlation())  # initialization
                meter.response(b'{}', {}, 'first', 1, correlation=meter.correlation())
                meter.steady = True
                meter.response(b'{}', {}, 'second', .125, correlation=meter.correlation())
        self.assertEqual(output.getvalue().splitlines(), [
            'T9 first correlation=T9-stdio-request-02 wire_ms=1000.00 wire_B=2 est_text_tokens=1',
            'T9 second correlation=T9-stdio-request-03 wire_ms=125.00 wire_B=2 est_text_tokens=1',
            'T13 second correlation=T13-stdio-request-03 wire_ms=125.00 wire_B=2 est_text_tokens=1',
        ])
