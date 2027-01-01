"""Offline audit tests: no process launch, socket or OS operations."""

import asyncio
from dataclasses import asdict
import json
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

from mcp import types
from mcp.server.lowlevel.server import request_ctx

from rustpilot_mcp import dispatch_audit as audit, server, store, upstream
from rustpilot_mcp.blind_gate import BlindGate


_KEY = bytes(range(32))
_PRIVATE = 'synthetic-private-marker'


class DispatchAudit(unittest.IsolatedAsyncioTestCase):
    async def test_gate_denies_without_any_backend_attempt(self):
        gate = BlindGate()
        gate.enter(_PRIVATE)
        req = types.CallToolRequest(params=types.CallToolRequestParams(
            name='desktop_observe', arguments={'hwnd': _PRIVATE, 'mode': 'image'}))
        records = []
        token = request_ctx.set(SimpleNamespace(request_id=_PRIVATE))
        try:
            with patch.object(server, 'gate', gate), patch.object(server.upstream, 'call', new_callable=AsyncMock) as call:
                with audit.capture(records.append, key=_KEY):
                    result = await server._call_tool(req)
                self.assertEqual(result.root.structuredContent['code'], 'BLIND_MODE_ACTIVE')
                call.assert_not_awaited()
        finally:
            request_ctx.reset(token)
        self.assertEqual([r.outcome for r in records], [audit.Outcome.DENIED])
        self.assertEqual(records[0].wire_label, audit.wire_label(_KEY, _PRIVATE))
        self.assertNotIn(_PRIVATE, json.dumps(asdict(records[0])))

    async def test_local_control_and_discovery_dispatch_without_payload(self):
        records = []
        gate = BlindGate()
        token = request_ctx.set(SimpleNamespace(request_id=_PRIVATE))
        try:
            with patch.object(server, 'gate', gate), audit.capture(records.append, key=_KEY):
                reply = await server._call_tool(types.CallToolRequest(params=types.CallToolRequestParams(
                    name='blind_mode_enter', arguments={'reason': _PRIVATE})))
                self.assertFalse(reply.root.isError)
                self.assertTrue(gate.active)
                listed = await server._audited_list_tools(types.ListToolsRequest())
                self.assertTrue(listed.root.tools)
        finally:
            request_ctx.reset(token)
        for index, operation in enumerate(('blind_mode_enter', 'tools/list'), 1):
            group = [r for r in records if r.exchange == index]
            self.assertEqual([r.outcome for r in group], ['attempt', 'sent', 'ack', 'complete'])
            self.assertEqual({r.operation for r in group[:-1]}, {operation})
            self.assertEqual({r.route for r in group[:-1]}, {audit.Route.CONTROL})
        self.assertNotIn(_PRIVATE, json.dumps([asdict(r) for r in records]))

    async def test_stdio_only_acks_matched_valid_response(self):
        cases = (
            ('terminal', False, {'result': {'content': [{'type': 'text', 'text': _PRIVATE}]}}, 'ack'),
            ('native_uia_observe', True, {'error': {'code': 9, 'message': _PRIVATE}}, 'ack-error'),
            ('terminal', False, {'result': {'content': [], 'isError': True}}, 'ack-error'),
            ('terminal', False, {'id': 999, 'result': {'content': []}}, 'reply-failed'),
        )
        for tool, native, body, expected in cases:
            with self.subTest(expected=expected, native=native):
                records = []
                session = upstream._StdioSession()

                async def send(frame):
                    self.assertEqual([r.outcome for r in records], ['attempt'])
                    request = json.loads(frame)
                    session.pending.extend(json.dumps({'jsonrpc': '2.0', 'id': request['id'], **body}).encode() + b'\n')

                session.proc = SimpleNamespace(stdin=SimpleNamespace(send=send))
                with audit.capture(records.append, key=_KEY), audit.exchange(_PRIVATE, 'desktop_observe'):
                    if 'error' in body or 'id' in body:
                        with self.assertRaises(upstream.UpstreamError):
                            await session.call_tool(tool, {'arg': _PRIVATE}, native=native)
                    else:
                        await session.call_tool(tool, {'arg': _PRIVATE}, native=native)
                self.assertEqual([r.outcome for r in records], ['attempt', 'sent', expected, 'complete'])
                self.assertEqual({r.dispatch for r in records}, {1, None})
                self.assertEqual({r.route for r in records}, {'none', 'native-uia-stdio' if native else 'desktop-stdio'})
                self.assertNotIn(_PRIVATE, json.dumps([asdict(r) for r in records]))
                self.assertEqual([r.monotonic_ns for r in records], sorted(r.monotonic_ns for r in records))

    async def test_send_failure_vs_pre_send_serialization_failure(self):
        session = upstream._StdioSession()
        send = AsyncMock(side_effect=OSError(_PRIVATE))
        session.proc = SimpleNamespace(stdin=SimpleNamespace(send=send))
        records = []
        with audit.capture(records.append, key=_KEY):
            with audit.exchange(41, 'desktop_terminal'), self.assertRaises(ValueError):
                await session.call_tool('terminal', {'arg': float('nan')}, native=False)
            send.assert_not_awaited()
            with audit.exchange(42, 'desktop_terminal'), self.assertRaises(OSError):
                await session.call_tool('terminal', {}, native=False)
        self.assertEqual([r.outcome for r in records], ['no-dispatch', 'attempt', 'send-failed', 'complete'])
        self.assertEqual([r.exchange for r in records], [1, 2, 2, 2])

    async def test_cancelled_read_is_not_an_ack(self):
        session = upstream._StdioSession()
        session.proc = SimpleNamespace(stdin=SimpleNamespace(send=AsyncMock()))
        records = []
        with audit.capture(records.append, key=_KEY), audit.exchange(3, 'desktop_observe'):
            with patch.object(session, 'reply', side_effect=asyncio.CancelledError), self.assertRaises(asyncio.CancelledError):
                await session.call_tool(upstream.NATIVE_TOOL, {}, native=True)
        self.assertEqual([r.outcome for r in records], ['attempt', 'sent', 'reply-failed', 'complete'])

    async def test_isolated_exchanges_and_allowlist(self):
        records = []

        async def call(wire):
            with audit.exchange(wire, _PRIVATE):
                self.assertIsNone(audit.begin(audit.Route.DESKTOP_STDIO, _PRIVATE))
                self.assertIsNone(audit.begin(audit.Route.LEGACY, 'terminal'))
                with audit.dispatch(audit.Route.DESKTOP_STDIO, 'terminal') as attempt:
                    await asyncio.sleep(0)
                    attempt.sent()
                    attempt.ack()

        with audit.capture(records.append, key=_KEY):
            await asyncio.gather(call('1'), call(1), call(1))
        for exchange, wire in enumerate(('1', 1, 1), 1):
            group = [r for r in records if r.exchange == exchange]
            self.assertEqual([r.outcome for r in group], ['attempt', 'sent', 'ack', 'complete'])
            self.assertEqual({r.wire_label for r in group}, {audit.wire_label(_KEY, wire)})
            self.assertEqual({r.ingress_tool for r in group}, {'other'})
        self.assertNotEqual(audit.wire_label(_KEY, '1'), audit.wire_label(_KEY, 1))

    def test_local_failed_dpapi_and_partial_send_input(self):
        records = []
        crypt = SimpleNamespace(CryptProtectData=Mock(return_value=False))
        user = SimpleNamespace(SendInput=Mock(side_effect=[1, 1]))
        with audit.capture(records.append, key=_KEY), audit.exchange(7, 'vault_paste_into_focused'):
            with patch.object(store, '_crypto', return_value=(crypt, None)), self.assertRaises(store._Failure):
                store._dpapi(bytearray(_PRIVATE.encode()), protect=True)
            with self.assertRaises(store._Failure):
                store._send_keys(user, (0x11, True), (0x56, True))
        self.assertEqual(crypt.CryptProtectData.call_count, 1)
        self.assertEqual(user.SendInput.call_count, 2)
        self.assertEqual([(r.operation, r.dispatch, r.outcome) for r in records if r.outcome.startswith('ack')],
                         [('protect', 1, 'ack-error'), ('send_input', 2, 'ack-error'), ('send_input', 3, 'ack')])
        self.assertNotIn(_PRIVATE, json.dumps([asdict(r) for r in records]))

    def test_capture_default_off_and_legacy_opt_in(self):
        with audit.exchange(7, 'terminal'):
            self.assertIsNone(audit.begin(audit.Route.LEGACY, 'terminal'))
        records = []
        with audit.capture(records.append, key=_KEY, legacy_lab=True), audit.exchange(7, 'terminal'):
            self.assertIsNone(audit.begin(audit.Route.DESKTOP_STDIO, 'terminal'))
            with audit.dispatch(audit.Route.LEGACY, 'terminal') as attempt:
                attempt.sent()
                attempt.ack()
        self.assertEqual({r.route for r in records}, {'legacy-lab-http-client', 'none'})
        self.assertFalse(audit.enabled())

    def test_sink_failure_does_not_abort_dispatch(self):
        sink = Mock(side_effect=OSError(_PRIVATE))
        with audit.capture(sink, key=_KEY), audit.exchange(7, 'desktop_terminal'):
            with audit.dispatch(audit.Route.DESKTOP_STDIO, 'terminal') as attempt:
                attempt.sent()
                attempt.ack()
            self.assertFalse(audit.enabled())
        self.assertEqual(sink.call_count, 1)
