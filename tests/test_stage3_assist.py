"""Exercise the private owner flow against the real MCP dispatch boundary."""

import asyncio
import unittest
from unittest.mock import AsyncMock, Mock, patch

from mcp import types

from rustpilot_mcp import server
from rustpilot_mcp.assist import Code, Context, Event, Handle, Phase
from rustpilot_mcp.blind_gate import BlindGate


class OwnerAssistTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.gate = BlindGate()
        self.context = Context(Handle(), Handle(), Handle())
        self.clock = Mock(return_value=100)
        self.decisions = {}
        self.owner_consent = Mock(side_effect=lambda *challenge: self.decisions.pop(challenge, None))
        self.dispatch = AsyncMock(side_effect=AssertionError("Unexpected desktop dispatch"))
        self.vault = Mock(side_effect=AssertionError("Unexpected vault access"))
        self.clipboard = Mock(side_effect=AssertionError("Unexpected clipboard access"))
        self.enterContext(patch.multiple(server, gate=self.gate, upstream=Mock(call=self.dispatch),
                                         _get_vault=self.vault, _clear_clipboard=self.clipboard))

    def tearDown(self):
        self.dispatch.assert_not_called()
        self.vault.assert_not_called()
        self.clipboard.assert_not_called()

    async def call(self, name, arguments=None):
        request = types.CallToolRequest(params=types.CallToolRequestParams(name=name, arguments=arguments))
        handler = server.mcp._mcp_server.request_handlers[types.CallToolRequest]
        return (await handler(request)).root

    async def begin(self, **options):
        options.setdefault("owner_consent", self.owner_consent)
        start = await self.gate.begin_owner_assist(self.context, clock=self.clock, ttl=10, **options)
        if start is not None:
            self.release_handle = start.release_handle
        return start

    async def event(self, event, confirmation=None, *, context=None):
        return await self.gate.owner_assist_event(
            event, context or self.context, release_handle=self.release_handle, confirmation=confirmation)

    async def assert_mcp_locked(self, name, arguments=None):
        result = await self.call(name, arguments)
        self.assertTrue(result.isError)
        self.assertEqual(result.structuredContent, {"ok": False, "code": "OWNER_ASSIST_ACTIVE"})
        self.assertEqual([part.text for part in result.content], ["Tools are blocked during private owner assistance."])

    async def test_owner_flow_keeps_every_mcp_tool_locked_until_explicit_local_release(self):
        fake_names = ("begin_owner_assist", "owner_assist_event", "release_owner_assist", "screenshot", "run_macro")
        for name in fake_names:
            self.assertNotIn(name, server._TOOLS)
            self.assertEqual((await self.call(name)).structuredContent["code"], "UNKNOWN_TOOL")

        state, entry, release_handle = await self.begin()
        self.assertIs(state.phase, Phase.CREDENTIAL_CONFIRMATION)
        self.assertIsNone(await self.begin())
        for name in (*server._TOOLS, *fake_names):
            with self.subTest(name=name):
                await self.assert_mcp_locked(name, {"unvalidated": "inert fixture"})
        for mode in ("text", "image", "ocr"):
            await self.assert_mcp_locked("desktop_observe", {"hwnd": "1", "mode": mode})
        for steps in ([{"tool": "screenshot", "params": {"hwnd": "1"}}], [{"tool": "sleep", "params": {"ms": 0}}]):
            await self.assert_mcp_locked("desktop_batch", {"steps": steps})
        with self.assertRaisesRegex(RuntimeError, "private owner assistance"):
            self.gate.exit(self.clipboard)
        self.assertFalse(await self.gate.release_owner_assist(
            self.context, release_handle=release_handle, private_ui_closed=True))

        self.decisions[Event.CONFIRM_ENTRY, self.context, entry] = True
        state, token = await self.event(Event.CONFIRM_ENTRY, entry)
        self.owner_consent.assert_called_once_with(Event.CONFIRM_ENTRY, self.context, entry)
        self.assertIs(state.phase, Phase.OWNER_ENTRY)
        self.assertIsNone(token)
        await self.assert_mcp_locked("vault_paste_into_focused", {"name": "fixture", "press_enter": True})
        state, final = await self.event(Event.ENTRY_COMPLETE)
        self.assertIs(state.phase, Phase.FINAL_CONFIRMATION)
        self.assertIsNotNone(final)
        self.assertIsNot(final, entry)
        await self.assert_mcp_locked("blind_mode_exit", {"clear_clipboard": False})
        self.decisions[Event.CONFIRM_CLICK, self.context, final] = True
        state, token = await self.event(Event.CONFIRM_CLICK, final)
        self.owner_consent.assert_called_with(Event.CONFIRM_CLICK, self.context, final)
        self.assertFalse(self.decisions)
        self.assertIs(state.phase, Phase.OWNER_CLICK)
        self.assertIsNone(token)
        await self.assert_mcp_locked("desktop_action", {"action": "click", "params": {"hwnd": "1"}})
        state, token = await self.event(Event.CLICK_COMPLETE)
        self.assertIs(state.phase, Phase.COMPLETE)
        self.assertIsNone(token)
        await self.assert_mcp_locked("desktop_terminal", {})
        self.assertFalse(await self.gate.release_owner_assist(
            Context(Handle(), Handle(), Handle()), release_handle=release_handle, private_ui_closed=True))
        self.assertFalse(await self.gate.release_owner_assist(self.context, private_ui_closed=True))
        self.assertFalse(await self.gate.release_owner_assist(
            self.context, release_handle=entry, private_ui_closed=True))
        self.assertFalse(await self.gate.release_owner_assist(self.context, release_handle=release_handle))
        for unverified in (False, 1):
            self.assertFalse(await self.gate.release_owner_assist(
                self.context, release_handle=release_handle, private_ui_closed=unverified))
        await self.assert_mcp_locked("desktop_observe", {"hwnd": "1", "mode": "image"})
        self.assertTrue(await self.gate.release_owner_assist(
            self.context, release_handle=release_handle, private_ui_closed=True))
        self.assertFalse(self.gate.active)
        self.assertEqual((await self.call("release_owner_assist")).structuredContent["code"], "UNKNOWN_TOOL")

    async def test_current_challenge_cannot_substitute_for_bound_owner_consent(self):
        first = await self.begin()
        stale = (Event.CONFIRM_ENTRY, self.context, first.confirmation)
        self.decisions[stale] = True
        self.assertIs((await self.event(Event.CANCEL))[0].phase, Phase.ABORTED)
        self.assertTrue(await self.gate.release_owner_assist(
            self.context, release_handle=first.release_handle, private_ui_closed=True))

        current = await self.begin()
        _, entry = await self.event(Event.CHECK)
        self.assertIs(entry, current.confirmation)
        state, pending = await self.event(Event.CONFIRM_ENTRY, entry)
        self.assertIs(state.phase, Phase.ABORTED)
        self.assertIs(state.audit[-1].code, Code.CANCELLED)
        self.assertIsNone(pending)
        self.owner_consent.assert_called_once_with(Event.CONFIRM_ENTRY, self.context, entry)
        self.assertEqual(self.decisions, {stale: True})
        await self.assert_mcp_locked("desktop_observe", {"hwnd": "1", "mode": "image"})

    async def test_owner_events_require_the_current_acquisition_even_if_context_is_reused(self):
        first = await self.begin()
        self.assertIs((await self.event(Event.CANCEL))[0].phase, Phase.ABORTED)
        self.assertTrue(await self.gate.release_owner_assist(
            self.context, release_handle=first.release_handle, private_ui_closed=True))
        current = await self.begin()
        self.decisions[Event.CONFIRM_ENTRY, self.context, current.confirmation] = True

        for release_handle in (None, first.release_handle):
            self.assertIsNone(await self.gate.owner_assist_event(
                Event.CHECK, self.context, release_handle=release_handle))
            self.assertIsNone(await self.gate.owner_assist_event(
                Event.CONFIRM_ENTRY, self.context, release_handle=release_handle,
                confirmation=current.confirmation))
        self.owner_consent.assert_not_called()
        # A fresh live snapshot may carry the same identities, but the owner
        # decision is looked up against the context recorded at acquisition.
        live = Context(self.context.session, self.context.window, self.context.flow)
        state, _ = await self.event(Event.CONFIRM_ENTRY, current.confirmation, context=live)
        self.assertIs(state.phase, Phase.OWNER_ENTRY)
        self.assertIs(self.owner_consent.call_args.args[1], self.context)
        self.assertIsNone(await self.gate.owner_assist_event(
            Event.ENTRY_COMPLETE, live, release_handle=first.release_handle))
        self.assertIs((await self.event(Event.CHECK))[0].phase, Phase.OWNER_ENTRY)

        _, final = await self.event(Event.ENTRY_COMPLETE)
        self.decisions[Event.CONFIRM_CLICK, self.context, final] = True
        self.assertIs((await self.event(Event.CONFIRM_CLICK, final))[0].phase, Phase.OWNER_CLICK)
        self.assertIsNone(await self.gate.owner_assist_event(
            Event.CLICK_COMPLETE, live, release_handle=first.release_handle))
        self.assertIs((await self.event(Event.CHECK))[0].phase, Phase.OWNER_CLICK)
        await self.assert_mcp_locked("desktop_action", {})
        self.assertIs((await self.event(Event.CLICK_COMPLETE))[0].phase, Phase.COMPLETE)
        self.assertTrue(await self.gate.release_owner_assist(
            self.context, release_handle=current.release_handle, private_ui_closed=True))

    async def test_final_confirmation_requires_a_separate_explicit_owner_decision(self):
        for decision, code in ((None, Code.CANCELLED), (1, Code.CANCELLED), (False, Code.DENIED)):
            with self.subTest(code=code, decision=decision):
                start = await self.begin()
                self.decisions[Event.CONFIRM_ENTRY, self.context, start.confirmation] = True
                entry, _ = await self.event(Event.CONFIRM_ENTRY, start.confirmation)
                self.assertIs(entry.phase, Phase.OWNER_ENTRY)
                _, final = await self.event(Event.ENTRY_COMPLETE)
                self.decisions[Event.CONFIRM_CLICK, self.context, final] = decision
                state, pending = await self.event(Event.CONFIRM_CLICK, final)
                self.assertIs(state.phase, Phase.ABORTED)
                self.assertIs(state.audit[-1].code, code)
                self.assertIsNone(pending)
                self.assertFalse(self.decisions)
                await self.assert_mcp_locked("desktop_action", {})
                self.assertTrue(await self.gate.release_owner_assist(
                    self.context, release_handle=start.release_handle, private_ui_closed=True))

    async def test_unavailable_owner_consent_aborts_and_keeps_gate_locked(self):
        unavailable = Mock(side_effect=RuntimeError("inert fixture error"))
        for consent in (None, unavailable):
            with self.subTest(adapter_present=consent is not None):
                start = await self.begin(owner_consent=consent)
                state, pending = await self.event(Event.CONFIRM_ENTRY, start.confirmation)
                self.assertIs(state.phase, Phase.ABORTED)
                self.assertIs(state.audit[-1].code, Code.CANCELLED)
                self.assertIsNone(pending)
                await self.assert_mcp_locked("blind_mode_exit", {"clear_clipboard": False})
                self.assertTrue(await self.gate.release_owner_assist(
                    self.context, release_handle=start.release_handle, private_ui_closed=True))
        unavailable.assert_called_once()

    async def test_release_owner_assist_rejects_previous_acquisition_with_same_context(self):
        first = await self.begin()
        self.assertIs((await self.event(Event.CANCEL))[0].phase, Phase.ABORTED)
        self.assertTrue(await self.gate.release_owner_assist(
            self.context, release_handle=first.release_handle, private_ui_closed=True))

        current = await self.begin()
        self.assertIs((await self.event(Event.CANCEL))[0].phase, Phase.ABORTED)
        self.assertFalse(await self.gate.release_owner_assist(
            self.context, release_handle=first.release_handle, private_ui_closed=True))
        await self.assert_mcp_locked("desktop_observe", {"hwnd": "1", "mode": "image"})
        self.assertTrue(await self.gate.release_owner_assist(
            self.context, release_handle=current.release_handle, private_ui_closed=True))
        self.assertFalse(self.gate.active)

    async def test_abort_paths_do_not_unlock_or_issue_another_confirmation(self):
        cases = ((Event.DENY, Code.DENIED), (Event.CANCEL, Code.CANCELLED),
                 (Event.FOCUS_LOST, Code.FOCUS_LOST), (Event.CONFIRM_ENTRY, Code.CONTEXT_MISMATCH),
                 (Event.CONFIRM_ENTRY, Code.TOKEN_INVALID), (Event.CONFIRM_ENTRY, Code.EXPIRED),
                 (Event.CONFIRM_ENTRY, Code.CLOCK_INVALID), (Event.CLICK_COMPLETE, Code.OUT_OF_ORDER))
        for event, code in cases:
            with self.subTest(code=code):
                self.clock.return_value = 100
                self.clock.side_effect = None
                _, entry, release_handle = await self.begin()
                context = Context(self.context.session, Handle(), self.context.flow) if code is Code.CONTEXT_MISMATCH else self.context
                if code is Code.EXPIRED:
                    self.clock.return_value = 110
                if code is Code.CLOCK_INVALID:
                    self.clock.side_effect = RuntimeError("inert fixture error")
                confirmation = entry if event is Event.CONFIRM_ENTRY else None
                if code is Code.TOKEN_INVALID:
                    confirmation = Handle()
                state, token = await self.event(event, confirmation, context=context)
                self.assertIs(state.phase, Phase.ABORTED)
                self.assertIs(state.audit[-1].code, code)
                self.assertIsNone(token)
                self.assertEqual(await self.event(Event.CONFIRM_ENTRY, entry), (state, None))
                self.owner_consent.assert_not_called()
                self.assertFalse(await self.gate.release_owner_assist(self.context, release_handle=release_handle))
                await self.assert_mcp_locked("blind_mode_exit", {"clear_clipboard": True})
                self.assertTrue(await self.gate.release_owner_assist(
                    self.context, release_handle=release_handle, private_ui_closed=True))

    async def test_assist_uses_existing_serializer_and_cannot_override_other_gate_states(self):
        self.gate.enter("existing fixture lock")
        self.assertIsNone(await self.begin())
        self.assertFalse(await self.gate.release_owner_assist(self.context, private_ui_closed=True))
        self.gate.exit(None)
        self.gate.desktop_uncertain = True
        self.assertIsNone(await self.begin())
        self.gate.desktop_uncertain = False

        waiting = asyncio.Event()

        async def begin():
            waiting.set()
            return await self.begin()

        async with asyncio.timeout(3), asyncio.TaskGroup() as tasks:
            async with self.gate.serialized():
                pending = tasks.create_task(begin())
                await waiting.wait()
                self.assertFalse(pending.done())
                self.assertFalse(self.gate.active)
        start = pending.result()
        self.assertIs(start.state.phase, Phase.CREDENTIAL_CONFIRMATION)
        self.clock.return_value = 110
        await self.assert_mcp_locked("desktop_observe", {"hwnd": "1", "mode": "image"})
        self.assertFalse(await self.gate.release_owner_assist(
            self.context, release_handle=start.release_handle, private_ui_closed=True))
        self.assertIs((await self.event(Event.CHECK))[0].audit[-1].code, Code.EXPIRED)
        self.assertTrue(await self.gate.release_owner_assist(
            self.context, release_handle=start.release_handle, private_ui_closed=True))
