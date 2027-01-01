from dataclasses import FrozenInstanceError, asdict
import json
import unittest

from rustpilot_mcp.assist import Assist, Code, Context, Event, Handle, Phase


class Clock:
    def __init__(self):
        self.now = 100
        self.calls = 0

    def __call__(self):
        self.calls += 1
        if isinstance(self.now, Exception):
            raise self.now
        return self.now


class AssistTests(unittest.TestCase):
    def setUp(self):
        self.context = Context(Handle(), Handle(), Handle())
        self.new_flow()

    def new_flow(self):
        self.clock = Clock()
        self.flow = Assist(self.context, clock=self.clock, ttl=10)

    def apply(self, event, token=None):
        return self.flow.apply(event, self.context, confirmation=token)

    def advance(self, count):
        for event in (Event.CONFIRM_ENTRY, Event.ENTRY_COMPLETE, Event.CONFIRM_CLICK)[:count]:
            self.apply(event, self.flow.pending_confirmation)

    def assert_aborted(self, state, code):
        self.assertIs(state.phase, Phase.ABORTED)
        self.assertIs(state.audit[-1].code, code)
        self.assertIsNone(self.flow.pending_confirmation)
        self.assertIs(state, self.flow.state)
        calls = self.clock.calls
        for event in Event:
            self.assertIs(self.flow.apply(event, None, confirmation=Handle()), state)
        self.assertEqual(self.clock.calls, calls)

    def test_full_flow_two_confirmations_and_explicit_completion(self):
        entry = self.flow.pending_confirmation
        self.clock.now = 101
        self.assertIs(self.apply(Event.CONFIRM_ENTRY, entry).phase, Phase.OWNER_ENTRY)
        self.assertIsNone(self.flow.pending_confirmation)
        self.clock.now = 103
        self.assertIs(self.apply(Event.ENTRY_COMPLETE).phase, Phase.FINAL_CONFIRMATION)
        final = self.flow.pending_confirmation
        self.assertIsNot(entry, final)
        self.clock.now = 104
        self.assertIs(self.apply(Event.CONFIRM_CLICK, final).phase, Phase.OWNER_CLICK)
        self.assertIsNone(self.flow.pending_confirmation)
        self.clock.now = 105
        state = self.apply(Event.CLICK_COMPLETE)
        self.assertIs(state.phase, Phase.COMPLETE)
        self.assertEqual([item.code for item in state.audit], [
            Code.STARTED, Code.ENTRY_CONFIRMED, Code.ENTRY_COMPLETE,
            Code.CLICK_CONFIRMED, Code.CLICK_COMPLETE,
        ])
        self.assertEqual([item.elapsed for item in state.audit], [0, 1, 3, 4, 5])
        self.assertIs(self.apply(Event.CONFIRM_CLICK, final), state)

    def test_focus_denial_and_cancel_abort_from_every_active_phase(self):
        for count in range(4):
            for event, code in ((Event.FOCUS_LOST, Code.FOCUS_LOST),
                                (Event.DENY, Code.DENIED), (Event.CANCEL, Code.CANCELLED)):
                with self.subTest(count=count, event=event):
                    self.new_flow()
                    self.advance(count)
                    self.assert_aborted(self.apply(event), code)

    def test_each_context_identity_is_checked_in_every_active_phase(self):
        original = (self.context.session, self.context.window, self.context.flow)
        for count in range(4):
            for index in range(3):
                with self.subTest(count=count, index=index):
                    self.new_flow()
                    self.advance(count)
                    handles = list(original)
                    handles[index] = Handle()
                    self.assert_aborted(self.flow.apply(Event.CHECK, Context(*handles)), Code.CONTEXT_MISMATCH)
        self.new_flow()
        before = self.flow.state
        self.assertIs(before.phase, Phase.CREDENTIAL_CONFIRMATION)
        result = self.flow.apply(Event.CHECK, Context(*original))
        self.assertIs(result, before)
        self.assertIs(self.flow.state, before)

    def test_out_of_order_and_replayed_confirmations(self):
        events = (Event.CONFIRM_ENTRY, Event.ENTRY_COMPLETE, Event.CONFIRM_CLICK, Event.CLICK_COMPLETE)
        for count in range(4):
            for index, event in enumerate(events):
                if index == count:
                    continue
                with self.subTest(count=count, event=event):
                    self.new_flow()
                    nonce = self.flow.pending_confirmation
                    self.advance(count)
                    self.assert_aborted(self.apply(event, nonce), Code.OUT_OF_ORDER)
        self.new_flow()
        self.advance(2)
        final = self.flow.pending_confirmation
        self.apply(Event.CONFIRM_CLICK, final)
        self.assert_aborted(self.apply(Event.CONFIRM_CLICK, final), Code.OUT_OF_ORDER)
        self.assertIs(self.apply(Event.CLICK_COMPLETE).phase, Phase.ABORTED)

    def test_wrong_missing_foreign_and_consumed_tokens(self):
        foreign = Assist(self.context, clock=self.clock, ttl=10).pending_confirmation
        for count, event in ((0, Event.CONFIRM_ENTRY), (2, Event.CONFIRM_CLICK)):
            for wrong in (None, Handle(), foreign, self.context.flow, 'not-a-capability'):
                with self.subTest(count=count, token_type=type(wrong)):
                    self.new_flow()
                    self.advance(count)
                    self.assert_aborted(self.apply(event, wrong), Code.TOKEN_INVALID)
        self.new_flow()
        entry = self.flow.pending_confirmation
        self.advance(2)
        self.assert_aborted(self.apply(Event.CONFIRM_CLICK, entry), Code.TOKEN_INVALID)
        for count, event in ((0, Event.CHECK), (1, Event.ENTRY_COMPLETE), (3, Event.CLICK_COMPLETE)):
            self.new_flow()
            self.advance(count)
            self.assert_aborted(self.apply(event, Handle()), Code.TOKEN_INVALID)

    def test_deadline_covers_each_confirmation_and_owner_action(self):
        events = (Event.CONFIRM_ENTRY, Event.ENTRY_COMPLETE, Event.CONFIRM_CLICK, Event.CLICK_COMPLETE)
        for count, event in enumerate(events):
            for tick in (109, 110, 111):
                with self.subTest(count=count, tick=tick):
                    self.new_flow()
                    self.advance(count)
                    self.clock.now = tick
                    state = self.apply(event, self.flow.pending_confirmation)
                    if tick < 110:
                        self.assertIsNot(state.phase, Phase.ABORTED)
                    else:
                        self.assert_aborted(state, Code.EXPIRED)
        self.new_flow()
        self.advance(1)
        self.clock.now = 109
        before = self.flow.state
        self.assertIs(self.apply(Event.CHECK), before)
        self.apply(Event.ENTRY_COMPLETE)
        self.clock.now = 118
        self.apply(Event.CONFIRM_CLICK, self.flow.pending_confirmation)
        self.clock.now = 119
        self.assert_aborted(self.apply(Event.CLICK_COMPLETE), Code.EXPIRED)

    def test_clock_invalid_and_rollback_fail_closed(self):
        for invalid in (True, -1, 100.0, float('nan'), float('inf'), None, '100', ValueError('dummy')):
            with self.subTest(value_type=type(invalid)):
                self.new_flow()
                self.clock.now = invalid
                self.assert_aborted(self.apply(Event.CHECK), Code.CLOCK_INVALID)
                self.flow = Assist(self.context, clock=self.clock, ttl=10)
                self.assert_aborted(self.flow.state, Code.CLOCK_INVALID)
        self.new_flow()
        self.clock.now = 107
        self.apply(Event.CHECK)
        self.clock.now = 106
        state = self.apply(Event.CHECK)
        self.assert_aborted(state, Code.CLOCK_ROLLBACK)
        self.assertEqual([entry.elapsed for entry in state.audit], [0, 7])

    def test_invalid_initial_context_and_ttl(self):
        for context in (None, 'external', Context('external', Handle(), Handle()),
                        Context(self.context.session, self.context.session, self.context.flow)):
            self.flow = Assist(context, clock=self.clock, ttl=10)
            self.assert_aborted(self.flow.state, Code.CONTEXT_MISMATCH)
        for ttl in (0, -1, True, 1.0, '10'):
            self.flow = Assist(self.context, clock=self.clock, ttl=ttl)
            self.assert_aborted(self.flow.state, Code.CLOCK_INVALID)

    def test_state_is_immutable_bounded_and_redacted(self):
        before = self.flow.state
        token = self.flow.pending_confirmation
        self.clock.now = 102
        for _ in range(25):
            self.assertIs(self.apply(Event.CHECK), before)
        with self.assertRaises(FrozenInstanceError):
            before.phase = Phase.COMPLETE
        with self.assertRaises(FrozenInstanceError):
            before.audit[0].elapsed = 9
        state = self.apply('dummy caller text', token)
        self.assert_aborted(state, Code.OUT_OF_ORDER)
        self.assertEqual(len(before.audit), 1)
        self.assertEqual(json.loads(json.dumps(asdict(state))), {
            'phase': 'aborted',
            'audit': [{'code': 'started', 'elapsed': 0}, {'code': 'out_of_order', 'elapsed': 2}],
        })
        self.assertNotIn('dummy caller text', repr(state))
        self.assertEqual(repr(token), '<opaque>')
        self.assertNotIn(repr(token), repr(state))


if __name__ == '__main__':
    unittest.main()
