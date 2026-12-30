"""Offline checks for a fresh BlindGate and in-memory cleanup callbacks only."""

import asyncio
import unittest
from datetime import UTC, datetime
from unittest.mock import Mock, patch

from rustpilot_mcp.blind_gate import BlindGate

_INACTIVE = {"active": False, "reason": None, "started_at": None}


class BlindGateStateTests(unittest.TestCase):
    def test_reentry_keeps_original_metadata_until_exit(self):
        gate = BlindGate()
        self.assertFalse(gate.active)
        self.assertEqual(gate.status(), _INACTIVE)

        first = datetime(2025, 1, 1, tzinfo=UTC)
        later = datetime(2025, 1, 2, tzinfo=UTC)
        original = {"active": True, "reason": "first", "started_at": first.isoformat()}
        with patch("rustpilot_mcp.blind_gate.datetime") as clock:
            clock.now.return_value = first
            self.assertEqual(gate.enter("first"), original)
            self.assertTrue(gate.active)
            gate.status().clear()  # A caller cannot change state through its snapshot.
            clock.now.return_value = later
            self.assertEqual(gate.enter("ignored"), original)
            self.assertEqual(gate.status(), original)

            self.assertEqual(gate.exit(None), _INACTIVE)
            self.assertEqual(gate.exit(None), _INACTIVE)
            self.assertFalse(gate.active)
            self.assertEqual(gate.enter("next"), {
                "active": True, "reason": "next", "started_at": later.isoformat(),
            })

    def test_cleanup_runs_once_before_unlock(self):
        for result in (True, None):
            with self.subTest(result=result):
                gate = BlindGate()
                original = gate.enter("first")
                observed = []

                def clear():
                    observed.append(gate.status())
                    return result

                self.assertEqual(gate.exit(clear), _INACTIVE)
                self.assertEqual(observed, [original])
                self.assertEqual(gate.status(), _INACTIVE)


class BlindGateSerializationTests(unittest.IsolatedAsyncioTestCase):
    async def test_failed_cleanup_keeps_mode_but_releases_serializer_for_retry(self):
        failures = ((Mock(return_value=False), RuntimeError), (Mock(side_effect=OSError), OSError))
        for clear, error in failures:
            with self.subTest(error=error):
                gate = BlindGate()
                original = gate.enter("first")
                with self.assertRaises(error):
                    async with gate.serialized():
                        gate.exit(clear)
                clear.assert_called_once_with()
                async with asyncio.timeout(5), gate.serialized():
                    self.assertEqual(gate.status(), original)
                    self.assertEqual(gate.exit(lambda: True), _INACTIVE)

    async def _queue_entry(self, tasks, gate, reason):
        attempting = asyncio.Event()

        async def enter():
            # No yield between signaling and attempting to acquire the held gate.
            attempting.set()
            async with gate.serialized():
                return gate.enter(reason)

        waiter = tasks.create_task(enter())
        await attempting.wait()
        self.assertFalse(waiter.done(), "entry ran before the holder released the gate")
        return waiter

    async def test_entry_waits_for_an_inflight_inactive_operation(self):
        gate = BlindGate()
        async with asyncio.timeout(5), asyncio.TaskGroup() as tasks:
            async with gate.serialized():
                entry = await self._queue_entry(tasks, gate, "first")
                self.assertEqual(gate.status(), _INACTIVE)

        self.assertTrue(gate.active)
        self.assertEqual(entry.result()["reason"], "first")
        self.assertEqual(gate.status(), entry.result())

    async def test_cancelled_waiter_does_not_unlock_or_strand_the_next_entry(self):
        gate = BlindGate()
        async with asyncio.timeout(5), asyncio.TaskGroup() as tasks:
            async with gate.serialized():
                original = gate.enter("first")
                cancelled = await self._queue_entry(tasks, gate, "cancelled")
                cancelled.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await cancelled

                next_entry = await self._queue_entry(tasks, gate, "next")
                self.assertEqual(gate.status(), original)
                self.assertEqual(gate.exit(None), _INACTIVE)

        self.assertEqual(next_entry.result()["reason"], "next")
        self.assertEqual(gate.status(), next_entry.result())

    async def test_cancelled_holder_releases_serializer_without_exiting_blind_mode(self):
        gate = BlindGate()
        holding = asyncio.Event()

        async def hold():
            async with gate.serialized():
                gate.enter("first")
                holding.set()
                await asyncio.Event().wait()  # Interrupted only by cancellation.

        async with asyncio.timeout(5), asyncio.TaskGroup() as tasks:
            holder = tasks.create_task(hold())
            await holding.wait()
            original = gate.status()
            next_entry = await self._queue_entry(tasks, gate, "ignored")
            holder.cancel()

        self.assertTrue(holder.cancelled())
        self.assertEqual(next_entry.result(), original)
        self.assertEqual(gate.status(), original)


if __name__ == "__main__":
    unittest.main()
