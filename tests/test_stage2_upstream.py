"""Offline fault injection at the private child pipes, below DesktopClient."""

import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

import anyio

from rustpilot_mcp import upstream


def _frame(request_id, **body):
    return json.dumps({"jsonrpc": "2.0", "id": request_id, **body}).encode() + b"\n"


def _success(request_id):
    return _frame(request_id, result={"content": []})


class _Output(anyio.abc.ByteReceiveStream):
    def __init__(self):
        self.data = b""

    async def receive(self, max_bytes=65536):
        # First checkpoint after a write: an expired deadline fires here even
        # if the child has already queued a reply. No sleeps or timer races.
        await anyio.lowlevel.checkpoint()
        if not self.data:
            raise anyio.EndOfStream
        chunk, self.data = self.data[:max_bytes], self.data[max_bytes:]
        return chunk

    async def aclose(self):
        pass


class _Child:
    def __init__(self, reply=_success):
        self.reply = reply
        self.requests = []
        self.stdin = SimpleNamespace(send=self.send, aclose=AsyncMock())
        self.stdout = _Output()
        self.returncode = None
        self.kill = Mock()
        self.aclose = AsyncMock()

    async def send(self, line):
        request = json.loads(line)
        self.requests.append(request)
        if request["method"] == "initialize":
            self.stdout.data += _frame(request["id"], result={
                "protocolVersion": request["params"]["protocolVersion"],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "desktop-touch", "version": upstream.RELEASE_VERSION},
            })
        elif request["method"] == "tools/call":
            self.stdout.data += self.reply(request["id"])

    async def wait(self):
        if self.returncode is None:
            self.returncode = 0
        return self.returncode

    @property
    def calls(self):
        return [r["params"] for r in self.requests if r["method"] == "tools/call"]


class PrivateTransportFailures(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.enterContext(patch.object(upstream, "_desktop_command", side_effect=lambda _: (["inert"], None, {})))
        self.enterContext(patch.object(upstream.subprocess, "CREATE_NO_WINDOW", 0, create=True))
        self.spawn = self.enterContext(patch.object(anyio, "open_process", new_callable=AsyncMock))
        self.client = upstream.DesktopClient()
        self.addAsyncCleanup(self.client.aclose)

    async def assert_unavailable(self, args):
        with self.assertRaises(upstream.UpstreamError) as caught:
            await self.client.call("run_macro", args)
        # DispatchUncertain is a subclass, but demands quarantine instead.
        self.assertIs(type(caught.exception), upstream.UpstreamError)
        self.assertEqual(str(caught.exception), "Desktop service unavailable.")

    def assert_released(self, child):
        self.assertFalse(self.client._sessions)
        self.assert_child_closed(child)

    def assert_child_closed(self, child):
        child.stdin.aclose.assert_awaited_once()
        child.aclose.assert_awaited_once()
        self.assertEqual(child.stdout.data, b"")
        home = self.spawn.await_args.kwargs["env"]["DESKTOP_TOUCH_MCP_HOME"]
        self.assertFalse(Path(home).exists())

    async def test_initialize_timeout_releases_child_before_any_dispatch(self):
        child, fresh = _Child(), _Child()
        self.spawn.side_effect = [child, fresh]
        with patch.object(anyio, "fail_after", return_value=anyio.fail_after(0)):
            await self.assert_unavailable({"case": "aborted"})
        self.assertEqual([r["method"] for r in child.requests], ["initialize"])
        self.assertEqual(self.client.dispatch_count, 0)
        self.assertEqual(self.spawn.await_count, 1)
        self.assert_released(child)
        await self.client.call("run_macro", {"case": "new"})
        self.assertEqual(fresh.calls, [{"name": "run_macro", "arguments": {"case": "new"}}])

    async def test_timeout_after_write_is_uncertain_and_drains_late_reply(self):
        child = self.spawn.return_value = _Child()
        await self.client.call("run_macro", {"case": "warmup"})
        with patch.object(upstream, "_CALL_TIMEOUT", 0):
            with self.assertRaises(upstream.DispatchUncertain):
                await self.client.call("run_macro", {"case": "lost"})
        self.assertTrue(child.stdout.data)
        self.assertEqual(self.client.dispatch_count, 2)
        self.assertEqual(len(child.calls), 2)
        self.assertEqual(self.spawn.await_count, 1)
        await self.client.aclose()
        child.kill.assert_not_called()
        self.assert_released(child)

    async def test_disposable_timeout_drains_and_retires_only_the_capture(self):
        shared, capture = _Child(), _Child()
        self.spawn.side_effect = [shared, capture]
        await self.client.call("run_macro", {"case": "warmup"})
        old = self.client._sessions[False]
        shared_home = old.home[0]
        params = {"hwnd": "41", "detail": "image"}
        # Unlike the shared child, capture must drain its late reply and
        # remove its private home before propagating the timeout.
        with patch.object(upstream, "_CALL_TIMEOUT", 0):
            with self.assertRaises(upstream.DispatchUncertain):
                await self.client.call("screenshot", params)
        self.assertEqual(self.spawn.await_count, 2)
        self.assertEqual(capture.calls, [{"name": "screenshot", "arguments": params}])
        self.assertEqual(shared.calls, [{"name": "run_macro", "arguments": {"case": "warmup"}}])
        self.assertEqual(self.client.dispatch_count, 2)
        self.assertEqual(self.client._sessions, {False: old})
        self.assertTrue(shared_home.is_dir())
        shared.aclose.assert_not_awaited()
        self.assert_child_closed(capture)
        await self.client.aclose()
        self.assertFalse(shared_home.exists())
        shared.aclose.assert_awaited_once()
        capture.aclose.assert_awaited_once()

    async def test_expired_shutdown_kills_and_releases_child_exactly_once(self):
        child = self.spawn.return_value = _Child()
        await self.client.call("run_macro", {})
        with patch.object(anyio, "move_on_after", return_value=anyio.move_on_after(0)):
            await self.client.aclose()
        await self.client.aclose()
        child.kill.assert_called_once_with()
        self.assert_released(child)

    async def test_partial_eof_then_dead_child_never_restarts_or_replays_implicitly(self):
        child, fresh = _Child(lambda _: b'{"jsonrpc":'), _Child()
        self.spawn.side_effect = [child, fresh]
        with self.assertRaises(upstream.DispatchUncertain):
            await self.client.call("run_macro", {"case": "lost"})
        child.returncode = 1
        # Step 2 conservatively quarantines a dead cached child too. A
        # second low-level call must neither write nor start a replacement.
        with self.assertRaises(upstream.DispatchUncertain):
            await self.client.call("run_macro", {"case": "dead"})
        self.assertEqual(self.spawn.await_count, 1)
        self.assertEqual(child.calls, [{"name": "run_macro", "arguments": {"case": "lost"}}])
        self.assertEqual(self.client.dispatch_count, 1)
        old = self.client._sessions[False]
        await self.client.aclose()
        self.assertFalse(old.pending)
        self.assert_released(child)
        await self.client.call("run_macro", {"case": "new"})
        self.assertEqual(fresh.calls, [{"name": "run_macro", "arguments": {"case": "new"}}])
        self.assertEqual(self.client.dispatch_count, 2)

    async def test_write_loss_or_untrustworthy_reply_is_uncertain(self):
        self.enterContext(patch.object(upstream, "_MAX_REPLY", 512))
        cases = {
            "oversized": lambda i: _frame(i, result={"content": [{"type": "text", "text": "x" * 512}]}),
            "broken write": Mock(side_effect=anyio.BrokenResourceError("dummy detail")),
            "wrong id": lambda i: _success(i + 1),
            "duplicate member": lambda i: _success(i).replace(b'"result":', b'"result": {}, "result":'),
            "invalid tool content": lambda i: _frame(i, result={"content": [{"type": "text"}]}),
            "invalid error": lambda i: _frame(i, error={"code": True, "message": "dummy detail"}),
        }
        for count, (label, reply) in enumerate(cases.items(), 1):
            with self.subTest(label):
                child = self.spawn.return_value = _Child(reply)
                with self.assertRaises(upstream.DispatchUncertain) as caught:
                    await self.client.call("run_macro", {})
                self.assertEqual(str(caught.exception), "Desktop operation completion is unknown.")
                self.assertEqual(self.client.dispatch_count, count)
                self.assertEqual(len(child.calls), 1)
                await self.client.aclose()
                self.assert_released(child)

    async def test_matched_rpc_error_is_definitive_and_hides_remote_details(self):
        child = self.spawn.return_value = _Child(
            lambda i: _frame(i, error={"code": -32602, "message": "dummy detail", "data": "dummy data"}))
        with self.assertRaises(upstream.UpstreamError) as caught:
            await self.client.call("run_macro", {})
        self.assertIs(type(caught.exception), upstream.UpstreamError)
        self.assertEqual(str(caught.exception), "Desktop request failed.")
        self.assertEqual(self.client.dispatch_count, 1)
        self.assertEqual(len(child.calls), 1)
