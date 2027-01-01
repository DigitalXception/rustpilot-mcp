"""In-memory HTTP probes and owned-pipe stand-ins; no listeners or children."""

import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, call, patch

import anyio
from httpx import ASGITransport, AsyncClient
from starlette.responses import JSONResponse

from rustpilot_mcp import server, upstream
from rustpilot_mcp.assist import Context, Handle
from rustpilot_mcp.blind_gate import BlindGate, ResultScrubber, UnsafeOutput
from rustpilot_mcp.upstream import DesktopClient, DispatchUncertain, UpstreamError, _StdioSession


class HealthTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.gate = BlindGate()
        self.upstream = DesktopClient()
        self.sessions = [_StdioSession() for _ in range(2)]
        self.cached_catalog = {"tools": [
            {"name": name, "inputSchema": {"type": "object"}} for name in (
                "click_element", "desktop_state", "focus_window", "keyboard", "run_macro",
                "scroll", "terminal", "window_dock",
            )
        ]}
        for native, session in zip((False, True), self.sessions):
            async def receive(_limit, session=session):
                request = json.loads(session.proc.stdin.send.await_args.args[0])
                result = self.cached_catalog if request["method"] == "tools/list" else {}
                return json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}).encode() + b"\n"

            session.proc = SimpleNamespace(
                returncode=None, stdin=SimpleNamespace(send=AsyncMock()),
                stdout=SimpleNamespace(receive=AsyncMock(side_effect=receive)),
            )
            self.upstream._sessions[native] = session
        self.native_capability = True
        self.native_proc = SimpleNamespace(
            returncode=None,
            stdin=SimpleNamespace(send=AsyncMock(side_effect=self.native_send), aclose=AsyncMock()),
            stdout=SimpleNamespace(receive=AsyncMock(side_effect=self.native_initialize_reply)),
            wait=AsyncMock(side_effect=self.native_exit),
        )
        self.guarded_tools = [{"name": "screenshot", "inputSchema": {"type": "object", "properties": {
            "detail": {"type": "string", "enum": ["image", "ocr"]},
        }}}]
        self.guarded_proc = SimpleNamespace(
            returncode=None, stdin=SimpleNamespace(send=AsyncMock(), aclose=AsyncMock()),
            stdout=SimpleNamespace(receive=AsyncMock(side_effect=self.guarded_reply)),
            wait=AsyncMock(side_effect=self.guarded_exit),
        )
        self.release = Path(self.enterContext(TemporaryDirectory()))
        self.native_module = self.release / "dist" / "engine" / "native-engine.js"
        self.native_module.parent.mkdir(parents=True)
        self.win32_module = self.native_module.with_name("win32.js")
        self.win32_module.write_text("export function enumWindowsInZOrder() { throw new Error(); }",
                                     encoding="utf-8")
        self.enterContext(patch.object(upstream, "_desktop_command", side_effect=self.child_command))
        self.enterContext(patch.object(upstream.subprocess, "CREATE_NO_WINDOW", 0, create=True))
        self.window_import = self.enterContext(patch.object(anyio, "run_process", new_callable=AsyncMock,
                                                            side_effect=self.window_module_check))
        self.spawn = self.enterContext(patch.object(anyio, "open_process", new_callable=AsyncMock,
                                                    side_effect=self.spawn_child))
        guarded_home = self.release / "guarded-home"
        guarded_home.mkdir()
        self.enterContext(patch.object(upstream.tempfile, "mkdtemp", return_value=str(guarded_home)))
        self.start = self.enterContext(patch.object(self.upstream, "_session", wraps=self.upstream._session))
        self.retire = self.enterContext(patch.object(self.upstream, "_retire", new_callable=AsyncMock))
        self.dispatch = self.enterContext(patch.object(self.upstream, "call", new_callable=AsyncMock,
                                                       side_effect=AssertionError("A probe must never dispatch a tool")))
        self.enterContext(patch.multiple(server, gate=self.gate, upstream=self.upstream))
        self.redact = Mock(side_effect=lambda text: text)
        self.vault_access = self.enterContext(patch.object(
            server, "_get_vault", return_value=SimpleNamespace(redact_text=self.redact)))

        self.preflight = self.enterContext(patch.object(server, "_check_redaction", wraps=server._check_redaction))

        async def mcp(scope, receive, send):
            await JSONResponse({"mcp_fixture": True})(scope, receive, send)

        self.mcp = AsyncMock(side_effect=mcp)
        fixture = "fixture-" * 6
        self.auth = {"Authorization": "Bearer " + fixture}
        self.app = server._LoopbackHTTP(self.mcp, fixture.encode("ascii"))
        self.client = await self.enterAsyncContext(self.http_client())

    def child_command(self, native):
        command = (["inert", "native_observe.mjs", str(self.native_module)] if native else
                   ["inert", "--import", "fixture-guard", "fixture-entry"])
        return command, self.release, {}

    def spawn_child(self, command, **options):
        if command[1] == "--import":
            self.assertEqual(options["env"]["DESKTOP_TOUCH_MCP_HOME"], str(self.release / "guarded-home"))
            return self.guarded_proc
        return self.native_proc

    async def guarded_reply(self, _limit):
        if self.guarded_proc.stdin.aclose.await_count:
            raise anyio.EndOfStream
        request = json.loads(self.guarded_proc.stdin.send.await_args.args[0])
        if request["method"] == "initialize":
            result = {"protocolVersion": request["params"]["protocolVersion"],
                      "serverInfo": {"name": "desktop-touch", "version": upstream.RELEASE_VERSION},
                      "capabilities": {"tools": {}}}
        elif request["method"] == "tools/list":
            self.assertEqual(request["params"], {})
            result = {"tools": self.guarded_tools}
        else:
            self.assertEqual(request["method"], "ping")
            result = {}
        return json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}).encode() + b"\n"

    async def guarded_exit(self):
        self.guarded_proc.stdin.aclose.assert_awaited_once()
        self.guarded_proc.returncode = 0
        return 0

    async def window_module_check(self, command, **_options):
        module = Path(command[-1]).with_name("win32.js")
        return SimpleNamespace(returncode=42 if module.is_file() else 1)

    async def native_exit(self):
        self.native_proc.stdin.aclose.assert_awaited_once()
        self.native_proc.returncode = 0
        return 0

    async def native_send(self, line):
        # native_observe.mjs does not implement ping (or any other non-UI
        # request after initialization).
        request = json.loads(line)
        if request["method"] not in ("initialize", "notifications/initialized"):
            raise anyio.BrokenResourceError

    async def native_initialize_reply(self, _limit):
        if self.native_proc.stdout.receive.await_count > 1:
            self.native_proc.stdin.aclose.assert_awaited_once()
            raise anyio.EndOfStream
        request = json.loads(self.native_proc.stdin.send.await_args.args[0])
        self.assertEqual(request["method"], "initialize")
        return json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": {
            "protocolVersion": request["params"]["protocolVersion"],
            "serverInfo": {"name": "rustpilot-native-uia", "version": upstream.RELEASE_VERSION},
            "capabilities": {"tools": {"nativeRead": self.native_capability}},
        }}).encode() + b"\n"

    def http_client(self, peer="127.0.0.1"):
        return AsyncClient(transport=ASGITransport(app=self.app, client=(peer, 42000)),
                           base_url=f"http://127.0.0.1:{server._HTTP_PORT}")

    def tearDown(self):
        self.dispatch.assert_not_called()
        self.preflight.assert_not_called()
        self.vault_access.assert_not_called()
        self.redact.assert_not_called()
        for sent in self.sessions[0].proc.stdin.send.await_args_list:
            request = json.loads(sent.args[0])
            self.assertIn(request["method"], {"ping", "tools/list"})
            self.assertEqual(request, {"jsonrpc": "2.0", "id": request["id"],
                                       "method": request["method"], "params": {}})
        self.sessions[1].proc.stdin.send.assert_not_called()
        self.sessions[1].proc.stdout.receive.assert_not_called()

    async def test_liveness_does_not_require_any_upstream_probe(self):
        self.start.side_effect = UpstreamError("fixture diagnostic must not escape")
        healthy = await self.client.get("/healthz", headers=self.auth)
        self.assertEqual((healthy.status_code, healthy.json()), (200, {"ok": True}))
        self.assertEqual(healthy.headers["cache-control"], "no-store")
        self.vault_access.assert_not_called()
        self.start.assert_not_called()
        self.window_import.assert_not_called()
        for session in self.sessions:
            session.proc.stdin.send.assert_not_called()
        self.mcp.assert_not_called()

    async def test_readiness_is_synthetic_only_but_dispatch_requires_real_preflight(self):
        # Inert stand-in refuses dispatch; readiness must not consult it.
        self.redact.side_effect = None
        self.redact.return_value = ""
        reply = await self.client.get("/readyz", headers=self.auth)
        self.preflight.assert_not_called()
        self.vault_access.assert_not_called()
        self.redact.assert_not_called()
        self.assertEqual((reply.status_code, reply.json()), (200, {"ready": True}))

        with self.assertRaises(UnsafeOutput):
            await server._desktop("screenshot", {})
        self.preflight.assert_called_once_with()
        self.vault_access.assert_called_once_with()
        self.redact.assert_called_once_with("rustpilot-mcp redaction check")
        self.dispatch.assert_not_called()
        for mock in (self.preflight, self.vault_access, self.redact):
            mock.reset_mock()

    async def test_readiness_rejects_cached_catalog_missing_terminal_despite_fresh_capture(self):
        self.cached_catalog["tools"] = [tool for tool in self.cached_catalog["tools"]
                                        if tool["name"] != "terminal"]
        reply = await self.client.get("/readyz", headers=self.auth)
        self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
        self.guarded_proc.wait.assert_awaited_once()
        self.assertNotIn(False, self.upstream._sessions)
        self.retire.assert_awaited_with(self.sessions[0])

    async def test_readiness_rejects_malformed_cached_catalog(self):
        self.cached_catalog["tools"].append({"name": "extra"})
        reply = await self.client.get("/readyz", headers=self.auth)
        self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
        self.retire.assert_awaited_with(self.sessions[0])

    async def test_readiness_times_out_on_cached_catalog(self):
        desktop = self.sessions[0]
        reply_to_ping = desktop.proc.stdout.receive.side_effect

        async def receive(limit):
            request = json.loads(desktop.proc.stdin.send.await_args.args[0])
            if request["method"] == "tools/list":
                await self.no_reply(limit)
            return await reply_to_ping(limit)

        desktop.proc.stdout.receive.side_effect = receive
        with patch("rustpilot_mcp.health._CATALOG_TIMEOUT", 0.05), anyio.fail_after(2):
            reply = await self.client.get("/readyz", headers=self.auth)
        self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
        self.assertNotIn(False, self.upstream._sessions)
        self.retire.assert_awaited_with(desktop)

    async def test_readiness_rejects_broken_fresh_guarded_child_with_healthy_cache(self):
        def command(native):
            if not native:
                raise UpstreamError("inert guarded startup failure")
            return self.child_command(native)

        with patch.object(upstream, "_desktop_command", side_effect=command) as child_command:
            with self.assertRaises(UpstreamError):
                await self.upstream._session(False, disposable=True)
            child_command.reset_mock()
            reply = await self.client.get("/readyz", headers=self.auth)
        self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
        self.sessions[0].proc.stdout.receive.assert_awaited()
        self.native_proc.wait.assert_awaited_once()
        self.assertEqual(child_command.call_args_list, [call(True), call(True), call(False)])

    async def test_readiness_rejects_guarded_child_without_capture_tool(self):
        self.guarded_tools = []
        await self.assert_guarded_catalog_failure()
        self.guarded_proc.stdin.aclose.assert_not_called()

    async def test_readiness_rejects_guarded_child_without_ocr_mode(self):
        self.guarded_tools[0]["inputSchema"]["properties"]["detail"]["enum"] = ["image"]
        await self.assert_guarded_catalog_failure()
        self.guarded_proc.stdin.aclose.assert_not_called()

    async def test_readiness_rejects_guarded_bytes_arriving_after_a_valid_catalog(self):
        async def late_bytes(limit):
            if self.guarded_proc.stdin.aclose.await_count:
                return b"x"
            return await self.guarded_reply(limit)

        self.guarded_proc.stdout.receive.side_effect = late_bytes
        await self.assert_guarded_catalog_failure()
        self.guarded_proc.stdin.aclose.assert_awaited_once()
        self.guarded_proc.wait.assert_not_called()

    async def assert_guarded_catalog_failure(self):
        reply = await self.client.get("/readyz", headers=self.auth)
        self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
        self.assertEqual(reply.headers["cache-control"], "no-store")
        self.assertEqual(self.guarded_request_methods(),
                         ["initialize", "notifications/initialized", "ping", "tools/list"])
        self.assertIs(self.retire.await_args.args[0].proc, self.guarded_proc)
        self.mcp.assert_not_called()

    def guarded_request_methods(self):
        return [json.loads(sent.args[0])["method"] for sent in self.guarded_proc.stdin.send.await_args_list]

    async def test_readiness_rechecks_synthetic_redaction_after_success(self):
        reply = await self.client.get("/readyz", headers=self.auth)
        self.assertEqual((reply.status_code, reply.json()), (200, {"ready": True}))
        self.start.reset_mock()
        # Break real scrubber behavior: return the input unchanged, despite
        # the synthetic replacement callback being available.
        with patch.object(ResultScrubber, "_redact_scalar", autospec=True,
                          side_effect=lambda _scrub, text: text) as redact:
            reply = await self.client.get("/readyz", headers=self.auth)
        self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
        redact.assert_called()
        self.start.assert_not_called()

    async def test_readiness_refuses_unknown_or_broken_synthetic_output(self):
        for options in ({"return_value": None},
                        {"side_effect": RuntimeError("inert diagnostic must not escape")}):
            with self.subTest(options=options), patch.object(ResultScrubber, "encode", **options) as encode:
                reply = await self.client.get("/readyz", headers=self.auth)
                self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
                encode.assert_called_once()
        self.start.assert_not_called()

    async def test_http_readiness_checks_redaction_without_prior_desktop_dispatch(self):
        async def serve(**_options):
            self.redact.assert_not_called()
            reply = await self.client.get("/readyz", headers=self.auth)
            self.assertEqual((reply.status_code, reply.json()), (200, {"ready": True}))
            self.preflight.assert_not_called()
            self.vault_access.assert_not_called()
            self.redact.assert_not_called()

        with (patch.object(server.mcp, "run_async", side_effect=serve) as run,
              patch.object(self.upstream, "aclose", new_callable=AsyncMock)):
            await server._run(True, b"inert")
        run.assert_awaited_once()

    async def test_readiness_pings_desktop_and_initializes_native_without_tool_dispatch(self):
        ready = await self.client.get("/readyz", headers=self.auth)
        self.assertEqual((ready.status_code, ready.json()), (200, {"ready": True}))
        self.assertEqual(ready.headers["cache-control"], "no-store")
        self.assertEqual(self.start.await_args_list, [call(False, disposable=False),
                                                     call(True, disposable=True), call(False, disposable=True)])
        desktop, cached_native = self.sessions
        self.assertEqual([json.loads(sent.args[0])["method"] for sent in desktop.proc.stdin.send.await_args_list],
                         ["ping", "ping", "ping", "tools/list"])
        self.assertEqual(desktop.proc.stdout.receive.await_count, 4)
        self.window_import.assert_awaited_once()
        command, = self.window_import.await_args.args
        self.assertEqual(command[:3], ["inert", "--input-type=module", "--eval"])
        self.assertEqual(command[-2:], ["--", str(self.native_module)])
        self.assertEqual(self.window_import.await_args.kwargs, {
            "cwd": self.release, "env": {}, "stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL, "creationflags": 0, "check": False,
        })
        self.assert_retired_native_probe(cached_native)
        self.assertEqual(self.spawn.await_count, 2)
        self.assertEqual(self.guarded_request_methods(),
                         ["initialize", "notifications/initialized", "ping", "tools/list"])
        self.guarded_proc.wait.assert_awaited_once()
        self.assertIs(self.retire.await_args.args[0].proc, self.guarded_proc)
        self.assertIs(self.upstream._sessions[False], desktop)
        self.native_proc.wait.assert_awaited_once()
        self.assertEqual(self.native_proc.stdout.receive.await_count, 2)
        self.assertEqual(self.native_proc.stdout.receive.await_args, call(1))
        requests = [json.loads(sent.args[0]) for sent in self.native_proc.stdin.send.await_args_list]
        self.assertEqual([request["method"] for request in requests], ["initialize", "notifications/initialized"])
        self.mcp.assert_not_called()

    def assert_retired_native_probe(self, cached_native):
        retired = [entry.args[0] for entry in self.retire.await_args_list[:2]]
        self.assertEqual(len(retired), 2)
        self.assertIs(retired[0], cached_native)
        self.assertIs(retired[1].proc, self.native_proc)
        self.assertNotIn(True, self.upstream._sessions)

    async def test_readiness_fails_closed_when_local_privacy_status_is_unavailable(self):
        with patch.object(self.gate, "status", side_effect=RuntimeError("inert diagnostic")):
            reply = await self.client.get("/readyz", headers=self.auth)
            self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
            self.assertEqual(reply.headers["cache-control"], "no-store")
            self.start.assert_not_called()
            self.window_import.assert_not_called()
            self.spawn.assert_not_called()
            self.assertEqual((await self.client.get("/healthz", headers=self.auth)).status_code, 200)
        self.assertEqual((await self.client.get("/readyz", headers=self.auth)).status_code, 200)
        self.mcp.assert_not_called()

    async def test_readiness_rejects_missing_window_list_dependency_in_native_release(self):
        self.win32_module.unlink()
        # A namesake elsewhere is not the shim's sibling dependency.
        (self.release / "win32.js").touch()
        reply = await self.client.get("/readyz", headers=self.auth)
        self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
        self.assertEqual(reply.headers["cache-control"], "no-store")
        self.start.assert_awaited_once_with(False, disposable=False)
        self.spawn.assert_not_called()
        self.retire.assert_not_called()
        self.mcp.assert_not_called()

    async def test_readiness_requires_positive_window_import_capability(self):
        self.window_import.side_effect = None
        self.assertTrue(self.win32_module.is_file())
        for exit_code in (0, 1):
            with self.subTest(exit_code=exit_code):
                self.window_import.return_value = SimpleNamespace(returncode=exit_code)
                reply = await self.client.get("/readyz", headers=self.auth)
                self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
                self.assertEqual(reply.headers["cache-control"], "no-store")
        self.assertEqual(self.window_import.await_count, 2)
        self.spawn.assert_not_called()
        self.retire.assert_not_called()
        self.mcp.assert_not_called()

    async def test_readiness_rejects_native_bytes_buffered_with_initialization_reply(self):
        async def appended_bytes(limit):
            return await self.native_initialize_reply(limit) + b"inert trailing bytes"

        self.native_proc.stdout.receive.side_effect = appended_bytes
        reply = await self.client.get("/readyz", headers=self.auth)
        self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
        self.assert_retired_native_probe(self.sessions[1])

    async def test_readiness_rejects_native_bytes_arriving_after_initialization_reply(self):
        async def late_bytes(limit):
            if self.native_proc.stdout.receive.await_count == 1:
                return await self.native_initialize_reply(limit)
            self.native_proc.stdin.aclose.assert_awaited_once()
            return b"x"

        self.native_proc.stdout.receive.side_effect = late_bytes
        reply = await self.client.get("/readyz", headers=self.auth)
        self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
        self.assert_retired_native_probe(self.sessions[1])

    async def test_readiness_requires_native_stdout_eof_even_on_zero_exit(self):
        async def open_stdout(limit):
            if self.native_proc.stdout.receive.await_count == 1:
                return await self.native_initialize_reply(limit)
            await anyio.sleep_forever()

        async def exit_with_open_stdout():
            self.native_proc.returncode = 0

        self.native_proc.stdout.receive.side_effect = open_stdout
        self.native_proc.stdin.aclose.side_effect = exit_with_open_stdout
        with patch("rustpilot_mcp.health._PING_TIMEOUT", 0.05), anyio.fail_after(2):
            reply = await self.client.get("/readyz", headers=self.auth)
        self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
        self.assertEqual(self.native_proc.returncode, 0)
        self.assert_retired_native_probe(self.sessions[1])

    async def test_readiness_rejects_native_that_stalls_after_its_handshake(self):
        async def blocked_exit():
            self.native_proc.stdin.aclose.assert_awaited_once()
            await anyio.sleep_forever()

        self.native_proc.wait.side_effect = blocked_exit
        with patch("rustpilot_mcp.health._PING_TIMEOUT", 0.05), anyio.fail_after(2):
            reply = await self.client.get("/readyz", headers=self.auth)
        self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
        self.assertEqual(reply.headers["cache-control"], "no-store")
        self.assertIsNone(self.native_proc.returncode)
        self.assertEqual(self.native_proc.stdout.receive.await_count, 2)
        self.native_proc.wait.assert_awaited_once()
        self.assert_retired_native_probe(self.sessions[1])
        self.assertFalse(self.gate.desktop_uncertain)
        self.mcp.assert_not_called()

    async def test_readiness_rejects_desktop_exit_during_native_initialization(self):
        desktop = self.sessions[0]

        async def native_reply_after_desktop_exit(limit):
            desktop.proc.stdout.receive.assert_awaited_once()
            desktop.proc.returncode = 1
            return await self.native_initialize_reply(limit)

        self.native_proc.stdout.receive.side_effect = native_reply_after_desktop_exit
        reply = await self.client.get("/readyz", headers=self.auth)
        self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
        self.assertEqual(self.start.await_args_list, [call(False, disposable=False), call(True, disposable=True)])
        self.native_proc.stdout.receive.assert_awaited_once()
        self.assert_retired_native_probe(self.sessions[1])
        self.mcp.assert_not_called()

    async def test_readiness_rejects_live_desktop_that_stops_replying_during_native_initialization(self):
        desktop, cached_native = self.sessions

        async def native_reply_after_desktop_stalls(limit):
            desktop.proc.stdout.receive.assert_awaited_once()
            desktop.proc.stdout.receive.side_effect = self.no_reply
            return await self.native_initialize_reply(limit)

        self.native_proc.stdout.receive.side_effect = native_reply_after_desktop_stalls
        with patch("rustpilot_mcp.health._PING_TIMEOUT", 0.05), anyio.fail_after(2):
            reply = await self.client.get("/readyz", headers=self.auth)
        self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
        self.assertIsNone(desktop.proc.returncode)
        self.assertEqual(desktop.proc.stdout.receive.await_count, 2)
        self.assertNotIn(False, self.upstream._sessions)
        self.assert_retired_native_probe(cached_native)
        self.assertEqual(self.retire.await_count, 3)
        self.assertEqual(self.retire.await_args, call(desktop))
        self.mcp.assert_not_called()

    async def test_readiness_rejects_non_ping_success_result_after_native_initialization(self):
        desktop, cached_native = self.sessions

        async def non_ping_result(_limit):
            request = json.loads(desktop.proc.stdin.send.await_args.args[0])
            return json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": {
                "isError": True, "detail": "inert diagnostic",
            }}).encode() + b"\n"

        async def native_reply_then_invalid_ping(limit):
            desktop.proc.stdout.receive.assert_awaited_once()
            desktop.proc.stdout.receive.side_effect = non_ping_result
            return await self.native_initialize_reply(limit)

        self.native_proc.stdout.receive.side_effect = native_reply_then_invalid_ping
        reply = await self.client.get("/readyz", headers=self.auth)
        self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
        self.assertEqual(reply.headers["cache-control"], "no-store")
        self.assertEqual(desktop.proc.stdout.receive.await_count, 2)
        self.assertNotIn(False, self.upstream._sessions)
        self.assert_retired_native_probe(cached_native)
        self.assertEqual(self.retire.await_count, 3)
        self.assertEqual(self.retire.await_args, call(desktop))
        self.mcp.assert_not_called()

    async def test_readiness_rejects_duplicate_buffered_reply_after_final_ping(self):
        desktop, cached_native = self.sessions
        ping_reply = desktop.proc.stdout.receive.side_effect

        async def duplicate_second_ping(limit):
            reply = await ping_reply(limit)
            return reply + reply if desktop.proc.stdout.receive.await_count == 2 else reply

        desktop.proc.stdout.receive.side_effect = duplicate_second_ping
        reply = await self.client.get("/readyz", headers=self.auth)
        self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
        self.assertEqual(reply.headers["cache-control"], "no-store")
        self.assertEqual(desktop.proc.stdout.receive.await_count, 2)
        self.assertNotIn(False, self.upstream._sessions)
        self.assert_retired_native_probe(cached_native)
        self.assertEqual(self.retire.await_count, 3)
        self.assertEqual(self.retire.await_args, call(desktop))
        self.mcp.assert_not_called()

    async def assert_cached_ping_failure(self, *, side_effect):
        session = self.sessions[0]
        session.proc.stdout.receive.side_effect = side_effect
        self.assertIsNone(session.proc.returncode)
        with patch("rustpilot_mcp.health._PING_TIMEOUT", 0.05), anyio.fail_after(2):
            reply = await self.client.get("/readyz", headers=self.auth)
        self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
        self.assertEqual(reply.headers["cache-control"], "no-store")
        session.proc.stdin.send.assert_awaited_once()
        session.proc.stdout.receive.assert_awaited_once()
        self.assertNotIn(False, self.upstream._sessions)
        self.spawn.assert_not_called()
        self.retire.assert_awaited_once_with(session)
        self.assertFalse(self.gate.desktop_uncertain)
        self.mcp.assert_not_called()

    @staticmethod
    async def no_reply(_limit):
        await anyio.sleep_forever()

    async def test_readiness_times_out_on_alive_unresponsive_desktop(self):
        await self.assert_cached_ping_failure(side_effect=self.no_reply)

    async def test_readiness_rejects_notification_before_a_valid_ping_reply(self):
        session = self.sessions[0]
        ping_reply = session.proc.stdout.receive.side_effect

        async def notice_then_reply(limit):
            if session.proc.stdout.receive.await_count == 1:
                return b'{"jsonrpc":"2.0","method":"notifications/message","params":{}}\n'
            return await ping_reply(limit)

        await self.assert_cached_ping_failure(side_effect=notice_then_reply)

    async def test_readiness_retires_desktop_with_bytes_pending_before_ping(self):
        session = self.sessions[0]
        session.pending.extend(b'{"jsonrpc":"2.0","id":1,"result":{}}\n')
        reply = await self.client.get("/readyz", headers=self.auth)
        self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
        session.proc.stdin.send.assert_not_called()
        session.proc.stdout.receive.assert_not_called()
        self.retire.assert_awaited_once_with(session)
        self.assertNotIn(False, self.upstream._sessions)
        self.spawn.assert_not_called()

    async def test_readiness_requires_native_capability_from_fresh_initialization(self):
        self.native_capability = False
        reply = await self.client.get("/readyz", headers=self.auth)
        self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
        self.assertEqual(reply.headers["cache-control"], "no-store")
        self.native_proc.stdout.receive.assert_awaited_once()
        self.native_proc.stdin.send.assert_awaited_once()
        self.assertNotIn(True, self.upstream._sessions)
        retired = [entry.args[0] for entry in self.retire.await_args_list]
        self.assertEqual(len(retired), 2)
        self.assertIs(retired[0], self.sessions[1])
        self.assertIs(retired[1].proc, self.native_proc)
        self.assertFalse(self.gate.desktop_uncertain)
        self.mcp.assert_not_called()

    async def test_native_cleanup_uncertainty_blocks_fresh_start(self):
        self.retire.side_effect = DispatchUncertain("inert diagnostic")
        reply = await self.client.get("/readyz", headers=self.auth)
        self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
        self.retire.assert_awaited_once_with(self.sessions[1])
        self.spawn.assert_not_called()
        self.assertTrue(self.gate.desktop_uncertain)
        self.mcp.assert_not_called()

    async def test_readiness_sanitizes_ping_failure(self):
        await self.assert_cached_ping_failure(side_effect=UpstreamError("inert diagnostic"))

    async def test_unavailable_dead_and_uncertain_dependencies_fail_without_diagnostics(self):
        for absent in (0, 1):
            with self.subTest(absent=absent):
                self.start.side_effect = self.sessions[:absent] + [UpstreamError("inert diagnostic")]
                reply = await self.client.get("/readyz", headers=self.auth)
                self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
        self.sessions[1].proc.returncode = 1
        self.upstream._sessions[True] = self.sessions[1]
        self.start.side_effect = self.sessions
        reply = await self.client.get("/readyz", headers=self.auth)
        self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
        self.start.side_effect = DispatchUncertain("inert diagnostic")
        reply = await self.client.get("/readyz", headers=self.auth)
        self.assertEqual((reply.status_code, reply.json()), (503, {"ready": False}))
        self.assertTrue(self.gate.desktop_uncertain)
        self.start.reset_mock()
        self.assertEqual((await self.client.get("/readyz", headers=self.auth)).status_code, 503)
        self.start.assert_not_called()
        self.mcp.assert_not_called()

    async def test_private_flow_keeps_readiness_from_starting_children_but_liveness_works(self):
        context = Context(Handle(), Handle(), Handle())
        await self.gate.begin_owner_assist(context, ttl=10, clock=lambda: 100)
        blocked = await self.client.get("/readyz", headers=self.auth)
        self.assertEqual((blocked.status_code, blocked.json()), (503, {"ready": False}))
        self.assertEqual((await self.client.get("/healthz", headers=self.auth)).status_code, 200)
        self.vault_access.assert_not_called()
        self.start.assert_not_called()
        self.window_import.assert_not_called()
        self.mcp.assert_not_called()

    async def test_probes_preserve_direct_loopback_host_and_bearer_contract(self):
        for path in ("/healthz", "/readyz"):
            with self.subTest(path=path):
                self.assertEqual((await self.client.get(path)).status_code, 401)
                bad_headers = ({**self.auth, "Host": "elsewhere.invalid"},
                               {**self.auth, "Origin": "http://elsewhere.invalid"},
                               {**self.auth, "X-Forwarded-Host": "elsewhere.invalid"})
                for headers in bad_headers:
                    self.assertEqual((await self.client.get(path, headers=headers)).status_code, 403)
                auth = list(self.auth.items()) * 2
                self.assertEqual((await self.client.get(path, headers=auth)).status_code, 401)
                async with self.http_client(peer="192.0.2.10") as remote:
                    self.assertEqual((await remote.get(path, headers=self.auth)).status_code, 403)
                wrong_method = await self.client.post(path, headers=self.auth, content=b"not processed")
                self.assertEqual(wrong_method.status_code, 405)
                self.assertEqual(wrong_method.headers["allow"], "GET")
        self.vault_access.assert_not_called()
        self.start.assert_not_called()
        self.mcp.assert_not_called()
        self.assertEqual((await self.client.get("/readyz/", headers=self.auth)).status_code, 404)
        self.assertEqual((await self.client.get("/mcp")).status_code, 401)
        result = await self.client.get("/mcp", headers=self.auth)
        self.assertEqual((result.status_code, result.json()), (200, {"mcp_fixture": True}))
        self.mcp.assert_awaited_once()
