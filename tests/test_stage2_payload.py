"""Inert, real transport tests: no real UI, desktop runtime, clipboard or tunnel."""

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import anyio

from rustpilot_mcp.blind_gate import ResultScrubber, UnsafeOutput
from rustpilot_mcp.desktop_output import project
from rustpilot_mcp.upstream import NATIVE_TOOL, UpstreamError, _StdioSession
from test_stage2_boundary import BoundaryFixture, MCP, ROOT, child_env, free_fixture_port


# No static image on disk. Construct a synthetic 1x1 PNG only in process.
BACKEND = r'''
const { createInterface } = require('node:readline');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const env = process.env;
if (env.DESKTOP_TOUCH_DIAGNOSTIC_LOG_DISABLE !== '1' || env.DESKTOP_TOUCH_MEMORY_PERSIST !== '0'
    || env.DESKTOP_TOUCH_DISABLE_DIRTY_RECTS !== '1' || env.RUSTPILOT_MCP_HTTP_BEARER) process.exit(2);
function png() {
  const word = n => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
  const chunk = (kind, data) => { const payload = Buffer.concat([Buffer.from(kind), data]);
    return Buffer.concat([word(data.length), payload, word(zlib.crc32(payload))]); };
  return Buffer.concat([Buffer.from([137,80,78,71,13,10,26,10]),
    chunk('IHDR', Buffer.concat([word(1),word(1),Buffer.from([8,2,0,0,0])])),
    chunk('IDAT',zlib.deflateSync(Buffer.from([0,1,2,3]))), chunk('IEND',Buffer.alloc(0))]);
}
const bad = 'dummy-omitted-channel';
const text = data => ({ type: 'text', text: JSON.stringify(data) });
let calls = 0;
createInterface({input: process.stdin}).on('line', async line => {
  const { id, method, params } = JSON.parse(line);
  if (id === undefined) return;
  const send = result => process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id, result }) + '\n');
  if (method === 'initialize') return send({protocolVersion: params.protocolVersion, capabilities: {tools:{}},
    serverInfo: { name: 'desktop-touch', version: '2.4.6' }});
  const {name, arguments: args} = params;
  const {hwnd} = args;
  calls++;
  if (name === 'screenshot') {
    if (calls !== 1) process.exit(3);
    if (args.detail === 'ocr' && args.ocrFallback === 'never') return send({content:[text({windowTitle:'dummy',
      origin:{x:0,y:0,more:bad}, wordCount:1, words:[{text:'word',clickAt:{x:2,y:3},extra:bad}], extra:bad})]});
    if (args.detail !== 'image' || args.mode !== 'background' || args.confirmImage !== true) process.exit(4);
    const cache = await import('./engine/screenshot-cache.js');
    const bytes = png();
    try { cache.persistCapture(bytes, {}); process.exit(5); }
    catch (err) { if (!(err instanceof cache.CaptureRefError)) process.exit(6); }
    if (hwnd === '46') return process.stdout.write(JSON.stringify({jsonrpc:'2.0',id,error:{code:-32000,message:bad}})+'\n');
    if (hwnd === '50') { setInterval(()=>{}, 1000); return; }
    if (hwnd === '51') fs.writeFileSync(path.join(env.DESKTOP_TOUCH_MCP_HOME,'unowned'), 'keep');
    if (hwnd === '52') process.exit(7);
    const capture = {window:{hwnd:hwnd === '53' ? '99' : hwnd,title:'dummy',extra:bad},width:1,height:1,
                     captureSource:'printwindow',mimeType:'image/png',extra:bad};
    if (hwnd === '48') capture.captureId = bad;
    const image = {type:'image',data:hwnd === '47' ? 'invalid' : bytes.toString('base64'),mimeType:'image/png'};
    const content = [image,{type:'text',text:bad},text({hints:{captureBlocked:hwnd === '49',warnings:[bad]}}),text({capture})];
    if (hwnd === '54') content.push({type:'resource_link',uri:'screenshot://by-ref/dummy',name:bad});
    return send({content});
  }
  if (name === 'terminal') {
    const data = {ok:true, hwnd:args.paneId, output:args.paneId === '99' ? {hidden:bad} : 'dummy output',
      completion:{reason:'pattern_matched', elapsedMs:9, matchedPattern:bad}, outputIntegrity:'ok', hints:bad, extra:bad};
    return send({content:[text(data),text({diagnostic:bad})],structuredContent:data});
  }
  if (name === 'run_macro') {
    const results = args.steps.map(({tool},step) => ({step,tool,ok:true,extra:bad,text:[JSON.stringify(
      tool === 'desktop_state' ? {visibleWindows:2,focusedElement:{value:bad}} : {ok:true,echo:bad})]}));
    return send({content:[text({results,steps_total:results.length,steps_completed:results.length,extra:bad})]});
  }
  if (name === 'keyboard') return send({content:[text({ok:true,echo:bad,text:bad})]});
  if (name === 'focus_window') return send({content:[{type:'text',text:bad}]});
  send({isError:true,content:[text({ok:false,message:bad})]});
});
'''


class Payload(BoundaryFixture):
    def setUp(self):
        super().setUp()
        (self.release / 'dist' / 'index.js').write_text(BACKEND, encoding='utf-8')
        (self.release / 'dist' / 'engine' / 'win32.js').write_text('''
export function enumWindowsInZOrder() {
    return [{hwnd:41n,title:'visible',isActive:true,untrusted:'dummy-omitted-channel'},
            {hwnd:42n,title:'dummy-omitted-channel',isCloaked:true}];
}
''', encoding='utf-8')

    def test_wire_contract(self):
        from test_stage2_aggregator import TOOL_CONTRACT, assert_public_contract

        with self.server(self.release):
            mcp = MCP(self, self.port)
            tools = mcp.rpc('tools/list', {})['tools']
            self.assertCountEqual([t['name'] for t in tools], TOOL_CONTRACT)
            for tool in tools:
                assert_public_contract(tool)
                self.assertNotIn('outputSchema', tool)
            schemas = sum(len(json.dumps(t['inputSchema'], separators=(',', ':')).encode()) for t in tools)
            self.assertEqual(len(tools), 14)
            self.assertLessEqual(mcp.sizes[-1], 8000)
            self.assertLess(schemas, 3000)
            self.assertEqual(self.result(mcp.call('vault_list')), {'ok': True, 'entries': []})
            read = self.result(mcp.call('desktop_observe', hwnd='41'))
            self.assertEqual(read['provenance'], {'engine': 'rust-uia', 'fresh': True})
            self.error(mcp.call('desktop_screenshot', hwnd='41'), 'UNKNOWN_TOOL')
            self.error(mcp.call('desktop_observe', mode='image'), 'INVALID_ARGUMENTS')
            shot = mcp.call('desktop_observe', hwnd='00045', mode='image')
            self.assertEqual(len(shot['content']), 1)
            block = shot['content'][0]
            self.assertTrue(block.keys() == {'type', 'mimeType', 'data'} and block['type'] == 'image'
                            and block['mimeType'] == 'image/png' and bool(block['data']))
            self.assertTrue(shot['structuredContent'] == {'capture': {'window': {'hwnd': '45', 'title': 'dummy'},
                            'width': 1, 'height': 1, 'captureSource': 'printwindow'}})
            self.assertTrue('dummy-omitted-channel' not in json.dumps(shot))
            self.assertFalse(list(self.directory.glob('rustpilot-desktop-*')))
            ocr = self.result(mcp.call('desktop_observe', hwnd='45', mode='ocr'))
            self.assertEqual(ocr, {'windowTitle': 'dummy', 'origin': {'x': 0, 'y': 0}, 'wordCount': 1,
                                   'words': [{'text': 'word', 'clickAt': {'x': 2, 'y': 3}}]})
            self.assertFalse(list(self.directory.glob('rustpilot-desktop-*')))
            self.result(mcp.call('blind_mode_enter', reason='dummy'))
            self.error(mcp.call('desktop_observe', hwnd='45', mode='image'), 'BLIND_MODE_ACTIVE')
            self.error(mcp.call('desktop_screenshot'), 'BLIND_MODE_ACTIVE')
            self.assertEqual(self.result(mcp.call('blind_mode_status'))['upstream_dispatch_count'], 3)
            labels = 'tools/list vault_list text unknown invalid PNG OCR enter blind retired status'.split()
            sizes = ' '.join(f'{label}={size}' for label, size in zip(labels, mcp.sizes, strict=True))
            print(f'HTTP JSON-RPC bytes: {sizes}; {len(tools)} input schemas={schemas}', flush=True)

    def test_private_and_macro_allowlists(self):
        with self.server(self.release):
            mcp = MCP(self, self.port)
            listing = self.result(mcp.call('desktop_windows'))
            row = {'hwnd': '41', 'title': 'visible', 'processName': 'dummy'}
            self.assertEqual(listing, {'visibleWindows': [row], 'focusedWindow': row})
            reply = self.result(mcp.call('desktop_terminal', command='dummy', pane_id='41'))
            self.assertEqual(reply, {'hwnd': '41', 'ok': True, 'output': 'dummy output', 'outputIntegrity': 'ok',
                                     'completion': {'reason': 'pattern_matched', 'elapsedMs': 9}})
            self.error(mcp.call('desktop_terminal', command='dummy', pane_id='99'), 'OUTPUT_BLOCKED')
            self.error(mcp.call('desktop_windows', action='focus', hwnd='41'), 'OUTPUT_BLOCKED')
            params = {'hwnd': '41', 'text': 'dummy'}
            self.assertEqual(self.result(mcp.call('desktop_action', action='type', params=params)), {'ok': True})
            before = self.result(mcp.call('blind_mode_status'))['upstream_dispatch_count']
            for tool in ('screenshot', 'desktop_screenshot', 'run_macro'):
                shot = {'tool': tool, 'params': {'hwnd': '45', 'detail': 'image'}}
                self.error(mcp.call('desktop_batch', steps=[shot]), 'INVALID_ARGUMENTS')
            self.assertEqual(self.result(mcp.call('blind_mode_status'))['upstream_dispatch_count'], before)
            steps = [{'tool': 'keyboard', 'params': {**params, 'action': 'type'}}, {'tool': 'desktop_state', 'params': {}}]
            batch = self.result(mcp.call('desktop_batch', steps=steps))
            self.assertEqual(batch['results'][0]['result'], {'ok': True})
            self.assertEqual(batch['results'][1]['result'], {'visibleWindows': 2})
            self.assertNotIn('dummy-omitted-channel', json.dumps(batch))

    def test_capture_failure_cleanup_and_restart(self):
        sibling = self.directory / 'rustpilot-desktop-not-owned'
        sibling.mkdir()
        marker = sibling / 'unrelated'
        marker.write_text('keep')
        with self.server(self.release):
            mcp = MCP(self, self.port)
            for hwnd in ('46', '47', '48', '49', '53', '54', '52'):
                error = {'46': 'UPSTREAM_ERROR', '52': 'DESKTOP_STATE_UNCERTAIN'}.get(hwnd, 'OUTPUT_BLOCKED')
                reply = mcp.call('desktop_observe', hwnd=hwnd, mode='image')
                self.error(reply, error)
                self.assertTrue('dummy-omitted-channel' not in json.dumps(reply))
                self.assertEqual(list(self.directory.glob('rustpilot-desktop-*')), [sibling])
            self.error(mcp.call('desktop_observe', hwnd='45'), 'DESKTOP_STATE_UNCERTAIN')
        self.port = free_fixture_port()
        with self.server(self.release):
            mcp = MCP(self, self.port)
            reply = mcp.call('desktop_observe', hwnd='45', mode='image')
            self.assertFalse(reply['isError'])
            self.assertEqual(list(self.directory.glob('rustpilot-desktop-*')), [sibling])
            self.assertEqual(marker.read_text(), 'keep')

    def test_timeout_closes_and_quarantines(self):
        self.fixture_timeout = 0.6
        with self.server(self.release):
            mcp = MCP(self, self.port)
            self.error(mcp.call('desktop_observe', hwnd='50', mode='image'), 'DESKTOP_STATE_UNCERTAIN')
            self.assertFalse(list(self.directory.glob('rustpilot-desktop-*')))
            self.error(mcp.call('blind_mode_enter', reason='dummy'), 'DESKTOP_STATE_UNCERTAIN')
            self.assertEqual(self.result(mcp.call('blind_mode_status'))['upstream_dispatch_count'], 1)

    def test_missing_cache_policy_refuses_startup_without_dispatch(self):
        (self.release / 'dist/engine/screenshot-cache.js').unlink()
        with self.server(self.release):
            mcp = MCP(self, self.port)
            self.error(mcp.call('desktop_observe', hwnd='45', mode='image'), 'UPSTREAM_ERROR')
            self.assertEqual(self.result(mcp.call('blind_mode_status'))['upstream_dispatch_count'], 0)
            self.assertFalse(list(self.directory.glob('rustpilot-desktop-*')))

    def test_unexpected_files_are_not_deleted_or_ignored(self):
        with self.server(self.release):
            mcp = MCP(self, self.port)
            self.error(mcp.call('desktop_observe', hwnd='51', mode='image'), 'DESKTOP_STATE_UNCERTAIN')
            marker, = self.directory.glob('rustpilot-desktop-*/unowned')
            self.assertEqual(marker.read_text(), 'keep')
            self.error(mcp.call('desktop_observe', hwnd='45'), 'DESKTOP_STATE_UNCERTAIN')


class ProjectedResults(unittest.TestCase):
    def test_typed_fields_then_redaction(self):
        dummy = '{"synthetic":"known"}'
        scrub = ResultScrubber(lambda text: text.replace(dummy, '[REDACTED]'), desktop_output=True)
        data = {'window': {'hwnd': '41', 'title': dummy, 'path': 'omit'},
                'provenance': {'engine': 'rust-uia', 'fresh': True, 'diagnostic': 'omit'},
                'elements': [{'name': 'useful', 'controlType': 'Button', 'automationId': '', 'value': 'omit'}]}
        clean = scrub.approved(project(NATIVE_TOOL, {'hwnd': '41'}, data, scrub))
        self.assertEqual(clean['window'], {'hwnd': '41', 'title': '[REDACTED]'})
        self.assertNotIn('omit', json.dumps(clean))
        data['elements'][0]['name'] = {'name': 'not a string'}
        with self.assertRaises(UnsafeOutput):
            project(NATIVE_TOOL, {'hwnd': '41'}, data, scrub)
        with self.assertRaises(UnsafeOutput):
            scrub.approved({'title': 'screenshot://by-ref/dummy'})

    def test_only_typed_vault_metadata(self):
        from unittest.mock import patch
        from rustpilot_mcp import server

        scrub = ResultScrubber(lambda text: text)
        row = {'ok': True, 'name': 'fixture', 'length': 4, 'last4': '****', 'service': 'dummy',
               'created_at': 'fixture-time', 'updated_at': 'fixture-time', 'omit': 'unapproved'}
        with patch.object(server, '_scrubber', return_value=scrub):
            result = server._vault_result(row, capture=True)
            self.assertEqual(result.content, [])
            self.assertNotIn('omit', result.structured_content)
            for mutation in ({'length': '4'}, {'last4': 'abcd'}, {'service': {'injected': True}}):
                with self.assertRaises(UnsafeOutput):
                    server._vault_result({**row, **mutation}, capture=True)

    def test_macro_rejects_unverified_success(self):
        scrub = ResultScrubber(lambda text: text, desktop_output=True)
        params = {'steps': [{'tool': 'keyboard', 'params': {}}]}
        row = {'step': 0, 'tool': 'keyboard', 'ok': True}
        for text in ('non-JSON failure', '{"ok":false}', '{"ok":1}', '{"ok":true,"ok":true}'):
            data = {'steps_completed': 1, 'steps_total': 1, 'results': [{**row, 'text': [text]}]}
            with self.assertRaises(UnsafeOutput):
                project('run_macro', params, data, scrub)

    def test_replaced_empty_directory_is_not_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / 'owned'
            directory.mkdir()
            session = _StdioSession()
            session.home = directory, directory.lstat()
            directory.rename(Path(tmp) / 'original')
            directory.mkdir()
            with self.assertRaises(UpstreamError):
                anyio.run(session.aclose)
            self.assertTrue(directory.is_dir())


RELEASE = ROOT / 'tmp/desktop-touch/releases/v2.4.6'


@unittest.skipUnless(sys.platform == 'win32' and shutil.which('node.exe') and (RELEASE / 'dist').is_dir(),
                     'optional offline check of the installed 2.4.6 pure response module')
class ReleasedEmitter(unittest.TestCase):
    def test_guard_prevents_real_emitter_writes(self):
        # Import only the reviewed pure JS composer (its sole import is the
        # cache), never index.js, the native engine, or any desktop handler.
        emitter = RELEASE / 'dist/tools/screenshot-response.js'
        self.assertEqual(hashlib.sha256(emitter.read_bytes()).hexdigest(),
                         '678d92dbae8f7be479527edb5d259190e2c193b9cecde769ec39140eb74e47ee')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = child_env(root, RELEASE)
            env.update(DESKTOP_TOUCH_MCP_HOME=tmp, DESKTOP_TOUCH_SCREENSHOTS_DIR=str(root / 'explicit'))
            guard = (ROOT / 'src/rustpilot_mcp/capture_guard.mjs').as_uri()
            script = '''
import { buildImageBlocks } from './dist/tools/screenshot-response.js';
for (const wantInline of [true,false]) {
  const reply = buildImageBlocks({ base64: 'AA==', mimeType:'image/png', width:1, height:1, wantInline });
  if (!reply.warning || reply.captureId || reply.uri || reply.blocks.length !== 1 || reply.blocks[0].type !== 'image')
    process.exit(2);
}
'''
            proc = subprocess.run(['node', '--import', guard, '--input-type=module', '-e', script], cwd=RELEASE,
                                  env=env, capture_output=True, timeout=10)
            self.assertEqual(proc.returncode, 0)
            self.assertFalse(proc.stdout or proc.stderr)
            self.assertFalse(list(root.iterdir()))
