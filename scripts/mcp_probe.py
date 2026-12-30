"""Probe the Stage 1 loopback server and check its reviewed tool manifest."""
import argparse
import http.client
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / 'docs/DESKTOP_TOUCH_TOOLS.json'
PROTOCOL = '2025-11-25'


class Client:
    def __init__(self):
        self.headers = {'Accept': 'application/json, text/event-stream',
                        'Content-Type': 'application/json'}
        self.sequence = self.size = self.chars = 0
        self.response_sizes = []

    def request(self, method, params, *, notification=False):
        message = {'jsonrpc': '2.0', 'method': method, 'params': params}
        if not notification:
            self.sequence += 1
            message['id'] = self.sequence
        conn = http.client.HTTPConnection('127.0.0.1', 23847, timeout=30)
        try:
            conn.request('POST', '/mcp', json.dumps(message), self.headers)
            with conn.getresponse() as response:
                if notification and response.status == 202 and not response.read():
                    return
                if notification or response.status != 200:
                    raise RuntimeError(f'{method}: HTTP {response.status}')
                session = response.getheader('Mcp-Session-Id')
                if method == 'initialize' and session:
                    self.headers['Mcp-Session-Id'] = session
                kind = response.headers.get_content_type()
                if kind == 'text/event-stream':
                    reply = self._event(response)
                elif kind == 'application/json':
                    raw = response.read()
                    self._response(len(raw))
                    reply = json.loads(self._count(raw))
                else:
                    raise RuntimeError('Unexpected MCP media type')
                if reply.get('jsonrpc') != '2.0' or reply.get('id') != self.sequence or 'error' in reply:
                    raise RuntimeError(f'{method}: invalid or error RPC response')
                return reply['result']
        finally:
            conn.close()

    def _count(self, raw):
        self.size += len(raw)
        text = raw.decode('utf-8')
        self.chars += len(text)
        return text

    def _response(self, size):
        # _count also sees local helper output and individual SSE lines.
        # Neither is an MCP response boundary.
        self.response_sizes.append(size)
        if size > 8000:
            print(f'FLAG: MCP response exceeds 8000 bytes: {size} B', flush=True)

    def _event(self, response):
        data = []
        size = 0
        for raw in response:
            size += len(raw)
            line = self._count(raw).rstrip('\r\n')
            if line.startswith('data:'):
                data.append(line[5:].removeprefix(' '))
            elif not line:
                event_size, size = size, 0
                body = '\n'.join(data)
                data.clear()
                if body:
                    event = json.loads(body)
                    if event.get('id') == self.sequence:
                        self._response(event_size)
                        return event
        raise RuntimeError('Missing MCP response event')

    def initialize(self):
        info = self.request('initialize', {'protocolVersion': PROTOCOL, 'capabilities': {},
                                            'clientInfo': {'name': 'rustpilot-stage1', 'version': '1'}})
        if info['protocolVersion'] not in (PROTOCOL, '2025-06-18', '2025-03-26') or 'tools' not in info['capabilities']:
            raise RuntimeError('Incompatible server')
        self.headers['MCP-Protocol-Version'] = info['protocolVersion']
        self.request('notifications/initialized', {}, notification=True)
        return info

    def tools(self):
        page = self.request('tools/list', {})
        while cursor := page.pop('nextCursor', None):
            more = self.request('tools/list', {'cursor': cursor})
            page['tools'].extend(more['tools'])
            page['nextCursor'] = more.get('nextCursor')
        if not page['tools']:
            raise RuntimeError('Empty tool manifest')
        return page

    def call(self, name, **arguments):
        result = self.request('tools/call', {'name': name, 'arguments': arguments})
        if result.get('isError'):
            raise RuntimeError(f'{name} reported a tool error')
        return result['content']

    def close(self):
        if 'Mcp-Session-Id' in self.headers:
            conn = http.client.HTTPConnection('127.0.0.1', 23847, timeout=5)
            try:
                conn.request('DELETE', '/mcp', headers=self.headers)
                with conn.getresponse() as response:
                    if response.status not in (200, 202, 204, 405):
                        raise RuntimeError('Session cleanup failed')
            finally:
                conn.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--refresh-manifest', action='store_true',
                        help='intentionally regenerate the reviewed tool manifest')
    args = parser.parse_args()

    if not args.refresh_manifest:
        try:
            expected = json.loads(MANIFEST.read_text(encoding='utf-8'))
        except (OSError, ValueError) as error:
            raise SystemExit(f'Cannot read the reviewed tool manifest at {MANIFEST}: {error}') from None

    client = Client()
    try:
        server = client.initialize()
        manifest = client.tools()
    finally:
        client.close()

    if args.refresh_manifest:
        MANIFEST.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
        status = 'manifest refreshed; review the changes'
    elif manifest != expected:
        raise SystemExit('Live tool manifest differs from the reviewed snapshot; no files changed. '
                         'Use --refresh-manifest only for intentional regeneration and review.')
    else:
        status = 'reviewed manifest matched'
    print(f"{server['protocolVersion']}: {len(manifest['tools'])} tools; {status}")


if __name__ == '__main__':
    main()
