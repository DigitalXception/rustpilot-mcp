// Private MCP child. Use the pinned native binding and (for window lists)
// its Win32 enumerator, never the desktop-touch UIA bridge or OCR fallback.
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';

let native;
try {
    ({ nativeUia: native } = await import(pathToFileURL(process.argv[2]).href));
} catch {
    // Missing/incompatible native installation is reported as no capability.
}
const available = ['uiaGetElements', 'uiaEngineEvidence', 'win32GetWindowThreadProcessId',
    'win32GetProcessIdentity'].every(key => typeof native?.[key] === 'function');

function processOf(hwnd) {
    const { processId, threadId } = native.win32GetWindowThreadProcessId(BigInt(hwnd));
    if (!processId || !threadId) throw new Error();
    const { pid, processStartTimeMs, processName } = native.win32GetProcessIdentity(processId);
    if (pid !== processId || !Number.isFinite(processStartTimeMs) || processStartTimeMs <= 0
            || typeof processName !== 'string' || !processName
            || /^key-locker(?:\.exe)?$/i.test(processName)) throw new Error();
    return { id: `${processId}:${threadId}:${processStartTimeMs}`, processName };
}

async function windows() {
    // desktop_state.visibleWindows in 2.4.6 is just a count. Don't use
    // desktop_discover to enumerate HWNDs: that also observes UI content.
    const url = new URL('./win32.js', pathToFileURL(process.argv[2]));
    const { enumWindowsInZOrder } = await import(url.href);
    const visibleWindows = [];
    let focusedWindow;
    for (const win of enumWindowsInZOrder()) {
        if (win.isCloaked || win.isMinimized) continue;
        const hwnd = String(win.hwnd);
        try {
            const row = { hwnd, title: win.title, processName: processOf(hwnd).processName };
            visibleWindows.push(row);
            if (win.isActive) focusedWindow = row;
        } catch { /* Never identify an excluded or unverifiable window. */ }
    }
    return { visibleWindows, focusedWindow };
}

async function observe(hwnd) {
    if (!available || typeof hwnd !== 'string' || !/^[1-9][0-9]{0,19}$/.test(hwnd)
            || BigInt(hwnd) >= 2n ** 64n) throw new Error();
    const expected = processOf(hwnd).id;
    const before = native.uiaEngineEvidence();
    const tree = await native.uiaGetElements({ hwnd, windowTitle: '', maxDepth: 8, maxElements: 120,
        fetchValues: false, readBodyText: false });
    const after = native.uiaEngineEvidence();
    if (processOf(hwnd).id !== expected || after.uiaCoreLoaded !== true
            || !['tasksSent', 'tasksDone'].every(k => Number.isSafeInteger(before[k])
                && Number.isSafeInteger(after[k]) && after[k] > before[k])
            || tree?.windowHwnd !== hwnd || typeof tree.windowTitle !== 'string'
            || !Array.isArray(tree.elements) || !tree.elements.length || tree.elements.length > 120) throw new Error();
    const elements = tree.elements.map(({ name, controlType, automationId }) => {
        if (![name, controlType, automationId].every(value => typeof value === 'string')) throw new Error();
        return { name, controlType, automationId };
    });
    return { window: { hwnd, title: tree.windowTitle }, elements,
        provenance: { engine: 'rust-uia', fresh: true } };
}

let phase = 0;
for await (const line of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
    const msg = JSON.parse(line); // Only the aggregator holds the input pipe.
    if (msg.jsonrpc !== '2.0') break;
    const send = body => process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, ...body }) + '\n');
    if (phase === 0 && msg.method === 'initialize' && msg.params?.protocolVersion === '2025-11-25') {
        send({ result: { protocolVersion: msg.params.protocolVersion,
            serverInfo: { name: 'rustpilot-native-uia', version: '2.4.6' },
            capabilities: { tools: { nativeRead: available } } } });
        phase = 1;
    } else if (phase === 1 && msg.method === 'notifications/initialized' && msg.id === undefined) {
        phase = 2;
    } else if (phase === 2 && msg.method === 'tools/call'
            && ['native_uia_observe', 'native_windows'].includes(msg.params?.name)) {
        try {
            const data = msg.params.name === 'native_windows' ? await windows() : await observe(msg.params.arguments?.hwnd);
            send({ result: { content: [], structuredContent: data } });
        } catch {
            send({ error: { code: -32000, message: 'Native UIA read failed.' } });
        }
    } else {
        break;
    }
}
