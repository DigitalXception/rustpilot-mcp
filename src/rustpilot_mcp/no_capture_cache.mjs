// Node 22+ ESM hook and replacement for desktop-touch 2.4.6's single
// screenshot-cache module. Never open the index, create a file, or run GC.
let cache;
export function initialize(url) { cache = url; }
export async function resolve(specifier, context, nextResolve) {
    const result = await nextResolve(specifier, context);
    if (result.url === cache) return { url: import.meta.url, shortCircuit: true };
    if (/\/screenshot-cache\.js(?:[?#]|$)/i.test(result.url)) throw new Error('Unexpected capture module');
    return result;
}

// buildImageBlocks catches persistCapture failures and returns inline-only
// pixels. Resource/query/GC registrations still import the other symbols.
export const REF_URI_PREFIX = 'screenshot://by-ref/';
export class CaptureRefError extends Error {}
function unavailable() { throw new CaptureRefError(); }
export { unavailable as persistCapture, unavailable as readCaptureBytes,
    unavailable as readCaptureEntry, unavailable as queryCaptures,
    unavailable as gcCache, unavailable as envDefaultPolicy };
