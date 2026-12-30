// Preload before the pinned Windows server imports any tools. A cache path
// override is NOT a retention policy: 2.4.6 probes alternate writable roots.
import { register } from 'node:module';
import { realpathSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import * as disabled from './no_capture_cache.mjs';

const cache = pathToFileURL(realpathSync('dist/engine/screenshot-cache.js')).href;
register(new URL('./no_capture_cache.mjs', import.meta.url), { data: cache });
// Refuse to initialize if the loader didn't redirect the actual release file.
if (await import(cache) !== disabled) throw new Error('Capture policy unavailable');
