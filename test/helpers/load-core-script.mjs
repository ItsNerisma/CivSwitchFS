// Load a classic (non-module) core script into a sandbox so its top-level
// `function`/`var` declarations become callable from a test.
//
// The core files under src/core (ipc/*, format.js, analysis/*) are concatenated
// into the loader's global scope by tools/bundle.mjs — they have no imports and
// rely on injected globals. We reproduce that by running each in a vm context
// seeded with a fake-memory runtime plus any extra stubs the test supplies.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { createFakeMemory } from "./fake-memory.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CORE_DIR = path.resolve(HERE, "../../src/core");

// Load one or more core scripts into a single shared context, in order, so a
// script may use functions defined by an earlier one (e.g. domain.js -> sendIPC
// from transport.js). `extraGlobals` overlays/stubs loader globals.
export function loadCoreScripts(relPaths, { memory, extraGlobals = {} } = {}) {
    const mem = memory ?? createFakeMemory();
    const sandbox = Object.assign({}, mem.globals, extraGlobals);
    sandbox.globalThis = sandbox;
    const context = vm.createContext(sandbox);
    for (const rel of relPaths) {
        const full = path.join(CORE_DIR, rel);
        const src = fs.readFileSync(full, "utf8");
        vm.runInContext(src, context, { filename: full });
    }
    return { context, mem };
}

export function loadCoreScript(relPath, opts) {
    return loadCoreScripts([relPath], opts);
}
