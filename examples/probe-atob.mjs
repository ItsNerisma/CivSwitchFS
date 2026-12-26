// Report whether GameFace exposes atob, and whether it decodes a sample.
// No save write, no image insertion, no event handler, no exploit call.
//
// Usage:
//   npm run send -- --entry examples/probe-atob.mjs <console-ip>

import coreRuntime from "../src/core/runtime.mjs";

const { log } = coreRuntime;

export async function run() {
    await log("ATOB PROBE: typeof atob=" + typeof atob);
    await log("ATOB PROBE: typeof window.atob=" + typeof window.atob);
    await log("ATOB PROBE: typeof globalThis.atob=" + typeof globalThis.atob);

    if (typeof globalThis.atob === "function") {
        try {
            await log("ATOB PROBE: atob('QUJD')=" + globalThis.atob("QUJD"));
        } catch (error) {
            await log("ATOB PROBE: atob error=" + String(error?.message || error));
        }
    } else {
        await log("ATOB PROBE: atob missing");
    }

    await log("ATOB PROBE DONE");
}
