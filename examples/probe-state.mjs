/*
 * Read the three heap counters that describe the boot state (c3, c5, c9), twice with no
 * consumption in between, and close. No read-fill, no write, no attempt.
 *
 * Usage:
 *   npm run send -- --entry examples/probe-state.mjs <console-ip>
 */

import coreRuntime from "../src/core/runtime.mjs";

const { allocPage, closeHandle, log, openFspSession, readAllocationCounters } = coreRuntime;

function countersText(counters) {
    if (!counters) {
        return "unavailable";
    }

    return "c3=0x" + Number(counters[3]).toString(16) +
        " c5=0x" + Number(counters[5]).toString(16) +
        " c9=0x" + Number(counters[9]).toString(16);
}

export async function run() {
    await log("==========================");
    await log("Heap state probe");
    await log("==========================");

    const rootSession = openFspSession();

    if (!rootSession) {
        await log("PROBE STATE: no root session, aborting.");
        return;
    }

    const pktBuf = allocPage(0x2000);

    if (!pktBuf) {
        closeHandle(rootSession);
        await log("PROBE STATE: packet buffer unavailable, aborting.");
        return;
    }

    const first = readAllocationCounters(rootSession, pktBuf);
    const second = readAllocationCounters(rootSession, pktBuf);

    await log("PROBE STATE: first " + countersText(first) + ".");
    await log("PROBE STATE: second " + countersText(second) + ".");

    closeHandle(rootSession);
    await log("PROBE STATE DONE");
}
