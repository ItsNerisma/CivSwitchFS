/*
 * Probe the class-51 slab boundaries by opening content storages one at a time.
 *
 * Usage:
 *   npm run send -- --save-logs --entry examples/probe-storage-slab.mjs 192.168.0.13
 *
 * Every OpenContentStorage consumes a class-51 chunk and charges c5 by 0x1b30.
 * This probe opens up to MAX_STORAGES handles, records the full 16-counter vector
 * and wall time after each open and after a first 16-byte read, then closes the
 * handles one by one and records the return path. It writes nothing and touches
 * no production code.
 */

import coreRuntime from "../src/core/runtime.mjs";

const {
    allocPage,
    closeHandle,
    ipcStorageRead,
    log,
    openContentStorageDiagnostic,
    openFspSession,
    readAllocationCounters
} = coreRuntime;

const MAX_STORAGES = 24;
const READ_BYTES = 16;
const READ_AFTER_OPEN = true;

function vectorText(counters) {
    if (!Array.isArray(counters)) {
        return "unavailable";
    }

    return counters.map(value => value.toString(16)).join(",");
}

function compactText(counters) {
    if (!Array.isArray(counters)) {
        return "c3=unavailable c5=unavailable c7=unavailable c9=unavailable";
    }

    return "c3=0x" + Number(counters[3]).toString(16) +
        " c5=0x" + Number(counters[5]).toString(16) +
        " c7=0x" + Number(counters[6]).toString(16) +
        " c9=0x" + Number(counters[9]).toString(16);
}

function signedHex(delta) {
    if (delta === 0) {
        return "0x0";
    }

    if (delta < 0) {
        return "-0x" + (-delta).toString(16);
    }

    return "+0x" + delta.toString(16);
}

function deltaText(before, after) {
    if (!Array.isArray(before) || !Array.isArray(after)) {
        return "delta=unavailable";
    }

    const parts = [];

    for (let index = 0; index < after.length; index++) {
        const delta = Number(after[index] || 0) - Number(before[index] || 0);

        if (delta !== 0) {
            parts.push("c" + index + "=" + signedHex(delta));
        }
    }

    if (!parts.length) {
        return "delta=none";
    }

    return "delta=" + parts.join(" ");
}

function validCounters(counters) {
    return Array.isArray(counters) && counters.length === 16;
}

export async function run() {
    await log("==========================");
    await log("Class-51 storage slab probe");
    await log("==========================");

    const rootSession = openFspSession();

    if (!rootSession) {
        await log("PROBE STORAGE: no root session, aborting.");
        return;
    }

    const pktBuf = allocPage(0x2000);
    const readBuf = allocPage(0x1000);

    if (!pktBuf || !readBuf) {
        closeHandle(rootSession);
        await log("PROBE STORAGE: buffers unavailable, aborting.");
        return;
    }

    const baseline = readAllocationCounters(rootSession, pktBuf);

    if (!validCounters(baseline)) {
        closeHandle(rootSession);
        await log("PROBE STORAGE: baseline counters unavailable, aborting.");
        return;
    }

    await log("PROBE STORAGE: baseline " + compactText(baseline) +
        " · vector=" + vectorText(baseline));

    const handles = [];
    let previous = baseline;

    for (let index = 0; index < MAX_STORAGES; index++) {
        const startedAt = Date.now();
        const opened = openContentStorageDiagnostic(rootSession);
        const elapsedMs = Date.now() - startedAt;

        if (!opened.handle) {
            await log("PROBE STORAGE: open " + (index + 1) + " failed · transport=0x" +
                (opened.transport >>> 0).toString(16) + " result=0x" +
                (opened.result >>> 0).toString(16) + " · stopping.");
            break;
        }

        handles.push(opened.handle);

        const afterOpen = readAllocationCounters(rootSession, pktBuf);

        await log("PROBE STORAGE: open " + (index + 1) + " · handle=0x" +
            (opened.handle >>> 0).toString(16) + " · ms=" + elapsedMs +
            " · " + compactText(afterOpen) + " · " + deltaText(previous, afterOpen));

        if (!validCounters(afterOpen)) {
            await log("PROBE STORAGE: counters unavailable after open " + (index + 1) +
                " · stopping.");
            break;
        }

        previous = afterOpen;

        if (READ_AFTER_OPEN) {
            const readStartedAt = Date.now();
            const readResult = ipcStorageRead(opened.handle, 0, READ_BYTES, readBuf);
            const readElapsedMs = Date.now() - readStartedAt;
            const afterRead = readAllocationCounters(rootSession, pktBuf);

            await log("PROBE STORAGE: read " + (index + 1) + " · error=0x" +
                (readResult.error >>> 0).toString(16) + " · ms=" + readElapsedMs +
                " · " + compactText(afterRead) + " · " + deltaText(previous, afterRead));

            if (validCounters(afterRead)) {
                previous = afterRead;
            }
        }
    }

    await log("PROBE STORAGE: opened=" + handles.length +
        " · vector=" + vectorText(previous));

    for (let index = handles.length - 1; index >= 0; index--) {
        const startedAt = Date.now();
        closeHandle(handles[index]);
        const elapsedMs = Date.now() - startedAt;
        const afterClose = readAllocationCounters(rootSession, pktBuf);

        await log("PROBE STORAGE: close " + (index + 1) + " · handle=0x" +
            (handles[index] >>> 0).toString(16) + " · ms=" + elapsedMs +
            " · " + compactText(afterClose) + " · " + deltaText(previous, afterClose));

        if (validCounters(afterClose)) {
            previous = afterClose;
        }
    }

    await log("PROBE STORAGE: final " + compactText(previous) +
        " · vector=" + vectorText(previous));

    closeHandle(rootSession);
    await log("PROBE STORAGE DONE");
}
