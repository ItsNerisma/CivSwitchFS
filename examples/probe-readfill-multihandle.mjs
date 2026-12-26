/*
 * Read-fill capacity across several content-storage handles.
 *
 * One handle dropped c3 by exactly 0x34000 on several boots. This probe opens three handles,
 * fills each with a bounded read until its plateau, and samples after every fill and close, to
 * tell whether the cache budget is per handle or global to the buffer manager.
 *
 * Usage:
 *   npm run send -- --entry examples/probe-readfill-multihandle.mjs <console-ip>
 */

import coreRuntime from "../src/core/runtime.mjs";

const {
    allocPage,
    closeHandle,
    ipcStorageGetSize,
    ipcStorageRead,
    log,
    openContentStorageDiagnostic,
    openFspSession,
    readAllocationCounters
} = coreRuntime;

const READ_BLOCK_BYTES = 0x28000;
const POLL_EVERY_BYTES = 0x400000;
const READ_CAP_BYTES = 0x5000000;

function levelText(counters) {
    const level = counters ? Number(counters[3]) : NaN;

    if (!Number.isFinite(level)) {
        return "unavailable";
    }

    return "0x" + level.toString(16);
}

async function sample(rootSession, pktBuf, label) {
    const first = readAllocationCounters(rootSession, pktBuf);
    const second = readAllocationCounters(rootSession, pktBuf);

    await log("PROBE MULTI: " + label + " · first=" + levelText(first) + " · second=" +
        levelText(second) + ".");
}

export async function run() {
    await log("==========================");
    await log("Multi-handle read-fill probe");
    await log("==========================");

    const rootSession = openFspSession();

    if (!rootSession) {
        await log("PROBE MULTI: no root session, aborting.");
        return;
    }

    const pktBuf = allocPage(0x2000);
    const readBuf = allocPage(READ_BLOCK_BYTES);

    if (!pktBuf || !readBuf) {
        closeHandle(rootSession);
        await log("PROBE MULTI: buffers, aborting.");
        return;
    }

    await sample(rootSession, pktBuf, "baseline");

    const handles = [];

    for (let index = 0; index < 3; index++) {
        const opened = openContentStorageDiagnostic(rootSession);

        if (!opened.handle) {
            await log("PROBE MULTI: handle " + (index + 1) + " open failed, stopping.");
            break;
        }

        handles.push(opened.handle);

        const sized = ipcStorageGetSize(opened.handle);

        if (sized.error !== 0 || !Number.isFinite(sized.size)) {
            await log("PROBE MULTI: handle " + (index + 1) + " GetSize failed, stopping.");
            break;
        }

        const budget = Math.min(READ_CAP_BYTES, sized.size);
        let readBytes = 0;
        let level = null;
        let flatBytes = 0;

        while (readBytes < budget) {
            const block = Math.min(READ_BLOCK_BYTES, budget - readBytes);
            const read = ipcStorageRead(opened.handle, readBytes, block, readBuf);

            if (read.error !== 0) {
                await log("PROBE MULTI: handle " + (index + 1) + " read error at 0x" +
                    readBytes.toString(16) + " (" + read.error + ").");
                break;
            }

            readBytes += block;

            if (readBytes % POLL_EVERY_BYTES < READ_BLOCK_BYTES) {
                const after = readAllocationCounters(rootSession, pktBuf);
                const next = Number(after?.[3]);

                if (Number.isFinite(next)) {
                    if (level !== null && level - next < 0x1000) {
                        flatBytes += POLL_EVERY_BYTES;
                    } else {
                        flatBytes = 0;
                    }

                    level = next;
                }

                if (flatBytes >= 0x1000000) {
                    break;
                }
            }
        }

        await sample(rootSession, pktBuf, "after handle " + (index + 1) + " read " +
            Math.floor(readBytes / 0x100000) + " MiB");
    }

    while (handles.length > 0) {
        const handle = handles.pop();

        closeHandle(handle);
        await sample(rootSession, pktBuf, "closed handle, " + handles.length + " open");
    }

    closeHandle(rootSession);
    await log("PROBE MULTI DONE");
}
