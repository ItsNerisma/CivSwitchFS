/*
 * Measure how long a read-fill drain survives after the content storage closes.
 *
 * The regime gate used to read, settle, then write-park. On a boot with parking history the
 * settle rebounds to the starting level, but it is not yet known whether the close itself
 * returns the pages or whether the game reclaims them afterwards. This probe reads 64 MiB,
 * reads the level while the storage is open, closes it, and samples the level immediately and
 * after short delays. Read-only on the filesystem: no write, no commit, no attempt.
 *
 * Usage:
 *   npm run send -- --entry examples/probe-readfill-persist.mjs <console-ip>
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
const READ_CAP_BYTES = 0x4000000;

function levelText(counters) {
    const level = counters ? Number(counters[3]) : NaN;

    if (!Number.isFinite(level)) {
        return "unavailable";
    }

    return "0x" + level.toString(16);
}

function delay(ms) {
    return new Promise(resolve => globalThis.setTimeout(resolve, ms));
}

async function sampleLevel(rootSession, pktBuf, label) {
    const first = readAllocationCounters(rootSession, pktBuf);
    const second = readAllocationCounters(rootSession, pktBuf);

    await log("PROBE PERSIST: " + label + " · first=" + levelText(first) + " · second=" +
        levelText(second) + ".");
}

export async function run() {
    await log("==========================");
    await log("Read-fill persistence probe");
    await log("==========================");

    const rootSession = openFspSession();

    if (!rootSession) {
        await log("PROBE PERSIST: no root session, aborting.");
        return;
    }

    const pktBuf = allocPage(0x2000);
    const readBuf = allocPage(READ_BLOCK_BYTES);

    if (!pktBuf || !readBuf) {
        closeHandle(rootSession);
        await log("PROBE PERSIST: buffers, aborting.");
        return;
    }

    await sampleLevel(rootSession, pktBuf, "baseline");

    const opened = openContentStorageDiagnostic(rootSession);

    await log("PROBE PERSIST: open transport=" + opened.transport + " result=" + opened.result +
        " handle=0x" + (opened.handle >>> 0).toString(16) + ".");

    if (!opened.handle) {
        closeHandle(rootSession);
        await log("PROBE PERSIST: content storage open failed, aborting.");
        return;
    }

    const sized = ipcStorageGetSize(opened.handle);

    if (sized.error !== 0 || !Number.isFinite(sized.size)) {
        closeHandle(opened.handle);
        closeHandle(rootSession);
        await log("PROBE PERSIST: GetSize failed (" + sized.error + "), aborting.");
        return;
    }

    const readBudget = Math.min(READ_CAP_BYTES, sized.size);
    let readBytes = 0;

    while (readBytes < readBudget) {
        const block = Math.min(READ_BLOCK_BYTES, readBudget - readBytes);
        const read = ipcStorageRead(opened.handle, readBytes, block, readBuf);

        if (read.error !== 0) {
            await log("PROBE PERSIST: read error at 0x" + readBytes.toString(16) + " (" +
                read.error + "), stopping.");
            break;
        }

        readBytes += block;

        if (readBytes % POLL_EVERY_BYTES < READ_BLOCK_BYTES) {
            const after = readAllocationCounters(rootSession, pktBuf);

            await log("PROBE PERSIST: " + Math.floor(readBytes / 0x100000) + " MiB read · level " +
                levelText(after) + ".");
        }
    }

    await sampleLevel(rootSession, pktBuf, "open after " + Math.floor(readBytes / 0x100000) + " MiB");

    closeHandle(opened.handle);
    await sampleLevel(rootSession, pktBuf, "just closed");

    await delay(100);
    await sampleLevel(rootSession, pktBuf, "closed +100 ms");

    await delay(400);
    await sampleLevel(rootSession, pktBuf, "closed +500 ms");

    await delay(1000);
    await sampleLevel(rootSession, pktBuf, "closed +1.5 s");

    closeHandle(rootSession);
    await log("PROBE PERSIST DONE");
}
