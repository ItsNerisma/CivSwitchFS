/*
 * Deep read-fill probe: read the content storage far past the 96-MiB regime budget and report
 * the full yield curve while the storage stays open, then the instant the storage closes.
 *
 * Usage:
 *   npm run send -- --entry examples/probe-readfill-deep.mjs <console-ip>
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
const POLL_EVERY_BYTES = 0x800000;
const READ_CAP_BYTES = 0x20000000;

function levelText(counters) {
    const level = counters ? Number(counters[3]) : NaN;

    if (!Number.isFinite(level)) {
        return "unavailable";
    }

    return "0x" + level.toString(16);
}

export async function run() {
    await log("==========================");
    await log("Deep read-fill probe");
    await log("==========================");

    const rootSession = openFspSession();

    if (!rootSession) {
        await log("PROBE DEEP: no root session, aborting.");
        return;
    }

    const pktBuf = allocPage(0x2000);
    const readBuf = allocPage(READ_BLOCK_BYTES);

    if (!pktBuf || !readBuf) {
        closeHandle(rootSession);
        await log("PROBE DEEP: buffers, aborting.");
        return;
    }

    const baseline = readAllocationCounters(rootSession, pktBuf);
    const startLevel = Number(baseline?.[3]);

    await log("PROBE DEEP: baseline " + levelText(baseline) + " · cap " +
        READ_CAP_BYTES / 0x100000 + " MiB · poll every " + POLL_EVERY_BYTES / 0x100000 + " MiB.");

    const opened = openContentStorageDiagnostic(rootSession);

    if (!opened.handle) {
        closeHandle(rootSession);
        await log("PROBE DEEP: content storage open failed, aborting.");
        return;
    }

    const sized = ipcStorageGetSize(opened.handle);

    if (sized.error !== 0 || !Number.isFinite(sized.size)) {
        closeHandle(opened.handle);
        closeHandle(rootSession);
        await log("PROBE DEEP: GetSize failed (" + sized.error + "), aborting.");
        return;
    }

    const readBudget = Math.min(READ_CAP_BYTES, sized.size);
    let readBytes = 0;
    let level = startLevel;

    while (readBytes < readBudget) {
        const block = Math.min(READ_BLOCK_BYTES, readBudget - readBytes);
        const read = ipcStorageRead(opened.handle, readBytes, block, readBuf);

        if (read.error !== 0) {
            await log("PROBE DEEP: read error at 0x" + readBytes.toString(16) + " (" +
                read.error + "), stopping.");
            break;
        }

        readBytes += block;

        if (readBytes % POLL_EVERY_BYTES < READ_BLOCK_BYTES) {
            const after = readAllocationCounters(rootSession, pktBuf);
            const next = Number(after?.[3]);

            if (Number.isFinite(next)) {
                level = next;
            }

            await log("PROBE DEEP: " + Math.floor(readBytes / 0x100000) + " MiB read · level " +
                levelText(after) + " · drained " + (startLevel - level) + " bytes.");

            if (level <= 0) {
                await log("PROBE DEEP: level reached zero, stopping.");
                break;
            }
        }
    }

    const afterClose = (() => {
        closeHandle(opened.handle);

        const first = readAllocationCounters(rootSession, pktBuf);
        const second = readAllocationCounters(rootSession, pktBuf);

        return {first, second};
    })();

    await log("PROBE DEEP: verdict · read " + Math.floor(readBytes / 0x100000) + " MiB · open level " +
        "0x" + level.toString(16) + " · after close first=" + levelText(afterClose.first) +
        " second=" + levelText(afterClose.second) + ".");

    closeHandle(rootSession);
    await log("PROBE DEEP DONE");
}
