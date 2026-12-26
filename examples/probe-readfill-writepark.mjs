/*
 * Does one write-park cycle while the read-fill storage is open pin any pages after it closes?
 *
 * Read to the floor, park one 7-MiB committed file while the content storage is still open,
 * then close it and sample c3. The write-park's committed metadata is expected to survive the
 * close; the question is whether it also drags any of the read cache into a permanent drain.
 *
 * Usage:
 *   npm run send -- --entry examples/probe-readfill-writepark.mjs <console-ip>
 */

import coreRuntime from "../src/core/runtime.mjs";

const {
    allocPage,
    closeHandle,
    cloneObject,
    getMountHandle,
    ipcCommitChecked,
    ipcCreateDirectory,
    ipcCreateFile,
    ipcDeleteDirectoryRecursivelyChecked,
    ipcStorageRead,
    ipcStorageGetSize,
    log,
    openContentStorageDiagnostic,
    openFspSession,
    readAllocationCounters,
    writeDirtyData
} = coreRuntime;

const READ_BLOCK_BYTES = 0x28000;
const POLL_EVERY_BYTES = 0x400000;
const READ_CAP_BYTES = 0x5000000;
const WRITE_BYTES = 0x700000;
const PROBE_DIR = "/NS2_PROBE";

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

function sample(rootSession, pktBuf, label) {
    const first = readAllocationCounters(rootSession, pktBuf);
    const second = readAllocationCounters(rootSession, pktBuf);

    return log("PROBE PARK: " + label + " · first=" + levelText(first) + " · second=" +
        levelText(second) + ".");
}

export async function run() {
    await log("==========================");
    await log("Read-fill + write-park probe");
    await log("==========================");

    const rootSession = openFspSession();

    if (!rootSession) {
        await log("PROBE PARK: no root session, aborting.");
        return;
    }

    const pktBuf = allocPage(0x2000);
    const readBuf = allocPage(READ_BLOCK_BYTES);
    const writeBuf = allocPage(WRITE_BYTES);
    const writePkt = allocPage(0x2000);
    const saveMount = getMountHandle("save");

    if (!pktBuf || !readBuf || !writeBuf || !writePkt) {
        closeHandle(rootSession);
        await log("PROBE PARK: buffers unavailable, aborting.");
        return;
    }

    if (!saveMount) {
        closeHandle(rootSession);
        await log("PROBE PARK: save mount unavailable, aborting.");
        return;
    }

    await sample(rootSession, pktBuf, "baseline");

    const opened = openContentStorageDiagnostic(rootSession);

    if (!opened.handle) {
        closeHandle(rootSession);
        await log("PROBE PARK: content storage open failed, aborting.");
        return;
    }

    const sized = ipcStorageGetSize(opened.handle);

    if (sized.error !== 0 || !Number.isFinite(sized.size)) {
        closeHandle(opened.handle);
        closeHandle(rootSession);
        await log("PROBE PARK: GetSize failed (" + sized.error + "), aborting.");
        return;
    }

    const readBudget = Math.min(READ_CAP_BYTES, sized.size);
    let readBytes = 0;
    let level = null;
    let flatBytes = 0;

    while (readBytes < readBudget) {
        const block = Math.min(READ_BLOCK_BYTES, readBudget - readBytes);
        const read = ipcStorageRead(opened.handle, readBytes, block, readBuf);

        if (read.error !== 0) {
            await log("PROBE PARK: read error at 0x" + readBytes.toString(16) + " (" +
                read.error + "), stopping.");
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

            await log("PROBE PARK: " + Math.floor(readBytes / 0x100000) + " MiB read · level " +
                levelText(after) + ".");

            if (flatBytes >= 0x1000000) {
                break;
            }
        }
    }

    await sample(rootSession, pktBuf, "open after " + Math.floor(readBytes / 0x100000) + " MiB");

    const session = cloneObject(saveMount.handle, saveMount.objId);

    if (!session) {
        closeHandle(opened.handle);
        closeHandle(rootSession);
        await log("PROBE PARK: save session clone failed, aborting.");
        return;
    }

    const dirRc = ipcCreateDirectory(session, PROBE_DIR);

    if (dirRc !== 0 && (dirRc & 0x3FFFFF) !== 0x402) {
        closeHandle(session);
        closeHandle(opened.handle);
        closeHandle(rootSession);
        await log("PROBE PARK: mkdir failed (" + dirRc + "), aborting.");
        return;
    }

    const fileRc = ipcCreateFile(session, PROBE_DIR + "/park0", WRITE_BYTES);
    const wrote = fileRc === 0 &&
        writeDirtyData(session, PROBE_DIR + "/park0", WRITE_BYTES, writeBuf, writePkt);
    const commit = wrote ? ipcCommitChecked(session) : {transport: -1, result: -1};

    await sample(rootSession, pktBuf, "after write-park create=" + fileRc + " commit=" +
        commit.transport + "/" + commit.result);

    closeHandle(session);

    closeHandle(opened.handle);
    await sample(rootSession, pktBuf, "just closed content storage");

    await delay(100);
    await sample(rootSession, pktBuf, "closed +100 ms");

    const cleanupSession = cloneObject(saveMount.handle, saveMount.objId);

    if (cleanupSession) {
        const deletion = ipcDeleteDirectoryRecursivelyChecked(cleanupSession, PROBE_DIR);
        const cleanupCommit = ipcCommitChecked(cleanupSession);

        await log("PROBE PARK: cleanup delete=" + deletion.transport + "/" + deletion.result +
            " commit=" + cleanupCommit.transport + "/" + cleanupCommit.result + ".");
        closeHandle(cleanupSession);
    }

    closeHandle(rootSession);
    await log("PROBE PARK DONE");
}
