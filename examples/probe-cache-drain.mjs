/*
 * Cautious parking probe on the game's writable 'cache' mount.
 *
 * STATE-46 measured a one-time ~60-page parking contribution from this mount, with 1 MiB
 * create+write+commit transactions clean; 4 MiB and 7 MiB writes/commits poisoned the mount
 * until reboot. This probe stays at 1 MiB, stops on the first refusal, and returns its tree.
 * It never exceeds the measured-clean size.
 *
 * Usage:
 *   npm run send -- --entry examples/probe-cache-drain.mjs <console-ip>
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
    ipcFreeSpace,
    log,
    openFspSession,
    readAllocationCounters,
    writeDirtyData
} = coreRuntime;

const FILE_BYTES = 0x100000;
const MAX_CYCLES = 8;
const FREE_GUARD_BYTES = 0x800000;
const TARGET_C3 = 0x40000;
const CACHE_DIR = "/NS2_CACHE_DRAIN";

function countersText(counters) {
    if (!counters) {
        return "unavailable";
    }

    return "c3=0x" + Number(counters[3]).toString(16) +
        " c5=0x" + Number(counters[5]).toString(16) +
        " c9=0x" + Number(counters[9]).toString(16);
}

async function sample(rootSession, pktBuf, label) {
    const first = readAllocationCounters(rootSession, pktBuf);
    const second = readAllocationCounters(rootSession, pktBuf);

    await log("PROBE CACHE: " + label + " · first " + countersText(first) + " · second " +
        countersText(second) + ".");
}

export async function run() {
    await log("==========================");
    await log("Cache-mount parking probe");
    await log("==========================");

    const rootSession = openFspSession();
    const cacheMount = getMountHandle("cache");

    if (!rootSession) {
        await log("PROBE CACHE: no root session, aborting.");
        return;
    }

    if (!cacheMount) {
        closeHandle(rootSession);
        await log("PROBE CACHE: no cache mount, aborting.");
        return;
    }

    const pktBuf = allocPage(0x2000);
    const writeBuf = allocPage(FILE_BYTES);
    const writePkt = allocPage(0x2000);

    if (!pktBuf || !writeBuf || !writePkt) {
        closeHandle(rootSession);
        await log("PROBE CACHE: buffers unavailable, aborting.");
        return;
    }

    await log("PROBE CACHE: mount handle=0x" + (cacheMount.handle >>> 0).toString(16) +
        " objId=0x" + (cacheMount.objId >>> 0).toString(16) + " · file=" +
        FILE_BYTES / 0x100000 + " MiB · max=" + MAX_CYCLES + " cycles.");

    await sample(rootSession, pktBuf, "baseline");

    const setupSession = cloneObject(cacheMount.handle, cacheMount.objId);

    if (!setupSession) {
        closeHandle(rootSession);
        await log("PROBE CACHE: setup session clone failed, aborting.");
        return;
    }

    const spaceBefore = ipcFreeSpace(setupSession, "/");

    await log("PROBE CACHE: free before=" +
        (spaceBefore.error === 0 ? Math.floor(spaceBefore.bytes / 0x100000) + " MiB" :
            "error " + spaceBefore.error) + ".");

    const dirRc = ipcCreateDirectory(setupSession, CACHE_DIR);

    if (dirRc !== 0 && (dirRc & 0x3FFFFF) !== 0x402) {
        closeHandle(setupSession);
        closeHandle(rootSession);
        await log("PROBE CACHE: mkdir refused (0x" + (dirRc >>> 0).toString(16) +
            "), aborting before any write.");
        return;
    }

    closeHandle(setupSession);

    let level = null;
    let stopReason = "cap";
    let cyclesDone = 0;

    for (let cycle = 0; cycle < MAX_CYCLES; cycle++) {
        const session = cloneObject(cacheMount.handle, cacheMount.objId);

        if (!session) {
            stopReason = "clone-failed";
            break;
        }

        const space = ipcFreeSpace(session, "/");

        if (space.error !== 0 || space.bytes < FREE_GUARD_BYTES) {
            closeHandle(session);
            stopReason = "free-guard";
            break;
        }

        const filePath = CACHE_DIR + "/park" + cycle;
        const fileRc = ipcCreateFile(session, filePath, FILE_BYTES);

        if (fileRc !== 0) {
            closeHandle(session);
            stopReason = "create-0x" + (fileRc >>> 0).toString(16);
            break;
        }

        const wrote = writeDirtyData(session, filePath, FILE_BYTES, writeBuf, writePkt);

        if (!wrote) {
            closeHandle(session);
            stopReason = "write-refused";
            break;
        }

        const commit = ipcCommitChecked(session);

        if (commit.transport !== 0 || commit.result !== 0) {
            closeHandle(session);
            stopReason = "commit-" + commit.transport + "/" + commit.result;
            break;
        }

        closeHandle(session);
        cyclesDone++;

        const after = readAllocationCounters(rootSession, pktBuf);
        const next = after ? Number(after[3]) : null;

        if (!Number.isFinite(next)) {
            stopReason = "counters";
            break;
        }

        await log("PROBE CACHE: cycle " + (cycle + 1) + " level 0x" +
            (level ?? next).toString(16) + " -> 0x" + next.toString(16) + " · free=" +
            Math.floor(space.bytes / 0x100000) + " MiB.");

        level = next;

        if (level <= TARGET_C3) {
            stopReason = "target";
            break;
        }
    }

    await log("PROBE CACHE: cycles=" + cyclesDone + " stop=" + stopReason + " level=" +
        (level === null ? "unknown" : "0x" + level.toString(16)) + ".");

    const teardown = cloneObject(cacheMount.handle, cacheMount.objId);

    if (teardown) {
        const deletion = ipcDeleteDirectoryRecursivelyChecked(teardown, CACHE_DIR);
        let cleanupCommit = {transport: 0, result: 0};

        if (deletion.transport === 0 && deletion.result === 0) {
            cleanupCommit = ipcCommitChecked(teardown);
        }

        await log("PROBE CACHE: teardown delete=" + deletion.transport + "/" + deletion.result +
            " commit=" + cleanupCommit.transport + "/" + cleanupCommit.result + ".");
        closeHandle(teardown);
    } else {
        await log("PROBE CACHE: teardown clone failed; the tree stays on the cache mount.");
    }

    await sample(rootSession, pktBuf, "after teardown");

    closeHandle(rootSession);
    await log("PROBE CACHE DONE");
}
