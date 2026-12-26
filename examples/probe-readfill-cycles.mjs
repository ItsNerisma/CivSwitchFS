/*
 * Repeated read-fill cycles: does open/read/close leave any net drain on c3 or c5?
 *
 * Usage:
 *   npm run send -- --entry examples/probe-readfill-cycles.mjs <console-ip>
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
const CYCLES = 3;

function countersText(counters) {
    if (!counters) {
        return "unavailable";
    }

    return "c3=0x" + Number(counters[3]).toString(16) + " c5=0x" + Number(counters[5]).toString(16);
}

async function sample(rootSession, pktBuf, label) {
    const first = readAllocationCounters(rootSession, pktBuf);
    const second = readAllocationCounters(rootSession, pktBuf);

    await log("PROBE CYCLES: " + label + " · first " + countersText(first) + " · second " +
        countersText(second) + ".");
}

export async function run() {
    await log("==========================");
    await log("Read-fill cycle probe");
    await log("==========================");

    const rootSession = openFspSession();

    if (!rootSession) {
        await log("PROBE CYCLES: no root session, aborting.");
        return;
    }

    const pktBuf = allocPage(0x2000);
    const readBuf = allocPage(READ_BLOCK_BYTES);

    if (!pktBuf || !readBuf) {
        closeHandle(rootSession);
        await log("PROBE CYCLES: buffers, aborting.");
        return;
    }

    await sample(rootSession, pktBuf, "baseline");

    for (let cycle = 1; cycle <= CYCLES; cycle++) {
        const opened = openContentStorageDiagnostic(rootSession);

        if (!opened.handle) {
            await log("PROBE CYCLES: cycle " + cycle + " open failed, stopping.");
            break;
        }

        const sized = ipcStorageGetSize(opened.handle);

        if (sized.error !== 0 || !Number.isFinite(sized.size)) {
            closeHandle(opened.handle);
            await log("PROBE CYCLES: cycle " + cycle + " GetSize failed, stopping.");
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

        await sample(rootSession, pktBuf, "cycle " + cycle + " open after " +
            Math.floor(readBytes / 0x100000) + " MiB");

        closeHandle(opened.handle);
        await sample(rootSession, pktBuf, "cycle " + cycle + " closed");
    }

    closeHandle(rootSession);
    await log("PROBE CYCLES DONE");
}
