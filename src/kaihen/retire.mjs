// kaiHEN port — conditional endpoint retire for a chain that failed before
// HEN startup.
//
// Once bootstrap starts HEN, HEN adopts the candidate storage handle and
// pointer/data offsets as its own FS-memory channel (layeredfs, game arming)
// for its whole lifetime. The success path therefore leaves the endpoint
// active and never calls this module. Only a failure before HEN startup still
// owns the alias and tries this best-effort retire: park the descriptor
// pointer and drop the alias through an invalidate + neutralising write +
// save commit.
//
// The retire is proven, not assumed: a baseline read at offset 0 must show the
// alias head {u64 0, u64 0x4000}, and a read after OperateRange must show
// different bytes (a dropped entry re-populates from the backing store). The
// neutralising write and its commit are sent only on that proof, and the
// outcome is returned so the caller can gate the clean application exit.

import runtime from "../core/runtime.mjs";
import {khLog, hex, bytesEqual, readNative, readU64LE} from "./state.mjs";
import {parkEndpoint} from "./endpoint.mjs";
import {cmifSend} from "./wire.mjs";

const RETIRE_SPAN = 0x8000;

const UNSAFE_NO_COMMIT = "STATE IS UNSAFE — RETIRE SKIPPED: no confirmed save commit before the failure. Do not close the game or reboot normally; hard reboot now (hold power for 15 seconds).";
const UNSAFE_HEADS = "STATE IS UNSAFE — RETIRE SKIPPED: candidate offset 0 does not show the verified array head. Do not close the game or reboot normally; hard reboot now (hold power for 15 seconds).";
const UNSAFE_INVALIDATE = "STATE IS UNSAFE — RETIRE SKIPPED: cache invalidate failed. Do not close the game or reboot normally; hard reboot now (hold power for 15 seconds).";
const UNSAFE_DROP = "STATE IS UNSAFE — RETIRE SKIPPED: the candidate view did not change after the invalidate — the entry was not dropped. Do not close the game or reboot normally; hard reboot now (hold power for 15 seconds).";
const UNSAFE_WRITE = "STATE IS UNSAFE — RETIRE INCOMPLETE: the neutralising write failed. Do not close the game or reboot normally; hard reboot now (hold power for 15 seconds).";
const UNSAFE_MOUNT = "STATE IS UNSAFE — RETIRE INCOMPLETE: could not clone the save mount for the commit. Do not close the game or reboot normally; hard reboot now (hold power for 15 seconds).";
const UNSAFE_COMMIT = "STATE IS UNSAFE — RETIRE INCOMPLETE: the save commit failed. Do not close the game or reboot normally; hard reboot now (hold power for 15 seconds).";

async function parkForExit(context) {
    try {
        if (!(context.ep && context.ep.armed)) {
            await khLog("RETIRE: endpoint is not armed; nothing to park");
            return false;
        }

        await parkEndpoint(context);
        return context.ep.pointer === context.ep.array;
    } catch (error) {
        await khLog("RETIRE: endpoint park failed: " +
            String(error?.message || error));
        return false;
    }
}

/**
 * Park the FS-memory pointer and retire the candidate cache alias.
 *
 * Never throws: every failure logs the recovery instruction and returns
 * `{safe: false}` so the caller knows not to close the game.
 *
 * @param {object} context Chain context.
 * @returns {Promise<{safe: boolean, parked: boolean, reason: string}>} Outcome.
 */
export async function retireEndpoint(context) {
    const parked = await parkForExit(context);

    if (!parked) {
        await khLog("STATE IS UNSAFE — endpoint pointer not parked; clean exit will be skipped. Do not close the game or reboot normally; hard reboot now (hold power for 15 seconds).");
    }

    if (!context.candidateHandle) {
        return {safe: false, parked, reason: "no candidate handle"};
    }

    if (!context.saveCommitted) {
        await khLog(UNSAFE_NO_COMMIT);
        return {safe: false, parked, reason: "no confirmed save commit"};
    }

    try {
        const probeBuf = runtime.allocPage(0x1000);
        const baselineRead = runtime.ipcStorageRead(context.candidateHandle, 0n, 16, probeBuf);
        const baseline = baselineRead && baselineRead.error === 0 ?
            readNative(probeBuf, 16) : null;
        const baselineIsAliasHead = baseline &&
            readU64LE(baseline, 0) === 0n &&
            readU64LE(baseline, 8) === 0x4000n;

        if (!baselineIsAliasHead) {
            await khLog(UNSAFE_HEADS + " (read rc=" +
                hex(baselineRead ? baselineRead.error : 0) + ")");
            return {safe: false, parked, reason: "candidate offset 0 is not the alias head"};
        }

        const invalidate = runtime.ipcStorageInvalidate(context.candidateHandle, 0, RETIRE_SPAN);

        if (!(invalidate && invalidate.error === 0)) {
            await khLog(UNSAFE_INVALIDATE + " (rc=" +
                hex(invalidate ? invalidate.error : 0) + ")");
            return {safe: false, parked, reason: "cache invalidate failed"};
        }

        const afterRead = runtime.ipcStorageRead(context.candidateHandle, 0n, 16, probeBuf);
        const after = afterRead && afterRead.error === 0 ?
            readNative(probeBuf, 16) : null;

        if (!(after && !bytesEqual(after, baseline))) {
            await khLog(UNSAFE_DROP + " (read rc=" +
                hex(afterRead ? afterRead.error : 0) + ")");
            return {safe: false, parked, reason: "candidate view did not change after invalidate"};
        }

        const retireBuf = runtime.allocPage(0x1000);

        for (let i = 0; i < 16; i++) {
            runtime.write8(retireBuf + BigInt(i), 0x42n);
        }

        const neutralise = runtime.ipcStorageWrite(context.candidateHandle, 0n, retireBuf, 16);

        if (!(neutralise && neutralise.transport === 0 && neutralise.error === 0)) {
            await khLog(UNSAFE_WRITE + " (tx=" +
                hex(neutralise ? neutralise.transport : 0) + " rc=" +
                hex(neutralise ? neutralise.error : 0) + ")");
            return {safe: false, parked, reason: "neutralising write failed"};
        }

        const saveMount = runtime.openMount("save");

        if (!(saveMount && saveMount.handle)) {
            await khLog(UNSAFE_MOUNT);
            return {safe: false, parked, reason: "save mount clone failed"};
        }

        let commitReply;

        try {
            const pkt = runtime.allocPage(0x2000);
            commitReply = cmifSend(saveMount.handle,
                                   {pkt, cmd: 10, input: [], rawWords: 8});
        } finally {
            try {
                runtime.closeHandle(saveMount.handle);
            } catch { /* already gone */ }
        }

        await khLog("RETIRE: drop confirmed, alias neutralised + save commit tx=" +
            hex(commitReply.transport || 0) +
            " rc=" + hex(commitReply.result || 0));

        if (commitReply.transport !== 0 || commitReply.result !== 0) {
            await khLog(UNSAFE_COMMIT);
            return {safe: false, parked, reason: "save commit failed"};
        }

        return {safe: true, parked, reason: "drop confirmed"};
    } catch (error) {
        const message = String(error?.message || error);

        await khLog("STATE IS UNSAFE — RETIRE FAILED: " + message +
            ". Do not close the game or reboot normally; hard reboot now (hold power for 15 seconds).");
        return {safe: false, parked, reason: "retire threw: " + message};
    }
}
