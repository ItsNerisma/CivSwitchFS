/*
 * Probe reservation-group slab boundaries and bin-3 reuse with full counters.
 *
 * Usage:
 *   npm run send -- --save-logs --entry examples/probe-group-slab.mjs 192.168.0.13
 *
 * Opens up to MAX_GROUPS reservation groups (59 objects of 0xD0 each), logging
 * wall time and the full 16-counter vector after every group, then closes them
 * in reverse order with the same trace. No filesystem writes and no production
 * code changes.
 */

import coreRuntime from "../src/core/runtime.mjs";

const {
    allocPage,
    closeHandle,
    closeReservationGroup,
    log,
    openFspSession,
    openReservationGroup,
    readAllocationCounters
} = coreRuntime;

const MAX_GROUPS = 20;
const OBJECTS_PER_GROUP = 59;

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
    await log("Reservation-group slab probe");
    await log("==========================");

    const readerSession = openFspSession();

    if (!readerSession) {
        await log("PROBE GROUP: no root session, aborting.");
        return;
    }

    const pktBuf = allocPage(0x2000);

    if (!pktBuf) {
        closeHandle(readerSession);
        await log("PROBE GROUP: packet buffer unavailable, aborting.");
        return;
    }

    const baseline = readAllocationCounters(readerSession, pktBuf);

    if (!validCounters(baseline)) {
        closeHandle(readerSession);
        await log("PROBE GROUP: baseline counters unavailable, aborting.");
        return;
    }

    await log("PROBE GROUP: baseline " + compactText(baseline) +
        " · vector=" + vectorText(baseline));

    const groups = [];
    let previous = baseline;

    for (let index = 0; index < MAX_GROUPS; index++) {
        const startedAt = Date.now();
        const group = openReservationGroup(readerSession, pktBuf, OBJECTS_PER_GROUP);
        const elapsedMs = Date.now() - startedAt;

        if (!group.ok) {
            await log("PROBE GROUP: open " + (index + 1) + " failed · " +
                String(group.error || "unknown") + " · stopping.");
            break;
        }

        groups.push(group);

        const afterOpen = readAllocationCounters(readerSession, pktBuf);

        await log("PROBE GROUP: open " + (index + 1) + " · ms=" + elapsedMs +
            " · reserved=" + group.reserved + "/" + OBJECTS_PER_GROUP +
            " · allocationDelta=0x" + Number(group.allocationDelta || 0).toString(16) +
            " · " + compactText(afterOpen) + " · " + deltaText(previous, afterOpen));

        if (!validCounters(afterOpen)) {
            await log("PROBE GROUP: counters unavailable after open " + (index + 1) +
                " · stopping.");
            break;
        }

        previous = afterOpen;
    }

    await log("PROBE GROUP: opened=" + groups.length +
        " · vector=" + vectorText(previous));

    for (let index = groups.length - 1; index >= 0; index--) {
        const startedAt = Date.now();
        closeReservationGroup(groups[index], true, pktBuf);
        const elapsedMs = Date.now() - startedAt;
        const afterClose = readAllocationCounters(readerSession, pktBuf);

        await log("PROBE GROUP: close " + (index + 1) + " · ms=" + elapsedMs +
            " · " + compactText(afterClose) + " · " + deltaText(previous, afterClose));

        if (validCounters(afterClose)) {
            previous = afterClose;
        }
    }

    await log("PROBE GROUP: final " + compactText(previous) +
        " · vector=" + vectorText(previous));

    closeHandle(readerSession);
    await log("PROBE GROUP DONE");
}
