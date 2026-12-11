/*
 * Buddy bins v2: brute-force the drain, then watch all 16 cmd-1009 counters answer a storage storm.
 *
 * Pass A opens cmd 400 objects (0x20 bytes each, class 2) in batches of 128 — one page per batch —
 * and keeps every object open. DRAIN_BATCHES is deliberate overkill: the bins above the 0x20
 * chunks empty one after another, and every DRAIN_SAMPLE_INTERVAL batches all 16 report counters
 * are read, so the drain names every counter that moves while the slab carves and the buddy
 * splits. Arenas rotate before the ~16K domain-object limit; every arena stays open for release.
 *
 * Pass B runs after the drain, with bins 1-255 expected empty. Each cmd 200 open (a content
 * storage, retained, never closed during the pass) must carve fresh pages from the buddy, so the
 * counter that tracks buddy-level carves jumps by a page multiple on some opens and stays flat on
 * others. Reading all 16 counters before and after every open turns each of the 100 opens into a
 * labeled sample: the chunk-level counter answers the same delta every time (around -0x1b30,
 * never page-aligned) while a buddy candidate answers zero on some opens and a multiple of 0x1000
 * on the others.
 *
 * cmd 1009 clears its report counters on every read, so one reading is the minimum since the
 * previous one. sampleCounters reads twice per call: the first closes the previous interval, the
 * second gives the current values, and the two IPC round-trips are the settle delay because the
 * runtime has no timer to sleep with.
 *
 * Safety: read-only, no write, no commit, no command with arguments. Both passes stop before
 * PROBE_FLOOR_BYTES (0x7E000), above the freeze measured at 0x67000 on 2026-12-08. Every object
 * is closed in reverse order, the arenas after their objects, and the drift lines show whether
 * the heap came back.
 *
 * Usage: npm run send -- --entry examples/probe-buddy-bins-v2.mjs <console-ip> --save-logs
 */

import coreRuntime from "../src/core/runtime.mjs";
import {log} from "../src/core/logger.mjs";

const {
    allocPage,
    closeDomainObjectNow,
    closeHandle,
    cmifReply,
    openFspSessionDiagnostic,
    prepPacket,
    read32,
    read64,
    sendIPC,
    write16
} = coreRuntime;

// ----- Constants -----

const PACKET_BYTES = 0x2000;
const CMIF_MAGIC = 0x49434653;
const SFCO_MAGIC = 0x4F434653;
const DOMAIN_HEADER = 0x10;
const DOMAIN_BOX = 0x20;
const DOMAIN_RESULT = 0x28;
const DOMAIN_OBJECT = 0x30;
const COUNTER_COUNT = 16;
const FREE_COUNTER_INDEX = 5;
const MEMORY_REPORT_CMD = 1009;

const DEVICE_CMD = 400;
const STORAGE_CMD = 200;

const OBJECTS_PER_PAGE = 128;         // 128 × 0x20 = 0x1000 = one page
const DRAIN_BATCHES = 300;            // 300 pages of pressure — conservative overkill
const DRAIN_SAMPLE_INTERVAL = 10;     // dump all 16 counters every 10 batches
const OBJECTS_PER_ARENA = 15000;      // rotate arena before ~16K domain limit
const PROBE_FLOOR_BYTES = 0x7E000;    // safety floor, above the measured freeze at 0x67000

const STORAGES_PER_SESSION = 10;      // cmd 200 caps at 10 per session (measured)
const STORAGE_SESSIONS = 10;          // 10 sessions × 10 = 100 content storages

// ----- Entry point -----

export async function run() {
    const packet = allocPage(PACKET_BYTES);
    const counterPacket = allocPage(PACKET_BYTES);

    if (!packet || !counterPacket) {
        await note("BIN2: could not allocate the probe buffers");
        return;
    }

    const reader = openFspSessionDiagnostic(packet);

    if (reader.handle === 0) {
        await note("BIN2: the reader session was refused at " + reader.step +
            " rc=" + hex(reader.rc) + " result=" + hex(reader.result) +
            " transport=" + hex(reader.transport));
        return;
    }

    const startCounters = sampleCounters(reader.handle, counterPacket);

    if (!startCounters.ok) {
        await note("BIN2: the start counter read failed (" + startCounters.stage + ")");
        closeHandle(reader.handle);
        return;
    }

    const state = {
        stopReason: "not-run",
        storageStopReason: "not-run",
        drainArenas: [],
        currentArena: null,
        arenaObjectCount: 0,
        drainBatches: 0,
        drainObjects: 0,
        drainSamples: [],
        storageArenas: [],
        storageOpens: 0,
        storageDeltas: [],
        startCounters: startCounters.counters.slice(),
        endCounters: null
    };

    await note("BIN2 start c5=" + hex(startCounters.counters[FREE_COUNTER_INDEX]) +
        " all=" + formatCounters(startCounters.counters));

    await drainBins(state, reader.handle, packet, counterPacket);
    await stressStorages(state, reader.handle, packet, counterPacket);
    await releaseStorages(state, reader.handle, packet, counterPacket);
    await releaseDrain(state, reader.handle, packet, counterPacket);

    /* The sessions go only after their objects: the release passes read the counters while
       the arenas still stand, then every session closes in reverse creation order. */
    for (let index = state.storageArenas.length - 1; index >= 0; index--) {
        closeHandle(state.storageArenas[index].session);
    }

    for (let index = state.drainArenas.length - 1; index >= 0; index--) {
        closeHandle(state.drainArenas[index].session);
    }

    const endCounters = sampleCounters(reader.handle, counterPacket);

    if (endCounters.ok) {
        state.endCounters = endCounters.counters.slice();

        await note("BIN2 DRIFT c5-start=" + hex(state.startCounters[FREE_COUNTER_INDEX]) +
            " c5-end=" + hex(endCounters.counters[FREE_COUNTER_INDEX]) +
            " delta=" + signedHex(endCounters.counters[FREE_COUNTER_INDEX] -
                state.startCounters[FREE_COUNTER_INDEX]));

        await note("BIN2 DRIFT all-counters " + formatCounterRange(state.startCounters,
                                                                   endCounters.counters));
    } else {
        await note("BIN2 DRIFT: the end counter read failed (" + endCounters.stage + ")");
    }

    await printSummary(state);

    closeHandle(reader.handle);
}

// ----- Pass A: the brute-force drain -----

/*
 * Open cmd 400 objects in batches of one page and keep them all open. Every DRAIN_SAMPLE_INTERVAL
 * batches the 16 counters are read and the deltas against the previous sample logged, so the
 * drain names every counter that moves while the bins empty and the allocator splits. The floor
 * check rides the sample cadence: ten batches cost at most ten pages, well inside the margin
 * between the floor and the measured freeze.
 */
async function drainBins(state, reader, packet, counterPacket) {
    const first = rotateDrainArena(state, packet);

    if (!first.ok) {
        state.stopReason = "arena-refused";
        await note("BIN2 drain: the first arena was refused at " + first.stage +
            " result=" + hex(first.result) + " transport=" + hex(first.transport));
        return;
    }

    await note("BIN2 drain: begin batches=" + DRAIN_BATCHES +
        " batch-objects=" + OBJECTS_PER_PAGE + " arena-objects=" + OBJECTS_PER_ARENA);

    /* The baseline is the start reading from run(), so the first sample already carries the
       movement of the batches that preceded it. */
    let lastSample = state.startCounters;

    for (let batch = 1; batch <= DRAIN_BATCHES; batch++) {
        /* Rotate before the batch would cross the arena's object budget: an open past the
           domain limit fails the whole session, and every object must stay open for the drain. */
        if (state.arenaObjectCount + OBJECTS_PER_PAGE > OBJECTS_PER_ARENA) {
            const rotated = rotateDrainArena(state, packet);

            if (!rotated.ok) {
                state.stopReason = "arena-refused";
                await note("BIN2 drain: arena rotation was refused at " + rotated.stage +
                    " after " + state.drainBatches + " batches");
                return;
            }

            await note("BIN2 drain rotate arena=" + state.drainArenas.length +
                " objects-so-far=" + state.drainObjects);
        }

        const opened = openDrainBatch(state.currentArena, packet);

        /* Whatever the open returned, the objects it placed are recorded: the release pass
           closes a partial batch as faithfully as a full one. */
        for (const objectId of opened.objectIds) {
            state.currentArena.objects.push(objectId);
        }

        state.arenaObjectCount = state.arenaObjectCount + opened.objectIds.length;
        state.drainObjects = state.drainObjects + opened.objectIds.length;
        state.drainBatches = batch;

        if (!opened.ok) {
            state.stopReason = "open-refused";
            await note("BIN2 drain batch " + batch + ": cmd 400 refused after " +
                opened.objectIds.length + " objects result=" + hex(opened.result) +
                " transport=" + hex(opened.transport));
            return;
        }

        if (batch % DRAIN_SAMPLE_INTERVAL !== 0) {
            await note("BIN2 drain batch " + batch + " objects-total=" + state.drainObjects);
            continue;
        }

        const sample = sampleCounters(reader, counterPacket);

        if (!sample.ok) {
            state.stopReason = "counter-read";
            await note("BIN2 drain: the counter read failed at batch " + batch +
                " (" + sample.stage + ")");
            return;
        }

        const deltas = [];

        for (let index = 0; index < COUNTER_COUNT; index++) {
            deltas.push(sample.counters[index] - lastSample[index]);
        }

        state.drainSamples.push({batch, deltas});
        lastSample = sample.counters;

        const parts = [];

        for (let index = 0; index < COUNTER_COUNT; index++) {
            if (deltas[index] !== 0) {
                parts.push("c" + index + "=" + signedHex(deltas[index]));
            }
        }

        let deltaText = "none";

        if (parts.length > 0) {
            deltaText = parts.join(" ");
        }

        await note("BIN2 drain sample batch=" + batch + " objects-total=" + state.drainObjects +
            " " + deltaText);

        if (sample.counters[FREE_COUNTER_INDEX] < PROBE_FLOOR_BYTES) {
            state.stopReason = "floor";
            await note("BIN2 drain: the floor is reached at batch " + batch +
                " c5=" + hex(sample.counters[FREE_COUNTER_INDEX]));
            return;
        }
    }

    state.stopReason = "complete";
    await note("BIN2 drain complete batches=" + state.drainBatches +
        " objects=" + state.drainObjects + " arenas=" + state.drainArenas.length);
}

function openDrainBatch(arena, packet) {
    const objectIds = [];

    for (let index = 0; index < OBJECTS_PER_PAGE; index++) {
        const opened = openDomainObject(arena.session, arena.root, DEVICE_CMD, packet);

        if (!opened.ok) {
            return {ok: false, objectIds, result: opened.result, transport: opened.transport};
        }

        objectIds.push(opened.object);
    }

    return {ok: true, objectIds, result: 0, transport: 0};
}

function rotateDrainArena(state, packet) {
    const arena = createArena(packet);

    if (!arena.ok) {
        return arena;
    }

    state.drainArenas.push({session: arena.session, root: arena.root, objects: []});
    state.currentArena = state.drainArenas[state.drainArenas.length - 1];
    state.arenaObjectCount = 0;

    return {ok: true};
}

// ----- Pass B: the content-storage storm -----

/*
 * With the bins expected empty after the drain, every cmd 200 open must carve fresh pages from
 * the buddy. Each storage stays open for the whole pass, so the slab is stressed into carving
 * instead of reusing, and the 16-counter read before and after each open labels the carve. A
 * buddy candidate answers zero on some opens and a page multiple on the others; the chunk-level
 * counter answers the same non-aligned delta every time.
 */
async function stressStorages(state, reader, packet, counterPacket) {
    await note("BIN2 storage: begin sessions=" + STORAGE_SESSIONS +
        " storages-per-session=" + STORAGES_PER_SESSION);

    for (let sessionIndex = 1; sessionIndex <= STORAGE_SESSIONS; sessionIndex++) {
        const arena = createArena(packet);

        if (!arena.ok) {
            state.storageStopReason = "arena-refused";
            await note("BIN2 storage: session " + sessionIndex + " arena refused at " +
                arena.stage + " result=" + hex(arena.result) +
                " transport=" + hex(arena.transport));
            return;
        }

        const arenaRecord = {session: arena.session, root: arena.root, objects: []};
        state.storageArenas.push(arenaRecord);

        /* cmd 200 counts against a per-session cap of 10 (measured), so the session rotates
           through its own arena and the cap never bites. */
        for (let slot = 1; slot <= STORAGES_PER_SESSION; slot++) {
            const openNumber = state.storageOpens + 1;

            const before = sampleCounters(reader, counterPacket);

            if (!before.ok) {
                state.storageStopReason = "counter-read";
                await note("BIN2 storage " + openNumber + "/" + slot +
                    ": the before-read failed (" + before.stage + ")");
                return;
            }

            const opened = openDomainObject(arenaRecord.session, arenaRecord.root, STORAGE_CMD, packet);

            if (!opened.ok) {
                state.storageStopReason = "open-refused";
                await note("BIN2 storage " + openNumber + "/" + slot +
                    ": cmd 200 refused result=" + hex(opened.result) +
                    " transport=" + hex(opened.transport));
                return;
            }

            arenaRecord.objects.push(opened.object);
            state.storageOpens = openNumber;

            const after = sampleCounters(reader, counterPacket);

            if (!after.ok) {
                state.storageStopReason = "counter-read";
                await note("BIN2 storage " + openNumber + "/" + slot +
                    ": the after-read failed (" + after.stage + ")");
                return;
            }

            const deltas = [];

            for (let index = 0; index < COUNTER_COUNT; index++) {
                deltas.push(after.counters[index] - before.counters[index]);
            }

            state.storageDeltas.push(deltas);

            await note("BIN2 storage " + openNumber + "/" + slot + " " + formatAllDeltas(deltas));

            if (after.counters[FREE_COUNTER_INDEX] < PROBE_FLOOR_BYTES) {
                state.storageStopReason = "floor";
                await note("BIN2 storage: the floor is reached at open " + openNumber +
                    " c5=" + hex(after.counters[FREE_COUNTER_INDEX]));
                return;
            }
        }
    }

    state.storageStopReason = "complete";
    await logStorageSummary(state);
}

async function logStorageSummary(state) {
    await note("BIN2 storage summary: " + state.storageOpens + " opened stop=" +
        state.storageStopReason);

    for (let index = 0; index < COUNTER_COUNT; index++) {
        if (!counterMoved(state.storageDeltas, index)) {
            continue;
        }

        await note("BIN2 storage pattern c" + index + ": " +
            summarizeDeltaValues(collectCounterDeltas(state.storageDeltas, index)));
    }
}

// ----- Pass C: the release -----

/*
 * Close the storages first, then the drain objects: the drain holds the heap down, so releasing
 * it last keeps every storage-close delta attributable to the storages alone. Within each pass
 * the arenas go in reverse creation order and their objects in reverse open order, the mirror of
 * how they were placed.
 */
async function releaseStorages(state, reader, packet, counterPacket) {
    for (let index = state.storageArenas.length - 1; index >= 0; index--) {
        const arena = state.storageArenas[index];
        const failures = closeObjects(arena.session, arena.objects, packet);
        const sample = sampleCounters(reader, counterPacket);

        await note("BIN2 storage-release session " + (index + 1) +
            " closeFailures=" + failures + " " + formatCounterValue(sample, FREE_COUNTER_INDEX));
    }
}

async function releaseDrain(state, reader, packet, counterPacket) {
    for (let index = state.drainArenas.length - 1; index >= 0; index--) {
        const arena = state.drainArenas[index];
        const failures = closeObjects(arena.session, arena.objects, packet);
        const sample = sampleCounters(reader, counterPacket);

        await note("BIN2 drain-release arena " + (index + 1) +
            " objects=" + arena.objects.length + " closeFailures=" + failures + " " +
            formatCounterValue(sample, FREE_COUNTER_INDEX));
    }
}

// ----- Session and domain plumbing -----

function createArena(packet) {
    const session = openFspSessionDiagnostic(packet);

    if (session.handle === 0) {
        return {ok: false, stage: session.step, rc: session.rc, result: session.result,
            transport: session.transport};
    }

    const root = openDomainRoot(session.handle, packet);

    if (!root.ok) {
        closeHandle(session.handle);
        return {ok: false, stage: "domain-" + root.stage, rc: 0, result: root.result || 0,
            transport: root.transport || 0};
    }

    return {ok: true, session: session.handle, root: root.root};
}

function openDomainRoot(session, packet) {
    prepPacket(packet, 5, 8, [[16, CMIF_MAGIC], [24, 0], [32, 0]]);

    const transport = Number(sendIPC(session, packet)) >>> 0;

    if (transport !== 0) {
        return {ok: false, stage: "transport", transport};
    }

    const magic = Number(read32(packet + BigInt(DOMAIN_HEADER))) >>> 0;

    if (magic !== SFCO_MAGIC) {
        return {ok: false, stage: "magic", magic};
    }

    const reply = cmifReply(packet);

    if (reply.result !== 0) {
        return {ok: false, stage: "result", result: reply.result};
    }

    const start = Number(reply.data);

    if (!Number.isInteger(start) || start < DOMAIN_HEADER || start + 4 > PACKET_BYTES) {
        return {ok: false, stage: "bounds", result: 0};
    }

    const root = Number(read32(packet + BigInt(start))) >>> 0;

    if (root === 0) {
        return {ok: false, stage: "empty", result: 0};
    }

    return {ok: true, root};
}

function openDomainObject(session, root, cmd, packet) {
    prepPacket(packet, 4, 12, [[16, 1], [18, 0x10], [20, root], [32, CMIF_MAGIC], [40, cmd]]);
    write16(packet + 0x12n, 16n);

    const transport = Number(sendIPC(session, packet)) >>> 0;

    if (transport !== 0) {
        return {ok: false, transport, result: 0, object: 0};
    }

    const magic = Number(read32(packet + BigInt(DOMAIN_BOX))) >>> 0;

    if (magic !== SFCO_MAGIC) {
        return {ok: false, transport, result: 0xFFFFFFFF, object: 0, magic};
    }

    const result = Number(read32(packet + BigInt(DOMAIN_RESULT))) >>> 0;
    const count = Number(read32(packet + BigInt(DOMAIN_HEADER))) >>> 0;
    const object = Number(read32(packet + BigInt(DOMAIN_OBJECT))) >>> 0;

    return {ok: result === 0 && count === 1 && object !== 0, transport, result, object};
}

function closeObjects(session, objects, packet) {
    let failures = 0;

    for (let index = objects.length - 1; index >= 0; index--) {
        if (Number(closeDomainObjectNow(session, objects[index], packet)) >>> 0 !== 0) {
            failures = failures + 1;
        }
    }

    return failures;
}

// ----- Counters -----

/*
 * cmd 1009 clears its report counters on every read, so one reading is the minimum since the
 * previous one. Two readings in a row give the current values: the first closes the previous
 * interval, the second covers the near-empty one that follows.
 */
function sampleCounters(session, packet) {
    let last = null;

    for (let pass = 0; pass < 2; pass++) {
        prepPacket(packet, 4, 8, [[16, CMIF_MAGIC], [24, MEMORY_REPORT_CMD]]);

        const transport = Number(sendIPC(session, packet)) >>> 0;

        if (transport !== 0) {
            return {ok: false, stage: "transport", transport};
        }

        const reply = cmifReply(packet);

        if (reply.result !== 0) {
            return {ok: false, stage: "result", result: reply.result};
        }

        const start = Number(reply.data);

        if (!Number.isInteger(start) || start + COUNTER_COUNT * 8 > PACKET_BYTES) {
            return {ok: false, stage: "bounds"};
        }

        const counters = [];

        for (let index = 0; index < COUNTER_COUNT; index++) {
            counters.push(Number(read64(packet + BigInt(start + index * 8))));
        }

        last = {ok: true, counters};
    }

    return last;
}

// ----- Reporting -----

async function printSummary(state) {
    await note("BIN2 SUMMARY drain: batches=" + state.drainBatches +
        " objects=" + state.drainObjects + " arenas=" + state.drainArenas.length +
        " stop=" + state.stopReason);

    /* The totals sum every sample's deltas, so the first sample's baseline of zeros costs
       nothing and the sums name the counters the drain moved. */
    const drainTotals = new Array(COUNTER_COUNT).fill(0);

    for (const record of state.drainSamples) {
        for (let index = 0; index < COUNTER_COUNT; index++) {
            drainTotals[index] = drainTotals[index] + record.deltas[index];
        }
    }

    const drainParts = [];

    for (let index = 0; index < COUNTER_COUNT; index++) {
        if (drainTotals[index] !== 0) {
            drainParts.push("c" + index + "=" + signedHex(drainTotals[index]));
        }
    }

    let drainCountersText = "none";

    if (drainParts.length > 0) {
        drainCountersText = drainParts.join(" ");
    }

    await note("BIN2 SUMMARY drain-counters samples=" + state.drainSamples.length +
        " " + drainCountersText);

    await note("BIN2 SUMMARY storage: opened=" + state.storageOpens +
        " sessions=" + state.storageArenas.length + " stop=" + state.storageStopReason);

    const patternParts = [];
    const buddyCandidates = [];
    const pageCarveOnly = [];

    for (let index = 0; index < COUNTER_COUNT; index++) {
        if (!counterMoved(state.storageDeltas, index)) {
            continue;
        }

        const deltas = collectCounterDeltas(state.storageDeltas, index);
        const patternText = summarizeDeltaValues(deltas);
        patternParts.push("c" + index + ": " + patternText);

        if (isBuddyCandidate(deltas)) {
            buddyCandidates.push("c" + index);
        } else if (isPageCarveOnly(deltas)) {
            pageCarveOnly.push("c" + index);
        }
    }

    let patternText = "none";

    if (patternParts.length > 0) {
        patternText = patternParts.join("; ");
    }

    await note("BIN2 SUMMARY storage-pattern: " + patternText);

    /* A buddy candidate shows page-aligned jumps on some storage opens and zeros on the others,
       while a chunk-level counter (c5 and its fixed -0x1b30) never aligns. Counters that always
       move by whole pages are listed separately: they may track the slab rather than the buddy. */
    await note("BIN2 SUMMARY buddy-candidate: mixed=" + joinNames(buddyCandidates) +
        " always-page-carve=" + joinNames(pageCarveOnly));

    let endText = "?";
    let driftText = "?";

    if (state.endCounters !== null) {
        endText = hex(state.endCounters[FREE_COUNTER_INDEX]);
        driftText = signedHex(state.endCounters[FREE_COUNTER_INDEX] -
            state.startCounters[FREE_COUNTER_INDEX]);
    }

    await note("BIN2 SUMMARY drift: c5 start=" + hex(state.startCounters[FREE_COUNTER_INDEX]) +
        " end=" + endText + " delta=" + driftText);
}

/*
 * A counter is a buddy candidate if its deltas on storage opens are sometimes zero and sometimes
 * a multiple of 0x1000: zero when the slab served from an extent it already had, a page multiple
 * when the carve went to the buddy. In contrast, a chunk-level counter (c5, always -0x1b30)
 * never aligns to a page.
 */
function isBuddyCandidate(deltas) {
    const hasZero = deltas.some(delta => delta === 0);
    const hasPageAligned = deltas.some(delta => delta !== 0 && delta % 0x1000 === 0);

    return hasZero && hasPageAligned;
}

/* Second tier: every non-zero delta is page-aligned, so the counter moves by whole pages on every
   open. It can be a buddy candidate whose bin never had a reserve, or a slab-level tracker. */
function isPageCarveOnly(deltas) {
    const nonZero = deltas.filter(delta => delta !== 0);

    return nonZero.length > 0 && nonZero.every(delta => delta % 0x1000 === 0);
}

function counterMoved(records, index) {
    if (records.length === 0) {
        return false;
    }

    return records.some(record => record[index] !== 0);
}

function collectCounterDeltas(records, index) {
    const deltas = [];

    for (const record of records) {
        deltas.push(record[index]);
    }

    return deltas;
}

function summarizeDeltaValues(deltas) {
    const counts = new Map();

    for (const delta of deltas) {
        counts.set(delta, (counts.get(delta) || 0) + 1);
    }

    /* Most frequent first: the pattern reads as the common answer with its exceptions after. */
    const entries = [...counts.entries()].sort((left, right) => right[1] - left[1]);

    const parts = [];

    for (const [delta, count] of entries) {
        parts.push(signedHex(delta) + " ×" + count);
    }

    return parts.join(", ");
}

function joinNames(names) {
    if (names.length === 0) {
        return "none";
    }

    return names.join(",");
}

// ----- Formatting -----

function formatCounters(counters) {
    const parts = [];

    for (let index = 0; index < COUNTER_COUNT; index++) {
        parts.push("c" + index + "=" + hex(counters[index]));
    }

    return parts.join(" ");
}

function formatAllDeltas(deltas) {
    const parts = [];

    for (let index = 0; index < COUNTER_COUNT; index++) {
        parts.push("c" + index + "=" + signedHex(deltas[index]));
    }

    return parts.join(" ");
}

function formatCounterRange(start, end) {
    const parts = [];

    for (let index = 0; index < COUNTER_COUNT; index++) {
        parts.push("c" + index + "=" + hex(start[index]) + "->" + hex(end[index]));
    }

    return parts.join(" ");
}

function formatCounterValue(sample, index) {
    if (!sample.ok) {
        return "c" + index + "=? (" + sample.stage + ")";
    }

    return "c" + index + "=" + hex(sample.counters[index]);
}

function hex(value) {
    if (!Number.isFinite(value)) {
        return "?";
    }

    return "0x" + Number(value).toString(16);
}

function signedHex(value) {
    if (!Number.isFinite(value)) {
        return "?";
    }

    if (value < 0) {
        return "-" + hex(-value);
    }

    return hex(value);
}

function note(text) {
    const pending = log(text);

    if (pending && typeof pending.catch === "function") {
        pending.catch(() => {});
    }
}
