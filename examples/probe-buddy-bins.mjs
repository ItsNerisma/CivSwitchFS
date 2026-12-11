/*
 * Buddy bins: map the allocator's short-extent bins by watching the heap answer batches.
 *
 * Every cmd 400 open allocates one class-2 object, 0x20 bytes on the service heap. A batch of
 * 128 costs exactly one page of the free counter (cmd 1009, counter 5) as long as the bin that
 * owns the 0x20 chunks still has an extent to serve from. The ladder opens one batch after
 * another and reads the free settled around each one, so the delta per batch names the regime:
 *
 *   delta = 0x1000    one page consumed, the bin served its chunks from an existing extent
 *   delta != 0x1000   the bin ran out and the allocator split a larger extent for the batch
 *
 * The sonde: cmd 200 (a content storage) costs about three pages. One open every
 * BIN3_PROBE_INTERVAL batches, on its own arena because cmd 200 caps at 10 per session, tells
 * whether the bin above still serves from its own extents:
 *
 *   open-delta  ~0          served from existing slab chunks, no carve, the bin is not consumed
 *   open-delta  -0x3000     exactly three pages consumed, the bin had an extent
 *   open-delta  < -0x3000   a split from a larger bin paid for the open
 *
 * The free is read settled, not sampled: cmd 1009 clears its report counters on every read, so
 * one reading is the minimum since the previous one. The read repeats until two consecutive
 * readings agree; each reading's two IPC round-trips are the settle delay, because the runtime
 * has no timer to sleep with.
 *
 * Safety: read-only, no write, no commit, no command with arguments. The ladder stops at
 * PROBE_FLOOR_BYTES (0x7E000), above the freeze measured on 2026-12-08. Every object is closed
 * in reverse batch order, the arenas are closed after their objects, and the drift line shows
 * whether the heap came back.
 *
 * Usage: npm run send -- --entry examples/probe-buddy-bins.mjs <console-ip> --save-logs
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

const OBJECTS_PER_PAGE = 128;     /* 128 chunks of 0x20 = 0x1000, one page per batch. */
const MAX_BATCHES = 200;          /* up to 200 pages of pressure before the probe's own bound. */
const BATCH_EXPECTED_DELTA = 0x1000;

/* The free below which the service stops having room for its own transients: 0x67000 froze it
   on 2026-12-08, the wave keeps its own floor at 0x78000, and this probe stays above both. */
const PROBE_FLOOR_BYTES = 0x7E000;

const SETTLE_MAX_POLLS = 10;      /* max readings before the free is called unsettled. */

const DEVICE_CMD = 400;           /* cmd 400 = class-2 object, 0x20 bytes each. */
const STORAGE_CMD = 200;          /* cmd 200 = content storage, about three pages. */

const BIN3_PROBE_ENABLED = true;
const BIN3_PROBE_INTERVAL = 10;   /* probe bin 3 every N batches. */

// ----- Entry point -----

export async function run() {
    const packet = allocPage(PACKET_BYTES);
    const counterPacket = allocPage(PACKET_BYTES);

    if (!packet || !counterPacket) {
        await note("BIN: could not allocate the probe buffers");
        return;
    }

    const reader = openFspSessionDiagnostic(packet);

    if (reader.handle === 0) {
        await note("BIN: the reader session was refused at " + reader.step +
            " rc=" + hex(reader.rc) + " result=" + hex(reader.result) +
            " transport=" + hex(reader.transport));
        return;
    }

    const start = settledFree(reader.handle, counterPacket);

    if (!start.ok) {
        await note("BIN: the settled read failed at start (" + start.reason + ")");
        closeHandle(reader.handle);
        return;
    }

    const arena = createArena(packet);

    if (!arena.ok) {
        await note("BIN: the main arena was refused at " + arena.stage +
            " result=" + hex(arena.result) + " transport=" + hex(arena.transport));
        closeHandle(reader.handle);
        return;
    }

    /* The sonde needs its own session: cmd 200 counts against a per-session cap of 10 and
       mixing it with the ladder's objects would change what each delta is attributed to. */
    let bin3Arena = null;

    if (BIN3_PROBE_ENABLED) {
        bin3Arena = createArena(packet);

        if (!bin3Arena.ok) {
            await note("BIN: the sonde arena was refused at " + bin3Arena.stage +
                " result=" + hex(bin3Arena.result) + " transport=" + hex(bin3Arena.transport) +
                ", the sonde is disabled for this run");
        }
    }

    const state = {
        stop: "limit",
        code: 0,
        transport: 0,
        objectsTotal: 0,
        objectsByBatch: [],
        batches: [],
        splits: [],
        bin3Probes: []
    };

    await note("BIN: start free=" + hex(start.free) + " settled-polls=" + start.polls);

    await runLadder(state, arena, bin3Arena, reader.handle, packet, counterPacket);
    await releaseBatches(state, arena, reader.handle, packet, counterPacket);

    closeHandle(arena.session);

    if (bin3Arena !== null && bin3Arena.ok) {
        closeHandle(bin3Arena.session);
    }

    const end = settledFree(reader.handle, counterPacket);

    if (end.ok) {
        await note("BIN DRIFT start=" + hex(start.free) + " end=" + hex(end.free) +
            " delta=" + signedHex(end.free - start.free));
    } else {
        await note("BIN DRIFT start=" + hex(start.free) + " end=? (" + end.reason + ")");
    }

    await printSummary(state, start, end);

    closeHandle(reader.handle);
}

// ----- Pass A: the pressure ladder -----

async function runLadder(state, arena, bin3Arena, reader, packet, counterPacket) {
    for (let batch = 1; batch <= MAX_BATCHES; batch++) {
        const before = settledFree(reader, counterPacket);

        if (!before.ok) {
            state.stop = before.reason;
            await note("BIN: the settled before-read failed at batch " + batch +
                " (" + before.reason + ")");
            return;
        }

        /* Whatever the open returns, the objects it placed are recorded: the release pass
           closes a partial batch as faithfully as a full one. */
        const opened = openBatch(arena, packet, OBJECTS_PER_PAGE);
        state.objectsByBatch.push(opened.objectIds);
        state.objectsTotal = state.objectsTotal + opened.objectIds.length;

        if (!opened.ok) {
            state.stop = "refusal";
            state.code = opened.result;
            state.transport = opened.transport;
            await note("BIN batch " + batch + ": cmd 400 refused after " +
                opened.objectIds.length + " objects result=" + hex(opened.result) +
                " transport=" + hex(opened.transport));
            return;
        }

        const after = settledFree(reader, counterPacket);

        if (!after.ok) {
            state.stop = after.reason;
            await note("BIN: the settled after-read failed at batch " + batch +
                " (" + after.reason + ")");
            return;
        }

        const delta = before.free - after.free;
        state.batches.push({batch, delta, free: after.free});

        await note("BIN batch " + batch + " delta=" + hex(delta) + " free=" + hex(after.free) +
            " settled-polls=" + after.polls + " moved=" + after.moved +
            " objects-total=" + state.objectsTotal);

        /* One page is the expected cost of 128 chunks of 0x20. Anything else means the bin
           that owns them stopped serving and the allocator carved or split for the batch. */
        if (delta !== BATCH_EXPECTED_DELTA) {
            state.splits.push({batch, delta});
            await note("BIN batch " + batch + " SPLIT delta=" + hex(delta) +
                " (expected " + hex(BATCH_EXPECTED_DELTA) + ")");
        }

        if (after.free < PROBE_FLOOR_BYTES) {
            state.stop = "floor";
            await note("BIN: the ladder stops at batch " + batch +
                ", the free floor is reached at " + hex(after.free));
            return;
        }

        if (BIN3_PROBE_ENABLED && bin3Arena?.ok && batch % BIN3_PROBE_INTERVAL === 0) {
            const probe = await probeBin3(batch, bin3Arena, reader, packet, counterPacket);
            state.bin3Probes.push(probe);
        }
    }

    state.stop = "limit";
}

// ----- Pass B: the bin-3 sonde -----

/*
 * One cmd 200 open on the sonde arena, closed immediately. The open delta says whether the bin
 * above the ladder's chunks still serves from its own extents, and the close delta says
 * whether the pages came back with the object. The deltas are signed as the heap moves:
 * negative is consumed, positive is returned.
 */
async function probeBin3(batch, arena, reader, packet, counterPacket) {
    const before = settledFree(reader, counterPacket);

    if (!before.ok) {
        await note("BIN3 after-batch=" + batch + ": the settled before-read failed (" +
            before.reason + ")");
        return {batch, openDelta: null, closeDelta: null, note: before.reason};
    }

    const opened = openDomainObject(arena.session, arena.root, STORAGE_CMD, packet);

    if (!opened.ok) {
        await note("BIN3 after-batch=" + batch + ": cmd 200 refused result=" +
            hex(opened.result) + " transport=" + hex(opened.transport));
        return {batch, openDelta: null, closeDelta: null, refused: opened.result};
    }

    const afterOpen = settledFree(reader, counterPacket);

    if (!afterOpen.ok) {
        closeDomainObjectNow(arena.session, opened.object, packet);
        await note("BIN3 after-batch=" + batch + ": the settled open-read failed (" +
            afterOpen.reason + ")");
        return {batch, openDelta: null, closeDelta: null, note: afterOpen.reason};
    }

    const openDelta = afterOpen.free - before.free;

    closeDomainObjectNow(arena.session, opened.object, packet);

    const afterClose = settledFree(reader, counterPacket);

    if (!afterClose.ok) {
        await note("BIN3 after-batch=" + batch + ": the settled close-read failed (" +
            afterClose.reason + ")");
        return {batch, openDelta, closeDelta: null, note: afterClose.reason};
    }

    const closeDelta = afterClose.free - afterOpen.free;

    await note("BIN3 after-batch=" + batch + " open-delta=" + signedHex(openDelta) +
        " close-delta=" + signedHex(closeDelta) + " free=" + hex(afterClose.free));

    return {batch, openDelta, closeDelta};
}

// ----- Pass C: the release -----

/*
 * Close the objects in reverse batch order, the reverse of the opening order, and read the
 * free after each batch: whether the pages come back one batch at a time is part of the map.
 */
async function releaseBatches(state, arena, reader, packet, counterPacket) {
    let previousFree = null;

    for (let index = state.objectsByBatch.length - 1; index >= 0; index--) {
        const batchNumber = index + 1;
        const failures = closeObjects(arena.session, state.objectsByBatch[index], packet);
        const sample = settledFree(reader, counterPacket);

        if (!sample.ok) {
            await note("BIN release batch " + batchNumber + ": the settled read failed (" +
                sample.reason + ")");
            previousFree = null;
            continue;
        }

        await note("BIN release batch " + batchNumber +
            " objects=" + state.objectsByBatch[index].length +
            " closeFailures=" + failures + " free=" + hex(sample.free) +
            " returned=" + formatReturned(previousFree, sample.free));

        previousFree = sample.free;
    }
}

// ----- Settled reads -----

/*
 * cmd 1009 clears its report counters on every read, so one reading is the minimum since the
 * previous one. sampleFree already reads twice to close the previous interval; the settled
 * read repeats that until two consecutive readings agree. Each reading's two IPC round-trips
 * are the settle delay, because the runtime has no timer to sleep with.
 */
function settledFree(session, packet) {
    let previous = null;
    let polls = 0;
    let moved = 0;

    for (let poll = 0; poll < SETTLE_MAX_POLLS; poll++) {
        const sample = sampleFree(session, packet);

        if (!sample.ok) {
            return {ok: false, reason: "counter-" + sample.stage, polls, moved};
        }

        polls++;

        if (previous !== null && sample.free === previous) {
            return {ok: true, free: sample.free, polls, moved};
        }

        if (previous !== null) {
            moved++;
        }

        previous = sample.free;
    }

    return {ok: false, reason: "unsettled", polls, moved, last: previous};
}

// ----- Batch opening -----

function openBatch(arena, packet, count) {
    const objectIds = [];

    for (let index = 0; index < count; index++) {
        const opened = openDomainObject(arena.session, arena.root, DEVICE_CMD, packet);

        if (!opened.ok) {
            return {ok: false, objectIds, result: opened.result, transport: opened.transport};
        }

        objectIds.push(opened.object);
    }

    return {ok: true, objectIds, result: 0, transport: 0};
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
 * cmd 1009 clears its report counters on every read, so one reading is the minimum since
 * the previous one. Two readings in a row give the current free: the first closes the
 * previous interval, the second covers the near-empty one that follows.
 */
function sampleFree(session, packet) {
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

        last = {ok: true, counters, free: counters[FREE_COUNTER_INDEX]};
    }

    return last;
}

// ----- Reporting -----

async function printSummary(state, start, end) {
    let endFreeText = "?";
    let driftText = "?";

    if (end.ok) {
        endFreeText = hex(end.free);
        driftText = signedHex(end.free - start.free);
    }

    await note("BIN SUMMARY batches=" + state.batches.length + " objects=" + state.objectsTotal +
        " start-free=" + hex(start.free) + " end-free=" + endFreeText + " drift=" + driftText +
        " splits=" + state.splits.length + " stop=" + state.stop +
        " code=" + hex(state.code) + " transport=" + hex(state.transport));

    const unique = new Map();

    for (const record of state.batches) {
        const count = unique.get(record.delta) || 0;
        unique.set(record.delta, count + 1);
    }

    const deltaParts = [];

    for (const [delta, count] of unique) {
        deltaParts.push(hex(delta) + ":" + count);
    }

    let deltasText = "none";

    if (deltaParts.length > 0) {
        deltasText = deltaParts.join(" ");
    }

    await note("BIN SUMMARY deltas " + deltasText);

    const bin3Parts = [];

    for (const probe of state.bin3Probes) {
        bin3Parts.push("batch=" + probe.batch + " open=" + signedHex(probe.openDelta) +
            " close=" + signedHex(probe.closeDelta));
    }

    let bin3Text = "none";

    if (bin3Parts.length > 0) {
        bin3Text = bin3Parts.join("; ");
    }

    await note("BIN SUMMARY bin3-probes " + state.bin3Probes.length + " " + bin3Text);

    /* A regime change is a batch whose delta differs from the previous batch's, the border
       between two bin regimes even when neither delta is the expected one. */
    const regimeParts = [];
    let previousDelta = null;

    for (const record of state.batches) {
        if (previousDelta !== null && record.delta !== previousDelta) {
            regimeParts.push("batch=" + record.batch + " " + hex(previousDelta) +
                "->" + hex(record.delta));
        }

        previousDelta = record.delta;
    }

    let regimeText = "none";

    if (regimeParts.length > 0) {
        regimeText = regimeParts.join("; ");
    }

    await note("BIN SUMMARY regime-changes " + regimeParts.length + " " + regimeText);
}

// ----- Formatting -----

function formatReturned(previousFree, free) {
    if (previousFree === null) {
        return "?";
    }

    return signedHex(free - previousFree);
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
