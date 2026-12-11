/*
 * Drain capacity: how far each grooming vehicle goes before the service says no.
 *
 * The pipeline drains two things with two zero-argument opens, and feeds a third
 * with plain reads:
 *
 *   cmd 2    the "light", one class-0x600 chunk per open, the solver's unit
 *   cmd 200  a content storage, the same chunk plus its construction, the drain's unit
 *   0x4000   the buffer manager's cache blocks, the groom's fill unit
 *
 * Every number the solver uses for those - 9 objects per session, 0x1B30 per open,
 * the lake's depth - was measured on one boot and never pushed to its refusal. What
 * the grooming phase can actually count on is the minimum of three ceilings, and only
 * one of them belongs to the class:
 *
 *   objects per session   the server's own counter (cmif 0x328e02 at the refusal)
 *   sessions available    fsp-srv accepts 59 clients in total, shared with the game
 *                         and the system applets, so our share is a residual
 *   free budget           the bytes left before the service freezes (~0x67000)
 *
 * This probe measures all three, per vehicle, and prints the reason and the code that
 * ended each ladder. The class itself is never read: no oracle exposes it (ALLOC-16/17),
 * so the label comes from the cost and from the corpus tables, not from a read.
 *
 * Passes, in this order because the early ones are the cheap ones and the last one can
 * freeze the service:
 *
 *   S  sd card          one cmd 18 on a dedicated session: a handle and a GetEntryType
 *                       answer the permission question, or the CMIF result names the refusal
 *   A  vehicle ladder   cmd 2 with NO floor, on a fresh domain session: open until the free
 *                       budget is spent, logging every delta, so the front shows up or the
 *                       service freezes and the last line is the boundary. Then cmd 200
 *                       with the floor, the storage cap
 *   B  session split    after a refusal, one open on a SECOND session: success means
 *                       the cap is per session, the same code means it is global
 *   C  cache blocks     read distinct 0x4000 blocks on a content storage, watching c3:
 *                       this is the groom's dose
 *   D  session ladder   OFF by default, see below: open fsp sessions until the service
 *                       refuses, holding them
 *
 * Safety: every open is zero-argument and read-only. No write, no commit, no
 * SetSdCardAccessibility, no device command. Every handle is closed in reverse with the free
 * drift printed at the end, except when the end pass freezes: there the last log line is the
 * measurement. Pass D is OFF by default: the 2026-12-10 run measured it the hard way, 38
 * sessions held and the next open killed the console with no error code (ALLOC-65). A run
 * that flips SESSION_LADDER_ENABLED accepts that reboot.
 *
 * Reading the result, one line per ceiling:
 *
 *   0x328e02 at N opens   the object counter: N is the cap, and the split verdict says
 *                         whether more sessions buy more objects
 *   0x326402              the service port: fsp-srv's 59 clients are all taken
 *   0x346A02              the open-count limit: the counter is FS-wide, not per session
 *   transport 0x...       a session died: the wire is wrong, not the heap
 *   step=sm-service       sm refused the service itself, before fsp-srv saw us
 *   stop=floor            the free ran out before the class did: the printed free is
 *                         the highest the budget allowed, not the ceiling
 *   stop=front            a page carve entered: the class's cache is exhausted and the
 *                         cap was never reached
 *   stop=limit            the probe's own bound, not the service: raise it and rerun
 *   stop=skipped          pass D was not run, the ladder is off by default
 *   split=per-session     the refusal is ours to raise with sessions
 *   split=global          more sessions will not help
 *
 * The free is counter 5 of cmd 1009 as the solver reads it; the buffer manager's counter
 * 3 is printed at the start and, for the cache pass, per block (`dbuf`), because the
 * 0x4000 block lives in that region and not in c5.
 *
 * Runs of 2026-12-10:
 *
 *   15:03 (`140301-599Z`)  cmd 2  256 lights on ONE session, 0x1c40 each, no refusal
 *                          cmd 200  10 then 0x328e02, split=per-session
 *                          cache    256 blocks, c5 delta 0: c5 was the wrong counter
 *                          sessions 38 held, the next open killed the console (ALLOC-65)
 *   15:09 (`140941-007Z`)  cmd 2  454 lights, one front at 268, stop=floor, drift 0x0
 *                          cache    c3 0x14000 then 0 after one read: a transient
 *   15:12 (`141218-938Z`)  cmd 2  454 lights, NO front, stop=floor, drift 0x0
 *                          cache    c3 0x1d2c000 down to 0x1d14000 over 256 reads:
 *                                   0x18000 for 4 MB read, no dose per read
 *                          sessions skipped
 *
 * The front is not a stable property: 268 on one run, none on the next, same boot and same
 * start free. 454 is the probe's own floor arithmetic, not a service limit.
 *
 * Pass D cost the console a reboot and bought one number that can be derived instead.
 * Everything it measures comes after the useful passes on purpose, and it stays disabled
 * until someone needs the residual again.
 *
 * Usage: npm run send -- --entry examples/probe-drain-capacity.mjs <console-ip> --save-logs
 */

import coreRuntime from "../src/core/runtime.mjs";
import {log} from "../src/core/logger.mjs";

const {
    allocPage,
    closeDomainObjectNow,
    closeHandle,
    cmifReply,
    ipcGetEntryType,
    ipcStorageGetSize,
    ipcStorageRead,
    openContentStorageDiagnostic,
    openFspSessionDiagnostic,
    prepPacket,
    read32,
    read64,
    sendIPC,
    write16
} = coreRuntime;

const PACKET_BYTES = 0x2000;
const BLOCK_BYTES = 0x4000;

/* One run of a ladder is a probe, not a drain: these bound a runaway, not the study. */
/* The 2026-12-10 run stopped at 256 on the probe's own bound with the service still serving. */
const MAX_OBJECTS_PER_VEHICLE = 512;
const MAX_BLOCK_READS = 256;
const SESSION_SANITY_LIMIT = 96;

/*
 * Pass D is measured (ALLOC-65) and it is not a refusal: 38 sessions held, then the console
 * died on the next open. Reproducing it costs a reboot and answers nothing, so it is off by
 * default; a payload that wants the number again flips this and accepts the reboot.
 */
const SESSION_LADDER_ENABLED = false;

/*
 * The free below which the service stops having room for its own transients. 0x67000
 * froze it on 2026-12-08, the wave keeps its own floor at 0x78000, and this probe stays
 * 0x6000 above that: the budget ceiling is read, never provoked.
 */
const PROBE_FLOOR_BYTES = 0x7E000;

/* The reserve a floor check keeps for the open it is about to send, before its cost is known. */
const OPEN_RESERVE_BYTES = 0x2000;

/*
 * The front: a delta this far above the vehicle's own cost is a page carve under the
 * chunk, not a serve from the cache. The 0x800 margin is the solver's.
 */
const FRONT_BYTES = 0x800;

const COUNTER_COUNT = 16;
const FREE_COUNTER_INDEX = 5;
const BUFFER_COUNTER_INDEX = 3;
const MEMORY_REPORT_CMD = 1009;
const CMIF_MAGIC = 0x49434653;
const SFCO_MAGIC = 0x4F434653;
const DOMAIN_HEADER = 0x10;
const DOMAIN_BOX = 0x20;
const DOMAIN_RESULT = 0x28;
const DOMAIN_OBJECT = 0x30;

const LIGHT_CMD = 2;
const STORAGE_CMD = 200;
const SD_OPEN_CMD = 18;

/*
 * The end pass answers the question the floor was hiding: does the front always show when the
 * whole free budget is spent? With the floor off the ladder spends it and the service freezes
 * under its own working room (~0x67000 measured 2026-12-08), so the last `CAP light` line of
 * the log is the answer: its free is the boundary, its delta says whether a page was carved.
 * It runs first, on the freshest heap, and a freeze there only costs the storage and cache
 * re-confirmation.
 */
const LIGHT_END_PASS = true;
const LIGHT_END_FLOOR_BYTES = 0x0;

// ----- Entry point -----

export async function run() {
    const packet = allocPage(PACKET_BYTES);
    const counterPacket = allocPage(PACKET_BYTES);
    const readBuffer = allocPage(BLOCK_BYTES);

    if (!packet || !counterPacket || !readBuffer) {
        await note("CAP: could not allocate the probe buffers");
        return;
    }

    const reader = openFspSessionDiagnostic(packet);

    if (reader.handle === 0) {
        await note("CAP: the reader session was refused at " + reader.step +
            " rc=" + hex(reader.rc) + " result=" + hex(reader.result) +
            " transport=" + hex(reader.transport));
        return;
    }

    const start = sampleFree(reader.handle, counterPacket);

    if (!start.ok) {
        await note("CAP: the counter would not read at start (" + describeSample(start) + ")");
        closeHandle(reader.handle);
        return;
    }

    await note("CAP: start free=" + hex(start.free) + " buffer=" + hex(start.counters[BUFFER_COUNTER_INDEX]));

    const sd = await measureSdMount(reader.handle, packet, counterPacket);
    const vehicles = [];
    const planned = [];

    if (LIGHT_END_PASS) {
        planned.push({name: "light-end", cmd: LIGHT_CMD, floor: LIGHT_END_FLOOR_BYTES});
    } else {
        planned.push({name: "light", cmd: LIGHT_CMD, floor: PROBE_FLOOR_BYTES});
    }

    planned.push({name: "storage", cmd: STORAGE_CMD, floor: PROBE_FLOOR_BYTES});

    for (const vehicle of planned) {
        const measured = await measureVehicle(vehicle, reader.handle, packet, counterPacket);

        vehicles.push(measured);

        if (measured.abort) {
            await note("CAP: the probe stops after " + measured.name + " (" + measured.detail + ")");
            closeHandle(reader.handle);
            return;
        }
    }

    const cache = await measureCacheBlocks(reader.handle, packet, counterPacket, readBuffer);
    const sessions = await measureSessionCeiling(reader.handle, packet, counterPacket);
    const end = sampleFree(reader.handle, counterPacket);

    await printSummary({vehicles, cache, sd, sessions, start, end});

    closeHandle(reader.handle);
}

// ----- Pass A and B: one vehicle, one session, then a second session -----

/**
 * Open one vehicle until it refuses, then ask a fresh session whether the refusal is
 * per session. Everything opened here is closed before returning, in reverse order.
 *
 * @returns {object} Vehicle name, cost, served count, fronts, stop reason, code and the
 * second-session verdict; `abort` is set when the session itself is unusable.
 */
async function measureVehicle(vehicle, reader, packet, counterPacket) {
    const arena = createArena(packet);

    if (!arena.ok) {
        await note("CAP " + vehicle.name + ": the arena was refused at " + arena.stage +
            " result=" + hex(arena.result) + " transport=" + hex(arena.transport));
        return {name: vehicle.name, abort: true, detail: "arena " + arena.stage};
    }

    const objects = [];
    const result = {name: vehicle.name, cmd: vehicle.cmd, floor: vehicle.floor, served: 0,
        cost: null, fronts: 0, stop: "limit", code: 0, transport: 0, split: "none"};

    for (let index = 0; index < MAX_OBJECTS_PER_VEHICLE; index++) {
        const before = sampleFree(reader, counterPacket);

        if (!before.ok) {
            result.stop = "counter";
            break;
        }

        const reserve = result.cost === null ? OPEN_RESERVE_BYTES : result.cost;

        if (before.free < vehicle.floor + reserve) {
            result.stop = "floor";
            result.free = before.free;
            break;
        }

        const opened = openDomainObject(arena.session, arena.root, vehicle.cmd, packet);

        if (!opened.ok) {
            result.stop = "refusal";
            result.code = opened.result;
            result.transport = opened.transport;
            break;
        }

        const after = sampleFree(reader, counterPacket);

        objects.push(opened.object);

        if (!after.ok) {
            result.stop = "counter";
            break;
        }

        const delta = before.free - after.free;

        /* A zero on the first open would make every later delta look like a front. */
        if (result.cost === null && delta > 0) {
            result.cost = delta;
        }

        if (result.cost !== null && delta >= result.cost + FRONT_BYTES) {
            result.fronts = result.fronts + 1;
        }

        result.served = result.served + 1;
        result.free = after.free;

        await note("CAP " + vehicle.name + " open " + result.served + " delta=" + hex(delta) +
            " free=" + hex(after.free) + " held=" + formatHeld(result));
    }

    if (result.stop === "refusal") {
        result.split = await measureSessionSplit(vehicle, result, packet);
    }

    const failures = closeObjects(arena.session, objects, packet);

    if (failures > 0) {
        await note("CAP " + vehicle.name + ": " + failures + " domain closes returned a transport error");
    }

    closeHandle(arena.session);

    await note("CAP " + vehicle.name + ": served=" + result.served + " cost=" + hex(result.cost) +
        " fronts=" + result.fronts + " stop=" + result.stop + " code=" + hex(result.code) +
        " transport=" + hex(result.transport) + " split=" + result.split +
        " floor=" + hex(vehicle.floor));

    return result;
}

/*
 * The discriminator the 2026-12-02 entry left open: one open on a session the ladder has
 * not touched. A success says the refusal was per session and more sessions buy more
 * objects; the same code says the counter is global or already stuck.
 */
async function measureSessionSplit(vehicle, result, packet) {
    const second = createArena(packet);

    if (!second.ok) {
        return "arena-" + second.stage;
    }

    const opened = openDomainObject(second.session, second.root, vehicle.cmd, packet);
    let verdict = "global";

    if (opened.ok) {
        verdict = "per-session";
        closeDomainObjectNow(second.session, opened.object, packet);
    } else if (opened.result !== result.code) {
        verdict = "other-" + hex(opened.result);
    }

    closeHandle(second.session);

    return verdict;
}

// ----- Pass S: the SD card, one open and one look -----

/*
 * The permission question the SD idea was stuck on: cmd 18 either returns an IFileSystem
 * handle or a CMIF result, and one IPC names it. A dedicated session carries the wire risk:
 * a wrong shape kills only itself. No write, no format, no accessibility change; a handle
 * gets one GetEntryType("/") to prove it is really the card and not a shape that happened
 * to answer.
 */
async function measureSdMount(reader, packet, counterPacket) {
    const session = openFspSessionDiagnostic(packet);
    const result = {opened: false, step: session.step, rc: session.rc, code: session.result,
        transport: session.transport, rootType: null, rootError: null, cost: null};
    const before = sampleFree(reader, counterPacket);

    if (session.handle === 0) {
        await note("CAP sd: the session was refused at " + session.step + " rc=" + hex(session.rc) +
            " result=" + hex(session.result) + " transport=" + hex(session.transport));
        return result;
    }

    prepPacket(packet, 4, 8, [[16, CMIF_MAGIC], [24, SD_OPEN_CMD]]);

    const transport = Number(sendIPC(session.handle, packet)) >>> 0;

    if (transport !== 0) {
        result.transport = transport;
        await note("CAP sd: cmd 18 transport=" + hex(transport));
        closeHandle(session.handle);
        return result;
    }

    const reply = cmifReply(packet);

    result.code = reply.result;

    if (reply.result !== 0 || reply.moves.length !== 1) {
        for (const handle of reply.moves) {
            closeHandle(handle);
        }

        for (const handle of reply.copies) {
            closeHandle(handle);
        }

        await note("CAP sd: cmd 18 refused result=" + hex(reply.result) +
            " moves=" + reply.moves.length + " copies=" + reply.copies.length);
        closeHandle(session.handle);
        return result;
    }

    const handle = Number(reply.moves[0]) >>> 0;
    const entry = ipcGetEntryType(handle, "/");
    const after = sampleFree(reader, counterPacket);

    result.opened = true;
    result.rootType = entry.type;
    result.rootError = entry.error;

    if (before.ok && after.ok) {
        result.cost = before.free - after.free;
    }

    await note("CAP sd: handle=" + hex(handle) + " root type=" + entry.type +
        " rootResult=" + hex(entry.error) + " cost=" + hex(result.cost) +
        " free=" + hex(after.free));

    closeHandle(handle);
    closeHandle(session.handle);

    return result;
}

// ----- Pass C: the buffer manager's cache ceiling -----

/*
 * Read distinct blocks and watch the buffer manager's own counter, 3. A miss lowers its
 * free; once the manager is at its floor it recycles, and the low-water mark stops
 * moving. The 2026-12-10 run showed the trap: the first read dropped c3 from 0x14000 to
 * 0, a ratio rule mistook that for a block cost and stopped after two reads. This version
 * never infers a cost, it just records the low-water mark over the whole pass.
 */
async function measureCacheBlocks(reader, packet, counterPacket, readBuffer) {
    const opened = openContentStorageDiagnostic(reader);
    const result = {blocks: 0, cost: null, stop: "size", code: 0, held: 0,
        heldBuffer: 0, startFree: null, startBuffer: null, minBuffer: null};

    if (opened.handle === 0) {
        result.stop = "open";
        result.code = opened.result;
        await note("CAP cache: the content storage was refused result=" + hex(opened.result) +
            " transport=" + hex(opened.transport));
        return result;
    }

    const sizeResult = ipcStorageGetSize(opened.handle);

    if (sizeResult.error !== 0 || !Number.isFinite(sizeResult.size) || sizeResult.size <= 0) {
        result.stop = "size-error";
        result.code = sizeResult.error;
        await note("CAP cache: size refused result=" + hex(sizeResult.error));
        closeHandle(opened.handle);
        return result;
    }

    const limit = Math.min(Math.floor(sizeResult.size / BLOCK_BYTES), MAX_BLOCK_READS);
    const start = sampleFree(reader, counterPacket);

    if (!start.ok) {
        result.stop = "counter";
        closeHandle(opened.handle);
        return result;
    }

    result.startFree = start.free;
    result.startBuffer = start.counters[BUFFER_COUNTER_INDEX];

    for (let index = 0; index < limit; index++) {
        const before = sampleFree(reader, counterPacket);

        if (!before.ok) {
            result.stop = "counter";
            break;
        }

        if (before.free < PROBE_FLOOR_BYTES + BLOCK_BYTES) {
            result.stop = "floor";
            result.code = 0;
            break;
        }

        const read = ipcStorageRead(opened.handle, index * BLOCK_BYTES, BLOCK_BYTES, readBuffer);
        const after = sampleFree(reader, counterPacket);

        if (read.error !== 0) {
            result.stop = "read";
            result.code = read.error;
            await note("CAP cache: read " + result.blocks + " refused result=" + hex(read.error) +
                " transport=" + hex(read.transport));
            break;
        }

        if (!after.ok) {
            result.stop = "counter";
            break;
        }

        const delta = before.free - after.free;
        const bufferDelta = before.counters[BUFFER_COUNTER_INDEX] -
            after.counters[BUFFER_COUNTER_INDEX];
        const bufferFree = after.counters[BUFFER_COUNTER_INDEX];

        if (result.cost === null && delta > 0) {
            result.cost = delta;
        }

        if (result.minBuffer === null || bufferFree < result.minBuffer) {
            result.minBuffer = bufferFree;
        }

        result.blocks = result.blocks + 1;
        result.held = result.startFree - after.free;
        result.heldBuffer = result.startBuffer - result.minBuffer;

        await note("CAP cache block " + result.blocks + " offset=" + hex(index * BLOCK_BYTES) +
            " delta=" + hex(delta) + " dbuf=" + hex(bufferDelta) +
            " free=" + hex(after.free) + " bufFree=" + hex(bufferFree) +
            " heldBuf=" + hex(result.heldBuffer));
    }

    closeHandle(opened.handle);

    await note("CAP cache: blocks=" + result.blocks + " cost=" + hex(result.cost) +
        " startBuf=" + hex(result.startBuffer) + " minBuf=" + hex(result.minBuffer) +
        " held=" + hex(result.held) + " heldBuf=" + hex(result.heldBuffer) +
        " stop=" + result.stop + " code=" + hex(result.code));

    return result;
}

// ----- Pass D: the session ceiling -----

async function measureSessionCeiling(reader, packet, counterPacket) {
    if (!SESSION_LADDER_ENABLED) {
        await note("CAP sessions: skipped, the 2026-12-10 run held 38 then killed the console " +
            "(ALLOC-65); set SESSION_LADDER_ENABLED to measure it again");
        return {opened: 0, stop: "skipped", step: "ok", rc: 0, code: 0, transport: 0};
    }

    return measureSessions(reader, packet, counterPacket);
}

/*
 * Hold sessions until the service refuses one, then close them in reverse. This is the
 * pass the safe form of this probe would skip: fsp-srv's pool is shared, so the count is
 * a residual of what the game and the applets already hold, and it can move between boots.
 */
async function measureSessions(reader, packet, counterPacket) {
    const held = [];
    const result = {opened: 0, stop: "limit", step: "ok", rc: 0, code: 0, transport: 0,
        firstFree: null, lastFree: null};
    let previous = sampleFree(reader, counterPacket);

    if (previous.ok) {
        result.firstFree = previous.free;
    }

    for (let index = 0; index < SESSION_SANITY_LIMIT; index++) {
        const opened = openFspSessionDiagnostic(packet);

        if (opened.handle === 0) {
            result.stop = "refusal";
            result.step = opened.step;
            result.rc = opened.rc;
            result.code = opened.result;
            result.transport = opened.transport;
            break;
        }

        held.push(opened.handle);
        result.opened = held.length;

        const current = sampleFree(reader, counterPacket);

        if (!current.ok) {
            result.stop = "counter";
            break;
        }

        result.lastFree = current.free;

        await note("CAP session " + result.opened + " free=" + hex(current.free) +
            " delta=" + formatFreeDelta(previous, current));

        if (current.free < PROBE_FLOOR_BYTES) {
            result.stop = "floor";
            break;
        }

        previous = current;
    }

    let failures = 0;

    for (let index = held.length - 1; index >= 0; index--) {
        if (Number(closeHandle(held[index])) >>> 0 !== 0) {
            failures = failures + 1;
        }
    }

    await note("CAP sessions: opened=" + result.opened + " stop=" + result.stop +
        " step=" + result.step + " rc=" + hex(result.rc) + " code=" + hex(result.code) +
        " transport=" + hex(result.transport) + " closeFailures=" + failures);

    return result;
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

function describeSample(sample) {
    if (sample.stage === "result") {
        return "result=" + hex(sample.result);
    }

    if (sample.stage === "transport") {
        return "transport=" + hex(sample.transport);
    }

    return sample.stage;
}

// ----- Reporting -----

async function printSummary({vehicles, cache, sd, sessions, start, end}) {
    await note("CAP SUMMARY");

    await note("CAP SUMMARY sd opened=" + sd.opened + " step=" + sd.step +
        " code=" + hex(sd.code) + " transport=" + hex(sd.transport) +
        " rootType=" + sd.rootType + " rootResult=" + hex(sd.rootError) +
        " cost=" + hex(sd.cost));

    for (const vehicle of vehicles) {
        await note("CAP SUMMARY " + vehicle.name + " cmd=" + vehicle.cmd +
            " served=" + vehicle.served + " cost=" + hex(vehicle.cost) +
            " fronts=" + vehicle.fronts + " stop=" + vehicle.stop +
            " code=" + hex(vehicle.code) + " split=" + vehicle.split);
    }
    await note("CAP SUMMARY cache blocks=" + cache.blocks + " cost=" + hex(cache.cost) +
        " startBuf=" + hex(cache.startBuffer) + " minBuf=" + hex(cache.minBuffer) +
        " held=" + hex(cache.held) + " heldBuf=" + hex(cache.heldBuffer) +
        " stop=" + cache.stop + " code=" + hex(cache.code));

    await note("CAP SUMMARY sessions opened=" + sessions.opened + " stop=" + sessions.stop +
        " step=" + sessions.step + " rc=" + hex(sessions.rc) + " code=" + hex(sessions.code) +
        " transport=" + hex(sessions.transport));

    if (start.ok && end.ok) {
        await note("CAP SUMMARY drift start=" + hex(start.free) + " end=" + hex(end.free) +
            " delta=" + signedHex(end.free - start.free));
    } else {
        await note("CAP SUMMARY drift unavailable (" + describeSample(end) + ")");
    }
}

function formatHeld(result) {
    if (result.cost === null || result.cost <= 0) {
        return "?";
    }

    return hex(result.served * result.cost);
}

function formatFreeDelta(before, after) {
    if (!before.ok || !after.ok) {
        return "?";
    }

    return signedHex(after.free - before.free);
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
