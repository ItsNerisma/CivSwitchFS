/*
 * Host tests for the fixed production shot.
 *
 * The payload fires one shot on every attempt: four guards (slots 7, 8, 10 and 11), one
 * path fragment (slot 2), one held class-2 page and a 0x1000 payload aimed at 0x670. This
 * file pins that geometry, the guard plan it must pass, the overlap set the wave gates
 * read, and the dose accounting the copy wave reports.
 *
 * A failure here means the shipped shot no longer matches the heap geometry it was
 * calibrated against, which is the one thing the payload cannot discover before it writes.
 */

import assert from "node:assert/strict";
import {
    createFspIdentityConfig, describeDose, isDoseComplete
} from "../src/core/config.mjs";
import {SIZE_CLASSES} from "./heap-sim.mjs";

/* wave.mjs reads the injected core API at import; the builders tested here call no core. */
globalThis.__CIVSWITCH_CORE_API__ = {};
const {buildCopyPayloadPieces, rolesForWave} = await import("../src/core/helpers/wave.mjs");

const config = createFspIdentityConfig();

/* ----- The shipped shot ----- */

assert.equal(config.MARKER_OFFSET, 0x670, "the fixed aim");
assert.equal(config.PAYLOAD_BYTES, 0x1000, "two 0x800 payload pieces");
assert.equal(config.PAYLOAD_BYTES % config.SLOT_SIZE, 0, "the payload keeps the transport geometry");
assert.deepEqual(config.GUARD_ROLES, [7, 8, 10, 11], "the four rename slots hold the dose");
assert.deepEqual(config.guardDelays, [100000, 150000, 200000, 250000],
                 "every guard has one ascending delay");
assert.deepEqual(config.FRAGMENT_ROLES, [2], "one path slot carries the second piece");
assert.deepEqual(config.workerRoles, [0, 1, 2, 6, 9, 7, 8, 10, 11, 12],
                 "the launched roles in priority order");
assert.equal(config.workerRoles.length, config.WORKER_COUNT, "WORKER_COUNT counts the launched roles");
assert.deepEqual(rolesForWave(config), config.workerRoles, "rolesForWave returns the shipped list");
assert.equal(config.CLASS_PAGE_BURST_PAGES, 1, "one class-2 page held per attempt");
assert.equal(config.ALIAS_READBACK_SLOTS, 2, "two primed readback slots make a crossing visible");
assert.equal(config.BENCH_STOP_AFTER, "off", "the production run does not stop after the alias");
assert.equal(config.HIT_REPLAY_ATTEMPTS, 2, "a hit whose address stage missed gets two extra attempts");

/* ----- The aim is the allocator arithmetic on the two-page run ----- */

const guardChunks = config.GUARD_ROLES.length * 2;
const buffers = SIZE_CLASSES[42];
const arrayStride = SIZE_CLASSES[51].stride;
const pages = Math.floor(guardChunks / 5);
const chunks = guardChunks % 5;
const aimForRun = runPages => (runPages - pages) * 0x1000 - chunks * buffers.stride;

assert.equal(aimForRun(2), config.MARKER_OFFSET, "four guards on a two-page run land at 0x670");
assert.equal(aimForRun(3), 0x1670, "the same dose on a three-page run lands one page higher");
assert.equal(pages, 1, "eight chunks carve one full class-42 slab");
assert.equal(chunks, 3, "and three chunks of the next one before the trigger");
assert.equal(arrayStride, 0x600, "the descriptor array's chunk");
assert.ok(0x5a0 < arrayStride, "ten 0x90 descriptors fit in one chunk");
assert.ok(config.MARKER_OFFSET + config.CACHE_ALIAS_PREFIX.length + 1 <= config.PAYLOAD_BYTES,
          "the header and its terminator stay inside the armed payload");

/* ----- The overlap set the wave gates read ----- */

assert.deepEqual(config.throughRoles, ["commit", "frag0"], "the path roles carry the pieces");
assert.deepEqual(config.heldRoles, ["canary", "filler0", "filler1", "guard0", "guard1"],
                 "the canary and every guard are held");
assert.equal(config.heldRoles.length, config.GUARD_ROLES.length + 1, "one held role per guard");
assert.deepEqual(config.overlapRoles,
                 ["commit", "frag0", "canary", "filler0", "filler1", "guard0", "guard1"],
                 "the overlap set is both together");
assert.equal(config.OVERLAP_COUNT, 7, "seven roles answer the overlap gate");

/* ----- The payload: two 0x800 pieces, the second on slot 2 ----- */

{
    const pieces = buildCopyPayloadPieces([0xC2, 0x80, 0x02, 0x00], config);

    assert.equal(pieces.configured, true, "the shipped aim builds a payload");
    assert.equal(pieces.pieces.length, 2, "the trigger keeps piece 0, slot 2 carries piece 1");

    for (const piece of pieces.pieces) {
        assert.equal(piece.length, config.SLOT_SIZE, "every piece is a full 0x800 slot");
    }

    const maximumTail = config.PAYLOAD_BYTES - config.MARKER_OFFSET - 1;
    const refused = buildCopyPayloadPieces(new Array(maximumTail + 1).fill(0), config);

    assert.equal(refused.configured, false, "a tail past the payload end is refused");
    assert.equal(refused.error, "marker-out-of-range", "and names why");
}

/* ----- The dose gate covers every guard ----- */

{
    const labels = config.GUARD_ROLES.map(role => config.roleLabels[role]);
    const live = {};

    for (const label of labels) {
        live[label] = {relStartUs: -120, relEndUs: 80, durationUs: 200};
    }

    const full = describeDose({roleTimings: live, guardLabels: labels});

    assert.equal(full.guardCount, 4, "four guards configured");
    assert.equal(full.liveCount, 4, "all four in flight at the trigger");
    assert.equal(full.chunks, 8, "each live guard holds two 0x330 chunks");
    assert.equal(full.expectedChunks, 8, "the aim assumes the full eight");
    assert.equal(isDoseComplete(full), true, "the full dose passes the gate");

    const late = describeDose({roleTimings: {...live,
        [labels[3]]: {relStartUs: 0, relEndUs: 200}}, guardLabels: labels});

    assert.equal(late.liveCount, 3, "a guard queued on the trigger's tick is late");
    assert.deepEqual(late.late.map(entry => entry.label), [labels[3]], "and the gate names it");
    assert.equal(isDoseComplete(late), false, "an under-delivered dose never passes");

    const empty = describeDose({roleTimings: null, guardLabels: labels});

    assert.equal(empty.liveCount, 0, "no timings means no measured dose");
    assert.equal(isDoseComplete(empty), false, "an empty dose is rejected");
    assert.equal(isDoseComplete({guardCount: 0, liveCount: 0}), false,
                 "a config with no guard can never complete a dose");
}

console.log("fixed shot: ok");
