/*
 * Host tests for the solver wave's free-chunk drain arithmetic.
 *
 * The drainer mix is what puts the trigger's scratch in chunk 4 of P: long drainers absorb two
 * class-42 chunks, a short drainer absorbs one, and the two guards then carve P's four chunks.
 * An off-by-one here shifts the whole page and turns every aim into a miss, and the console is
 * the only place the sweep runs. The composition and the four sweep verdicts are pure, so they
 * are replayed here without a console.
 */

import assert from "node:assert/strict";
import {
    DRAIN_CHUNK_BYTES,
    DRAIN_CHUNKS_PER_LONG,
    DRAIN_CHUNKS_PER_SHORT,
    DRAIN_MAX_F,
    decideSweepAction,
    planDrainComposition,
    SWEEP_GUARD_CHUNKS,
    SWEEP_GUARD_WORKERS
} from "../examples/probe-solver-f.mjs";

/* ----- Geometry ----- */

assert.equal(DRAIN_CHUNK_BYTES, 0x330, "the class-42 stride is 0x330");
assert.equal(DRAIN_CHUNKS_PER_LONG, 2, "a long rename holds both normalized paths");
assert.equal(DRAIN_CHUNKS_PER_SHORT, 1, "a short rename holds only its source path");
assert.equal(SWEEP_GUARD_WORKERS, 2, "the wave fires two guards");
assert.equal(SWEEP_GUARD_CHUNKS, 4, "the guards hold four class-42 chunks");

/* ----- Every f the sweep can try ----- */

const expected = {
    0: {longDrainers: 0, shortDrainers: 0, totalDrainChunks: 0, totalWorkers: 2},
    1: {longDrainers: 0, shortDrainers: 1, totalDrainChunks: 1, totalWorkers: 3},
    2: {longDrainers: 1, shortDrainers: 0, totalDrainChunks: 2, totalWorkers: 3},
    3: {longDrainers: 1, shortDrainers: 1, totalDrainChunks: 3, totalWorkers: 4},
    4: {longDrainers: 2, shortDrainers: 0, totalDrainChunks: 4, totalWorkers: 4},
    5: {longDrainers: 2, shortDrainers: 1, totalDrainChunks: 5, totalWorkers: 5},
    6: {longDrainers: 3, shortDrainers: 0, totalDrainChunks: 6, totalWorkers: 5}
};

for (let f = 0; f <= DRAIN_MAX_F; f++) {
    const plan = planDrainComposition(f);

    assert.equal(plan.ok, true, "f=" + f + " is plannable");
    assert.equal(plan.f, f, "the plan carries its f");
    assert.equal(plan.longDrainers, expected[f].longDrainers,
                 "f=" + f + " long drainers");
    assert.equal(plan.shortDrainers, expected[f].shortDrainers,
                 "f=" + f + " short drainers");
    assert.equal(plan.totalDrainChunks, expected[f].totalDrainChunks,
                 "f=" + f + " absorbs exactly f chunks");
    assert.equal(plan.totalDrainChunks, f, "f=" + f + " drains exactly f");
    assert.equal(plan.totalWorkers, expected[f].totalWorkers,
                 "f=" + f + " expected parked handlers");
    assert.equal(plan.totalWorkers,
                 plan.longDrainers + plan.shortDrainers + SWEEP_GUARD_WORKERS,
                 "f=" + f + " counts drainers and guards");
}

/* ----- Rejections ----- */

for (const bad of [-1, -6, 1.5, 6.5, DRAIN_MAX_F + 1, NaN, Infinity]) {
    const plan = planDrainComposition(bad);

    assert.equal(plan.ok, false, "f=" + String(bad) + " is refused");
    assert.equal(typeof plan.error, "string", "f=" + String(bad) + " carries an error");
}

assert.equal(planDrainComposition(DRAIN_MAX_F).ok, true,
             "the maximum itself remains plannable");

/* ----- Sweep verdicts ----- */

assert.deepEqual(decideSweepAction({readback: "aliased", parkedCount: 0,
    expectedParked: 5, retriesLeft: 0}), {
    action: "success",
    reason: "the forged header reached the target array"
}, "an alias ends the sweep whatever the parking");

assert.deepEqual(decideSweepAction({readback: "original", parkedCount: 5,
    expectedParked: 5, retriesLeft: 0}), {
    action: "advance",
    reason: "every expected handler parked; the free list outlasted the drainers"
}, "a clean miss with every handler parked advances the walk");

assert.deepEqual(decideSweepAction({readback: "original", parkedCount: 4,
    expectedParked: 5, retriesLeft: 1}), {
    action: "retry",
    reason: "parking came short of the expected handlers"
}, "a short parking retries while budget remains");

assert.deepEqual(decideSweepAction({readback: "original", parkedCount: 4,
    expectedParked: 5, retriesLeft: 0}), {
    action: "advance",
    reason: "parking came short and no retry is budgeted"
}, "the first build advances instead of retrying");

assert.equal(decideSweepAction({readback: "changed", parkedCount: 5,
    expectedParked: 5, retriesLeft: 1}).action, "abort",
             "a changed readback is not a safe miss");
assert.equal(decideSweepAction({readback: "unreadable", parkedCount: 5,
    expectedParked: 5, retriesLeft: 1}).action, "abort",
             "an unreadable readback cannot be judged");
assert.equal(decideSweepAction({readback: "corrupted", parkedCount: 5,
    expectedParked: 5, retriesLeft: 1}).action, "abort",
             "a corrupted readback aborts the sweep");

console.log("solver-free-chunks: ok");
