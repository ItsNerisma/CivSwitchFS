/*
 * Host tests for the solver's settled-level reading.
 *
 * cmd 1009 answers with the minimum free since the previous read, so a single sample is the
 * deepest point of the interval before it, never the level. Two consecutive identical samples
 * are the only reading that is the level itself. Every bracket that claims a delta settles
 * both ends, and the settle never refuses: a counter that never calms is a premise we cannot
 * read. These cases pin the arithmetic down without a console.
 */

import assert from "node:assert/strict";
import {SETTLE_MAX_POLLS, SETTLE_POLL_MS, settledLevel} from "../examples/probe-solver-f.mjs";

/* ----- Budget ----- */

assert.equal(SETTLE_MAX_POLLS, 10, "ten polls bound the wait");
assert.equal(SETTLE_POLL_MS, 20, "twenty milliseconds between polls, the fork's own interval");

/* ----- The quiet case: two samples already agree ----- */

assert.deepEqual(settledLevel([0x1000, 0x1000]), {
    ok: true,
    free: 0x1000,
    polls: 2,
    moved: 0
}, "a quiet counter settles on the second sample");

/* ----- A dip then quiet: the returned value is the level after the dip ----- */

assert.deepEqual(settledLevel([0x1D3A00, 0x1D31B0, 0x1D31B0]), {
    ok: true,
    free: 0x1D31B0,
    polls: 3,
    moved: 1
}, "the first sample is the interval before the read, so the pair is the level");

/* ----- Never quiet: unsettled, with the churn counted ----- */

assert.deepEqual(settledLevel([1, 2, 3, 4]), {
    ok: false,
    reason: "unsettled",
    polls: 4,
    moved: 3
}, "four different samples are a reading we cannot use");

assert.deepEqual(settledLevel([]), {
    ok: false,
    reason: "too-few-samples",
    polls: 0,
    moved: 0
}, "no samples at all");
assert.deepEqual(settledLevel([5]), {
    ok: false,
    reason: "too-few-samples",
    polls: 1,
    moved: 0
}, "one sample can never be a level");

/* ----- The poll budget is a hard stop ----- */

assert.deepEqual(settledLevel([1, 2, 3, 3], {maxPolls: 4}), {
    ok: true,
    free: 3,
    polls: 4,
    moved: 2
}, "a pair on the last allowed poll still counts");

assert.deepEqual(settledLevel([1, 2, 2], {maxPolls: 2}), {
    ok: false,
    reason: "unsettled",
    polls: 2,
    moved: 1
}, "a pair found past the budget is not a reading");

/* ----- Garbage in the series is dropped, not trusted ----- */

assert.deepEqual(settledLevel([0x800, null, 0x800, 0x800]), {
    ok: true,
    free: 0x800,
    polls: 3,
    moved: 0
}, "a failed sample is skipped instead of breaking the pair");

assert.deepEqual(settledLevel([NaN, Infinity]), {
    ok: false,
    reason: "too-few-samples",
    polls: 0,
    moved: 0
}, "non-finite samples are not samples");

/* ----- A page-sized dip is read as itself, not smoothed ----- */

assert.deepEqual(settledLevel([0x145AE0, 0x144AE0, 0x144AE0]), {
    ok: true,
    free: 0x144AE0,
    polls: 3,
    moved: 1
}, "the settle keeps the amount; it only removes the interval artefact");

console.log("solver-settle: ok");
