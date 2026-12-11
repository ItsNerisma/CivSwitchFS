/*
 * Host tests for the landing verdict, the instrument that separates the two failure regimes
 * of a release: tranches still in flight ("steps-late" -- the wait left too early) versus
 * the return landed and the live game ate it ("eaten-after-max" -- no wait can help). A
 * "stable" verdict under a misbehaving pass is the third regime, the class settling later
 * than the counter; that one is read from the run's log against the pass's own serves, not
 * from this arithmetic. These cases pin the classification down without a console.
 */

import assert from "node:assert/strict";
import {classifyLanding, LANDING_STEP_BYTES} from "../examples/probe-solver-f.mjs";

/* ----- Threshold ----- */

assert.equal(LANDING_STEP_BYTES, 0x1000,
             "0x1000 rejects the counter's 0x50 jitter and accepts the 0x1080 tranche and the 0x1C48 light");

/* ----- Canal 1, the clean close: trough, lift, flat ----- */

assert.deepEqual(classifyLanding([
    {t: 0, free: 0x1A0000},
    {t: 2, free: 0x2A15C0},
    {t: 5, free: 0x2A15C0},
    {t: 10, free: 0x2A15C0}
]), {
    ok: true, verdict: "stable", flatAtMs: 5,
    maxFree: 0x2A15C0, lastFree: 0x2A15C0, samples: 4
}, "a synchronous close settles at the second sample and never moves again");

/* ----- The tranche: flat, then a step above the threshold ----- */

assert.deepEqual(classifyLanding([
    {t: 0, free: 0x1A0000},
    {t: 2, free: 0x2A0000},
    {t: 5, free: 0x2A0000},
    {t: 2100, free: 0x2A0000},
    {t: 2200, free: 0x2A1080},
    {t: 2300, free: 0x2A1080}
]), {
    ok: true, verdict: "steps-late", flatAtMs: 5,
    maxFree: 0x2A1080, lastFree: 0x2A1080, samples: 6
}, "a step after a certified flat is a tranche the wait left behind");

/* ----- The sub-threshold blip does not cry wolf ----- */

assert.deepEqual(classifyLanding([
    {t: 0, free: 0x1A0000},
    {t: 2, free: 0x2A0000},
    {t: 5, free: 0x2A0000},
    {t: 2100, free: 0x2A0F00}
]), {
    ok: true, verdict: "stable", flatAtMs: 5,
    maxFree: 0x2A0F00, lastFree: 0x2A0F00, samples: 4
}, "a 0xF00 blip is under the tranche threshold; the verdict stays stable");

/* ----- The eaten return: peaked, then consumed by the live game ----- */

assert.deepEqual(classifyLanding([
    {t: 0, free: 0x1A0000},
    {t: 2, free: 0x2A0000},
    {t: 5, free: 0x2A0000},
    {t: 2100, free: 0x2A0000},
    {t: 2200, free: 0x29E000},
    {t: 2300, free: 0x29C000}
]), {
    ok: true, verdict: "eaten-after-max", flatAtMs: 5,
    maxFree: 0x2A0000, lastFree: 0x29C000, samples: 6
}, "the counter peaked and declined: the bytes came back and were eaten");

/* ----- Both regimes in one window ----- */

assert.deepEqual(classifyLanding([
    {t: 0, free: 0x1A0000},
    {t: 2, free: 0x2A0000},
    {t: 5, free: 0x2A0000},
    {t: 2100, free: 0x2A1080},
    {t: 2200, free: 0x29F000},
    {t: 2300, free: 0x29D000}
]), {
    ok: true, verdict: "steps-then-eaten", flatAtMs: 5,
    maxFree: 0x2A1080, lastFree: 0x29D000, samples: 6
}, "a late tranche and a declining tail name both regimes at once");

/* ----- Never flat: the landing climbed the whole window ----- */

assert.deepEqual(classifyLanding([
    {t: 0, free: 0x1A0000},
    {t: 500, free: 0x1B0000},
    {t: 1000, free: 0x1C0000},
    {t: 1500, free: 0x1D0000}
]), {
    ok: true, verdict: "steps", flatAtMs: null,
    maxFree: 0x1D0000, lastFree: 0x1D0000, samples: 4
}, "no flat pair and a climbing level: the tranches never paused, the window left early");

/* ----- The threshold is an option, so a small window can be tuned ----- */

assert.deepEqual(classifyLanding([
    {t: 0, free: 0},
    {t: 5, free: 0},
    {t: 10, free: 0x800}
], {stepBytes: 0x400}), {
    ok: true, verdict: "steps-late", flatAtMs: 5,
    maxFree: 0x800, lastFree: 0x800, samples: 3
}, "a 0x400 threshold reads the 0x800 step as a tranche");

/* ----- Unread and garbage ----- */

assert.deepEqual(classifyLanding([]), {
    ok: false, reason: "too-few-samples", verdict: "unread",
    flatAtMs: null, maxFree: null, lastFree: null, samples: 0
}, "no samples at all");

assert.deepEqual(classifyLanding([{t: 0, free: 0x100}, {t: 2, free: 0x100}]), {
    ok: false, reason: "too-few-samples", verdict: "unread",
    flatAtMs: null, maxFree: null, lastFree: null, samples: 2
}, "two samples cannot carry a shape");

assert.deepEqual(classifyLanding([
    {t: 0, free: 0x1A0000},
    {t: 2, free: 0x2A0000},
    {t: 5, free: 0x2A0000},
    {t: 7, free: null},
    {t: 9}
]), {
    ok: true, verdict: "stable", flatAtMs: 5,
    maxFree: 0x2A0000, lastFree: 0x2A0000, samples: 3
}, "garbage points are dropped, not trusted");

console.log("landing-verdict: ok");
