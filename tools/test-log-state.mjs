/*
 * Host-side test for the heap-state log lines. The console is the only place the real
 * vectors are captured, so this test feeds synthetic counter vectors through the
 * formatters and asserts the exact strings: a log parser downstream depends on them.
 */

import assert from "node:assert/strict";

import {
    aliasStorageLabel,
    formatAliasPrefixProbe,
    formatAttemptStateLine,
    formatCounter3Band,
    formatCounterDeltaVector,
    formatCounterVector,
    formatHeapCounter,
    formatHeapTraceLine,
    formatOpenFootprint,
    formatRegimeLine,
    formatRetirementResult,
    formatStepState,
    formatStorageReadProtocol,
    formatWaveCounters,
    formatWaveOutcome,
    formatWaveStateLine,
    heapCounterAt
} from "../src/core/log-format.mjs";

function vector(c3, c5, c4, c9, c7 = 0) {
    const fields = new Array(16).fill(0);

    fields[3] = c3;
    fields[4] = c4 || 0;
    fields[5] = c5;
    fields[6] = c7;
    fields[9] = c9 || 0;

    return fields;
}

const before = vector(0x8c000, 0x3a15c0, 0x1000, 0x200, 0x5afa10);
const held = vector(0x98000, 0x39a900, 0x1100, 0x230, 0x5af810);
const pre = vector(0x94000, 0x39a000, 0x1200, 0x260, 0x5af610);
const after = vector(0x8c000, 0x39a900, 0x1f00, 0x290, 0x5af810);
const counterVector = {before, held, pre, after};
const TRIP_C3 = "c3=b0x8c000,h0x98000,p0x94000,a0x8c000";
const TRIP_C4 = "c4=b0x1000,h0x1100,p0x1200,a0x1f00";
const TRIP_C5 = "c5=b0x3a15c0,h0x39a900,p0x39a000,a0x39a900";
const TRIP_C7 = "c7=b0x5afa10,h0x5af810,p0x5af610,a0x5af810";
const TRIP_C9 = "c9=b0x200,h0x230,p0x260,a0x290";
const MISSING = "b-unavailable,h-unavailable,p-unavailable,a-unavailable";

// ----- primitives -----

assert.equal(heapCounterAt(before, 3), 0x8c000);
assert.equal(heapCounterAt(null, 3), null);
assert.equal(heapCounterAt([], 3), null);
assert.equal(heapCounterAt(vector(1, 2), 9), 0);
assert.equal(heapCounterAt(vector(1, 2, 3, 4), 9), 4);
assert.equal(heapCounterAt(vector(1, 2, 3, 4), 4), 3);
assert.equal(formatHeapCounter(null), "unavailable");
assert.equal(formatHeapCounter(0x4000), "0x4000");

// ----- L4: state on an accepted copy step -----

assert.equal(formatStepState(after), " · state=0x8c000");
assert.equal(formatStepState(null), "");
assert.equal(formatStepState([0, 0, 0]), "");

// ----- L6: one line per analysed wave -----

assert.equal(formatWaveStateLine("2/7", 3, true, [], counterVector),
             "WAVE STATE: step=2/7 wave=3 gate=accepted " + TRIP_C3 + " " + TRIP_C4 + " " + TRIP_C5 + " " + TRIP_C7 + " " + TRIP_C9);

assert.equal(formatWaveStateLine("1/7", 1, false, ["margin>=300", "pre-release"], counterVector),
             "WAVE STATE: step=1/7 wave=1 gate=margin>=300,pre-release " + TRIP_C3 + " " + TRIP_C4 + " " + TRIP_C5 + " " + TRIP_C7 + " " + TRIP_C9);

/*
 * Four rejections, all four kept. Truncating to three hid `pin-window` and `pin-1st`, which
 * sit at the end of the `checkWindow` key order, so a pin wave rejected on its window read
 * like a wave rejected on the overlap alone.
 */
assert.equal(formatWaveStateLine("7/7", 2, false,
                                 ["shape", "margin>=300", "no-abort", "pre-release"], counterVector),
             "WAVE STATE: step=7/7 wave=2 gate=shape,margin>=300,no-abort,pre-release " + TRIP_C3 + " " + TRIP_C4 + " " + TRIP_C5 + " " + TRIP_C7 + " " + TRIP_C9);

/* A rejected wave with no recorded gate still says it was rejected, not accepted. */
assert.equal(formatWaveStateLine("pin", 1, false, [], counterVector),
             "WAVE STATE: step=pin wave=1 gate=rejected " + TRIP_C3 + " " + TRIP_C4 + " " + TRIP_C5 + " " + TRIP_C7 + " " + TRIP_C9);

assert.equal(formatWaveStateLine("warmup", 4, true, [], {}),
             "WAVE STATE: step=warmup wave=4 gate=accepted c3=" + MISSING + " c4=" + MISSING +
             " c5=" + MISSING + " c7=" + MISSING + " c9=" + MISSING);

/* The outcome fields are the gate input and the collateral witnesses; all are free. */
assert.equal(formatWaveOutcome({preReleaseUsed: 0x4690, changedPaths: [], canaryType: 1,
    canaryResult: 0, triggerCanonical: 0x2eec02}),
             "pre=0x4690 changed=- canary=1/0x0 trigger=0x2eec02");
assert.equal(formatWaveOutcome({preReleaseUsed: 0x690, changedPaths: ["canary"], canaryType: 0,
    canaryResult: 0, triggerCanonical: 0x202}),
             "pre=0x690 changed=canary canary=0/0x0 trigger=0x202");
assert.equal(formatWaveOutcome(null),
             "pre=unavailable changed=unavailable canary=unavailable trigger=unavailable");

assert.equal(formatWaveStateLine("1/7", 1, true, [], counterVector,
                                 formatWaveOutcome({preReleaseUsed: 0x4690, changedPaths: [],
                                     canaryType: 1, canaryResult: 0,
                                     triggerCanonical: 0x2eec02})),
             "WAVE STATE: step=1/7 wave=1 gate=accepted pre=0x4690 changed=- canary=1/0x0 "
             + "trigger=0x2eec02 " + TRIP_C3 + " " + TRIP_C4 + " " + TRIP_C5 + " " + TRIP_C7 + " " + TRIP_C9);

assert.equal(formatWaveCounters(counterVector, 5),
             "b0x3a15c0,h0x39a900,p0x39a000,a0x39a900");
assert.equal(formatWaveCounters(counterVector, 6),
             "b0x5afa10,h0x5af810,p0x5af610,a0x5af810");

// ----- post-copy heap trace -----

assert.equal(formatHeapTraceLine("after-copy",
                                 vector(0x4000, 0x3a15c0, 0x1000, 0x1f48000, 0x5afa10)),
             "HEAP TRACE: after-copy · c3=0x4000 · c5=0x3a15c0 · c7=0x5afa10 · c9=0x1f48000");
assert.equal(formatHeapTraceLine("unavailable", null),
             "HEAP TRACE: unavailable · c3=unavailable · c5=unavailable · c7=unavailable · c9=unavailable");

// ----- L7: one line per attempt -----

const attemptState = {
    warmupWaves: 6,
    markerOffset: 0x2340,
    triggerDelayUs: 400,
    baselineVector: vector(0x94000, 0x3a15c0),
    aliasEntryState: before,
    copyEndState: after,
    aliasReadbackState: "aliased",
    aliasReadbackMiss: "hit",
    pinCost: 6960,
    copyGroupDelta: 0x2ff0,
    aliasStepsCompleted: 7,
    attemptWaves: 22,
    canaryFlipWaves: 2,
    copyWaves: 7
};

assert.equal(formatAttemptStateLine(attemptState, 3),
             "ATTEMPT STATE: attempt=3 warmup=6 marker=0x2340 trigger=400µs start=0x94000 before-alias=0x8c000 c3band=mid end=0x8c000 "
             + "alias=aliased miss=hit canary=2/7 pinCost=6960 group=0x2ff0 steps=7 waves=22");
assert.equal(formatAttemptStateLine({}, 1),
             "ATTEMPT STATE: attempt=1 warmup=0 marker=- trigger=- start=unavailable before-alias=unavailable "
             + "c3band=unavailable end=unavailable alias=none miss=- canary=- pinCost=- group=- steps=0 waves=0");

assert.equal(formatCounter3Band(0x1c0000), "high", "the high bucket starts at 0x1c0000");
assert.equal(formatCounter3Band(0x80000), "mid");
assert.equal(formatCounter3Band(0x7f000), "low");
assert.equal(formatCounter3Band(null), "unavailable");

/*
 * The burst token carries the run size the aim was tried on: `burst=1` next to `aim=0x670` is the
 * two-page run, which is what a campaign needs to read the boot's size off the line that hit.
 */
assert.equal(formatAttemptStateLine({...attemptState, burstPages: 2}, 3),
             formatAttemptStateLine(attemptState, 3) + " burst=2",
             "the burst count lands after the marker, and only when it is set");
assert.equal(formatAttemptStateLine({...attemptState, burstPages: null}, 3),
             formatAttemptStateLine(attemptState, 3),
             "a disarmed run keeps the production shape");

/*
 * A swap names the handle that took the header: the line still reads as a hit, and the
 * suffix says the alias was confirmed on the pin or the absorber instead of the candidate.
 */
assert.equal(formatAttemptStateLine({...attemptState, aliasSwapTarget: "absorber"}, 3),
             formatAttemptStateLine(attemptState, 3).replace("alias=aliased miss=hit",
                                                             "alias=aliased swap=absorber miss=hit"),
             "the swap lands between alias and miss");
assert.equal(formatAttemptStateLine({...attemptState, aliasSwapTarget: null}, 3),
             formatAttemptStateLine(attemptState, 3),
             "a direct hit carries no swap token");
assert.equal(formatStorageReadProtocol({attempts: 4, replies: 4, sfco: 4, missing: 0, transport: 0}),
             "IPC PROTOCOL: attempts=4 · replies=4 · sfco=4 · missing=0 · transport=0");
assert.equal(formatStorageReadProtocol({attempts: 2, replies: 1, sfco: 0, missing: 1, transport: 1,
    lastHandle: 0x2b, lastOffset: 0x1400000, lastSize: 16, lastMagic: 0x49434653}),
             "IPC PROTOCOL: attempts=2 · replies=1 · sfco=0 · missing=1 · transport=1 "
             + "· last=handle=0x2b offset=0x1400000 size=0x10 magic=0x49434653");

// ----- full sixteen-slot counter vector and delta -----

/* The OPEN lines now carry the full delta, so a slot other than c3/c5 that moves is visible. */
assert.equal(formatCounterVector(vector(0x4000, 0x3a15c0, 0x1000, 0x1f48000, 0x5afa10)),
             "c3=0x4000 c4=0x1000 c5=0x3a15c0 c6=0x5afa10 c9=0x1f48000");
assert.equal(formatCounterVector(new Array(16).fill(0)), "zero");
assert.equal(formatCounterVector(null), "unavailable");
assert.equal(formatCounterDeltaVector(vector(0x4000, 0x3a15c0, 0x1000, 0x1f48000, 0x5afa10),
                                      vector(0x4000, 0x3a15c0, 0x2000, 0x1f48000, 0x5afa10)),
             "c4=+0x1000");
assert.equal(formatCounterDeltaVector(vector(0x4000, 0x3a15c0), vector(0x4000, 0x3a15c0)),
             "none");
assert.equal(formatCounterDeltaVector(null, null), "unavailable");

// ----- open footprint: whether an open moved a whole number of pages -----

/*
 * Counter 3 moves in pages, so a step that is not a whole number of them prints `none`.
 * A counter that was not read prints `?` rather than a zero.
 */
/*
 * Counter 3 moves in pages, so a step that is not a whole number of them prints `none`.
 * A counter that was not read prints `?` rather than a zero, and drops the `state=` range:
 * the absolute span is only trustworthy when both snapshots carry counter 3.
 */
assert.equal(formatOpenFootprint(vector(0x4000, 0x3a15c0), vector(0x7000, 0x39fab0)),
             " · c3=+0x3000 · c5=-0x1b10 · pages=+3p · state=0x4000→0x7000 · delta=c3=+0x3000 c5=-0x1b10");
assert.equal(formatOpenFootprint(vector(0x4000, 0x3a15c0), vector(0x4000, 0x39fab0)),
             " · c3=+0x0 · c5=-0x1b10 · pages=none · state=0x4000→0x4000 · delta=c5=-0x1b10");
assert.equal(formatOpenFootprint(vector(0x7000, 0x3a15c0), vector(0x4000, 0x3a15c0)),
             " · c3=-0x3000 · c5=+0x0 · pages=-3p · state=0x7000→0x4000 · delta=c3=-0x3000");
assert.equal(formatOpenFootprint(vector(0x4008, 0x3a15c0), vector(0x4800, 0x3a15c0)),
             " · c3=+0x7f8 · c5=+0x0 · pages=none · state=0x4008→0x4800 · delta=c3=+0x7f8");
assert.equal(formatOpenFootprint(null, null), " · c3=? · c5=? · pages=none · delta=unavailable");
assert.equal(formatOpenFootprint(vector(0x4000, 0x3a15c0, 0x1000, 0x1f48000),
                                 vector(0x4000, 0x3a15c0, 0x2000, 0x1f48000)),
             " · c3=+0x0 · c5=+0x0 · pages=none · state=0x4000→0x4000 · delta=c4=+0x1000");

assert.equal(formatAliasPrefixProbe({found: true, block: 3, scanned: 4, blocks: 10,
    offset: 0x2410, delta: 0xd0, descriptors: 1, bytes: "000040010000000041414141414141410100"}),
             "ALIAS PREFIX: found · block=3 · offset=0x2410 · delta=+0xd0 · descriptors=+0x1 · "
             + "bytes=000040010000000041414141414141410100");
assert.equal(formatAliasPrefixProbe({found: true, block: 0, scanned: 1, blocks: 10,
    offset: 0x10, delta: -0x2330, descriptors: null, bytes: "0000"}),
             "ALIAS PREFIX: found · block=0 · offset=0x10 · delta=-0x2330 · descriptors=unaligned · bytes=0000");
assert.equal(formatAliasPrefixProbe({found: false, reason: "absent", block: null, scanned: 10, blocks: 10}),
             "ALIAS PREFIX: absent · blocks=10/10");
assert.equal(formatAliasPrefixProbe({found: false, reason: "read-failed", block: 2, blocks: 10,
    scanned: 2, error: 0x2}),
             "ALIAS PREFIX: read-failed · block=2/10 · error=0x00000002");
assert.equal(formatAliasPrefixProbe(null), "ALIAS PREFIX: probe did not run");
assert.equal(formatAliasPrefixProbe(null, "DRAIN PREFIX"), "DRAIN PREFIX: probe did not run");
assert.equal(formatAliasPrefixProbe({found: true, block: 1, scanned: 2, blocks: 10,
    offset: 0x2410, delta: 0xd0, descriptors: 1, bytes: "000040010000000041414141414141410100"},
                                    "DRAIN PREFIX"),
             "DRAIN PREFIX: found · block=1 · offset=0x2410 · delta=+0xd0 · descriptors=+0x1 · "
    + "bytes=000040010000000041414141414141410100");
assert.equal(formatAliasPrefixProbe({found: false, reason: "absent", block: null, scanned: 10, blocks: 10},
                                    "DRAIN PREFIX"),
             "DRAIN PREFIX: absent · blocks=10/10");

// ----- regime line -----

/*
 * The two shapes the corpus separates on: a run whose two opens each carved fresh pages
 * and missed, and a run that reused a block for the nine-slot capture and aliased. Values
 * are the ones in logs/users/custom90dnsbigcivhang{success1,failed}.log.
 */
assert.equal(formatRegimeLine({
    baselineVector: vector(0x94000, 0x37e3b0),
    aliasEntryState: vector(0x20000, 0x3776f0),
    copyEndState: vector(0x20000, 0x377530),
    pinStateAfter: vector(0x68000, 0x37ab90),
    candidateOpenCounters: {before: vector(0x60000, 0x37e3b0), after: vector(0x48000, 0x37c880)},
    baselinesOpenCounters: {before: vector(0x48000, 0x37c880), after: vector(0x20000, 0x3776f0)},
    aliasReadbackState: "original",
    aliasReadbackMiss: "total"
}),
             "REGIME: start=0x94000 before=0x20000 end=0x20000 pin=0x68000 · "
             + "pages: candidate=-24p slots=-40p · carve=both · alias=original miss=total");
assert.equal(formatRegimeLine({
    baselineVector: vector(0x14000, 0x3853d0),
    aliasEntryState: vector(0x0, 0x37e710),
    copyEndState: vector(0x4000, 0x37e550),
    pinStateAfter: vector(0x4000, 0x381bb0),
    candidateOpenCounters: {before: vector(0x4000, 0x3853d0), after: vector(0x0, 0x3838a0)},
    baselinesOpenCounters: {before: vector(0x0, 0x3838a0), after: vector(0x0, 0x3838a0)},
    aliasReadbackState: "aliased",
    aliasReadbackMiss: "hit"
}),
             "REGIME: start=0x14000 before=0x0 end=0x4000 pin=0x4000 · "
             + "pages: candidate=-4p slots=0p · carve=one · alias=aliased miss=hit");

/* An attempt stopped before the candidate phase has no vectors, and none may read as a value. */
assert.equal(formatRegimeLine({}),
             "REGIME: start=unavailable before=unavailable end=unavailable pin=unavailable · "
             + "pages: candidate=? slots=? · carve=? · alias=none miss=-");
assert.equal(formatRegimeLine(null).includes("alias=none miss=-"), true);
assert.equal(formatRegimeLine({aliasReadbackState: "aliased", aliasReadbackMiss: "hit",
    aliasSwapTarget: "pin"}).includes("alias=aliased swap=pin miss=hit"), true);

/* Both opens served from an existing slab: the reuse shape. */
assert.equal(formatRegimeLine({
    candidateOpenCounters: {before: vector(0x60000, 1), after: vector(0x60000, 1)},
    baselinesOpenCounters: {before: vector(0x60000, 1), after: vector(0x60000, 1)},
    aliasReadbackState: "original"
}).includes("carve=none · alias=original miss=-"), true);

/* A step that is not a whole number of pages stays unknown instead of being rounded. */
assert.equal(formatRegimeLine({
    candidateOpenCounters: {before: vector(0x60000, 1), after: vector(0x48001, 1)},
    baselinesOpenCounters: {before: vector(0x48000, 1), after: vector(0x20000, 1)}
}).includes("pages: candidate=? slots=-40p · carve=?"), true);

/*
 * The retirement and status lines name the handle that carries the alias: the candidate
 * without a swap, the pin or the absorber after one. A swapped line that still says
 * "candidate" names a handle the swap already closed.
 */
const freshRetirement = {ok: true, candidateCacheRetired: true,
    addressCopy: {candidateCacheVerification: "fresh-readback-original"}};
assert.equal(aliasStorageLabel({}), "candidate");
assert.equal(aliasStorageLabel({aliasSwapTarget: "pin"}), "pin");
assert.equal(aliasStorageLabel({aliasSwapTarget: "absorber"}), "absorber");
assert.equal(aliasStorageLabel({aliasSwapTarget: "storage"}), "storage");
assert.equal(formatRetirementResult(freshRetirement),
             "Candidate cache readback passed on a fresh storage; candidate storage closed.");
assert.equal(formatRetirementResult(freshRetirement, "absorber"),
             "Absorber cache readback passed on a fresh storage; absorber storage closed.");
assert.equal(formatRetirementResult(freshRetirement, "storage"),
             "Storage cache readback passed on a fresh storage; storage closed.");
assert.equal(formatRetirementResult({ok: true, candidateCacheRetired: true}, "pin"),
             "Pin cache retired and pin storage closed.");
assert.equal(formatRetirementResult({ok: true, failureReason: "candidate-cache-invalidation-unconfirmed"}, "absorber"),
             "Absorber cache invalidation was not confirmed; absorber storage remains open.");
assert.equal(formatRetirementResult({ok: true, failureReason: "candidate-cache-invalidation-unconfirmed"}, "storage"),
             "Storage cache invalidation was not confirmed; storage remains open.");

console.log("Heap state log tests passed.");
