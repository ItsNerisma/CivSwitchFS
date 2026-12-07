/*
 * Host-side test for the heap-state log lines. The console is the only place the real
 * vectors are captured, so this test feeds synthetic counter vectors through the
 * formatters and asserts the exact strings: a log parser downstream depends on them.
 */

import assert from "node:assert/strict";

import {
    formatAliasPrefixProbe,
    formatAttemptStateLine,
    formatDrainSummary,
    formatHeapCounter,
    formatOpenFootprint,
    formatRegimeLine,
    formatStepState,
    formatStorageReadProtocol,
    formatWarmupLine,
    formatWaveCounters,
    getArrayClassDrainProgress,
    isArrayClassSlabSignal,
    resolveDrainOutcome,
    formatWaveOutcome,
    formatWavePhaseLine,
    formatWaveStateLine,
    heapCounterAt
} from "../src/core/log-format.mjs";

function vector(c3, c5, c4, c9) {
    const fields = new Array(16).fill(0);

    fields[3] = c3;
    fields[4] = c4 || 0;
    fields[5] = c5;
    fields[9] = c9 || 0;

    return fields;
}

const before = vector(0x8c000, 0x3a15c0, 0x1000, 0x200);
const held = vector(0x98000, 0x39a900, 0x1100, 0x230);
const pre = vector(0x94000, 0x39a000, 0x1200, 0x260);
const after = vector(0x8c000, 0x39a900, 0x1f00, 0x290);
const counterVector = {before, held, pre, after};
const TRIP_C3 = "c3=b0x8c000,h0x98000,p0x94000,a0x8c000";
const TRIP_C4 = "c4=b0x1000,h0x1100,p0x1200,a0x1f00";
const TRIP_C5 = "c5=b0x3a15c0,h0x39a900,p0x39a000,a0x39a900";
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
             "WAVE STATE: step=2/7 wave=3 gate=accepted " + TRIP_C3 + " " + TRIP_C4 + " " + TRIP_C5 + " " + TRIP_C9);

assert.equal(formatWaveStateLine("1/7", 1, false, ["margin>=300", "pre-release"], counterVector),
             "WAVE STATE: step=1/7 wave=1 gate=margin>=300,pre-release " + TRIP_C3 + " " + TRIP_C4 + " " + TRIP_C5 + " " + TRIP_C9);

/*
 * Four rejections, all four kept. Truncating to three hid `pin-window` and `pin-1st`, which
 * sit at the end of the `checkWindow` key order, so a pin wave rejected on its window read
 * like a wave rejected on the overlap alone.
 */
assert.equal(formatWaveStateLine("7/7", 2, false,
                                 ["shape", "margin>=300", "no-abort", "pre-release"], counterVector),
             "WAVE STATE: step=7/7 wave=2 gate=shape,margin>=300,no-abort,pre-release " + TRIP_C3 + " " + TRIP_C4 + " " + TRIP_C5 + " " + TRIP_C9);

/* A rejected wave with no recorded gate still says it was rejected, not accepted. */
assert.equal(formatWaveStateLine("pin", 1, false, [], counterVector),
             "WAVE STATE: step=pin wave=1 gate=rejected " + TRIP_C3 + " " + TRIP_C4 + " " + TRIP_C5 + " " + TRIP_C9);

assert.equal(formatWaveStateLine("warmup", 4, true, [], {}),
             "WAVE STATE: step=warmup wave=4 gate=accepted c3=" + MISSING + " c4=" + MISSING +
             " c5=" + MISSING + " c9=" + MISSING);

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
             + "trigger=0x2eec02 " + TRIP_C3 + " " + TRIP_C4 + " " + TRIP_C5 + " " + TRIP_C9);

assert.equal(formatWaveCounters(counterVector, 5),
             "b0x3a15c0,h0x39a900,p0x39a000,a0x39a900");

// ----- wave phases: the last marker written is where a hang left the log -----

assert.equal(formatWavePhaseLine("warmup", 2, "start"),
             "WAVE PHASE: step=warmup wave=2 phase=start");
assert.equal(formatWavePhaseLine("3/7", 1, "group-held"),
             "WAVE PHASE: step=3/7 wave=1 phase=group-held");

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
             "ATTEMPT STATE: attempt=3 warmup=6 marker=0x2340 trigger=400µs start=0x94000 before-alias=0x8c000 end=0x8c000 "
             + "alias=aliased miss=hit canary=2/7 pinCost=6960 group=0x2ff0 steps=7 waves=22");
assert.equal(formatAttemptStateLine({}, 1),
             "ATTEMPT STATE: attempt=1 warmup=0 marker=- trigger=- start=unavailable before-alias=unavailable "
             + "end=unavailable alias=none miss=- canary=- pinCost=- group=- steps=0 waves=0");
assert.equal(formatStorageReadProtocol({attempts: 4, replies: 4, sfco: 4, missing: 0, transport: 0}),
             "IPC PROTOCOL: attempts=4 · replies=4 · sfco=4 · missing=0 · transport=0");
assert.equal(formatStorageReadProtocol({attempts: 2, replies: 1, sfco: 0, missing: 1, transport: 1,
    lastHandle: 0x2b, lastOffset: 0x1400000, lastSize: 16, lastMagic: 0x49434653}),
             "IPC PROTOCOL: attempts=2 · replies=1 · sfco=0 · missing=1 · transport=1 "
             + "· last=handle=0x2b offset=0x1400000 size=0x10 magic=0x49434653");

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
             " · c3=+0x3000 · c5=-0x1b10 · pages=+3p · state=0x4000→0x7000");
assert.equal(formatOpenFootprint(vector(0x4000, 0x3a15c0), vector(0x4000, 0x39fab0)),
             " · c3=+0x0 · c5=-0x1b10 · pages=none · state=0x4000→0x4000");
assert.equal(formatOpenFootprint(vector(0x7000, 0x3a15c0), vector(0x4000, 0x3a15c0)),
             " · c3=-0x3000 · c5=+0x0 · pages=-3p · state=0x7000→0x4000");
assert.equal(formatOpenFootprint(vector(0x4008, 0x3a15c0), vector(0x4800, 0x3a15c0)),
             " · c3=+0x7f8 · c5=+0x0 · pages=none · state=0x4008→0x4800");
assert.equal(formatOpenFootprint(null, null), " · c3=? · c5=? · pages=none");

// ----- warm-up span: what the copy phase inherits, and how far the counters moved -----

assert.equal(formatWarmupLine(6, vector(0x4000, 0x3a15c0), vector(0x7000, 0x39f000)),
             "WARMUP: waves=6 · c3 0x4000→0x7000 · c5 0x3a15c0→0x39f000 · pages=+3p");
assert.equal(formatWarmupLine(2, vector(0x4000, 0x3a15c0), vector(0x4000, 0x39f000)),
             "WARMUP: waves=2 · c3 0x4000→0x4000 · c5 0x3a15c0→0x39f000 · pages=none");
assert.equal(formatWarmupLine(1, null, null),
             "WARMUP: waves=1 · c3 unavailable→unavailable · c5 unavailable→unavailable · pages=none");

// ----- L3.2: 0x600 slab event and drain result formatting -----

for (const delta of [0x3000, -0x3000]) {
    assert.equal(isArrayClassSlabSignal(delta), true);
}

for (const delta of [0, 0x1000, -0x1000, 0x6000, -0x6000, 0x18000, -0x18000, null]) {
    assert.equal(isArrayClassSlabSignal(delta), false);
}

assert.deepEqual(getArrayClassDrainProgress([0, -0x3000, 0x1000, 0x3000]), {
    opens: 4, depth: 1, slabEvents: 2, complete: true, verdict: "complete", candidateChunkIndex: 2
});
assert.deepEqual(getArrayClassDrainProgress([-0x3000, 0, 0x3000, -0x3000]), {
    opens: 3, depth: 0, slabEvents: 2, complete: true, verdict: "complete", candidateChunkIndex: 2
});
assert.deepEqual(getArrayClassDrainProgress([0, -0x3000]), {
    opens: 2, depth: 1, slabEvents: 1, complete: false, verdict: "slab-signal-incomplete", candidateChunkIndex: null
});
assert.deepEqual(getArrayClassDrainProgress([0, 0x1000]), {
    opens: 2, depth: null, slabEvents: 0, complete: false, verdict: "no-slab-signal", candidateChunkIndex: null
});
assert.equal(getArrayClassDrainProgress([0, 0, 0x3000, 0, -0x3000, 0]).opens, 5);

// A signal-causing open consumes chunk 1; the next candidate is chunk 2 of that new slab.
assert.equal(getArrayClassDrainProgress([-0x3000, 0x3000]).candidateChunkIndex, 2);

const failedOpenProgress = getArrayClassDrainProgress([0, -0x1000]);
assert.deepEqual(resolveDrainOutcome("best-effort", failedOpenProgress, "storage-open-failed"),
                 {ok: true, verdict: "storage-open-failed", opens: 2});
assert.deepEqual(resolveDrainOutcome("transient", failedOpenProgress, "storage-open-failed"),
                 {ok: true, verdict: "storage-open-failed", opens: 2});
assert.deepEqual(resolveDrainOutcome("transient", failedOpenProgress, "invalid-max-opens"),
                 {ok: false, verdict: "invalid-max-opens", opens: 2});
assert.deepEqual(resolveDrainOutcome("strict", failedOpenProgress, "storage-open-failed"),
                 {ok: false, verdict: "storage-open-failed", opens: 2});
assert.deepEqual(resolveDrainOutcome("best-effort", getArrayClassDrainProgress([]), "storage-open-failed"),
                 {ok: true, verdict: "storage-open-failed", opens: 0});
assert.deepEqual(resolveDrainOutcome("best-effort", getArrayClassDrainProgress([0]), "no-slab-signal"),
                 {ok: true, verdict: "no-slab-signal", opens: 1});
assert.deepEqual(resolveDrainOutcome("strict", getArrayClassDrainProgress([0]), "no-slab-signal"),
                 {ok: false, verdict: "no-slab-signal", opens: 1});

/*
 * A class-51 drain never produces the counter signal, so spending the requested opens is a
 * result, not a failure: tolerated in held mode, refused in strict mode, and named for what
 * happened instead of borrowing the misleading `no-slab-signal`.
 */
assert.deepEqual(resolveDrainOutcome("held", getArrayClassDrainProgress([0]), "opens-spent"),
                 {ok: true, verdict: "opens-spent", opens: 1});
assert.deepEqual(resolveDrainOutcome("strict", getArrayClassDrainProgress([0]), "opens-spent"),
                 {ok: false, verdict: "opens-spent", opens: 1});

assert.equal(formatDrainSummary({mode: "strict", ok: true, opens: 7, depth: 3, slabEvents: 2,
    stateBefore: 0x8c000, stateAfter: 0x80000, verdict: "complete", candidateChunkIndex: 2}),
             "DRAIN: mode=strict · opens=7 · depth=3 · slabs=2 · state=0x8c000→0x80000 · verdict=complete");
assert.equal(formatDrainSummary({mode: "strict", ok: false, opens: 4, depth: 1, slabEvents: 1,
    stateBefore: null, stateAfter: 0x7000, verdict: "slab-signal-incomplete", deltas: ["+0x0", "-0x3000"]}),
             "DRAIN: mode=strict · opens=4 · depth=1 · slabs=1 · state=unavailable→0x7000 · verdict=slab-signal-incomplete · deltas=+0x0,-0x3000");
assert.equal(formatDrainSummary({mode: "best-effort", ok: true, opens: 9, depth: 2, slabEvents: 0,
    stateBefore: 0x9000, stateAfter: 0x9000, verdict: "storage-open-failed", candidateChunkIndex: null,
    openError: {transport: 0x1234, result: 0xABCD}}),
             "DRAIN: mode=best-effort · opens=9 · depth=2 · slabs=0 · state=0x9000→0x9000 · verdict=storage-open-failed · open-error=transport 0x1234 · cmif 0xabcd");
assert.equal(formatDrainSummary({mode: "best-effort", ok: true, opens: 0, depth: null, slabEvents: 0,
    stateBefore: null, stateAfter: null, verdict: "storage-open-failed", candidateChunkIndex: null,
    openError: {transport: null}}),
             "DRAIN: mode=best-effort · opens=0 · depth=unavailable · slabs=0 · state=unavailable→unavailable · verdict=storage-open-failed · open-error=transport unavailable · cmif unavailable");
assert.equal(formatDrainSummary({}),
             "DRAIN: mode=unavailable · opens=unavailable · depth=unavailable · slabs=unavailable · state=unavailable→unavailable · verdict=unavailable · deltas=-");
assert.equal(formatDrainSummary({mode: "best-effort", ok: true, opens: 7, depth: null, slabEvents: 0,
    stateBefore: 0x80000, stateAfter: 0x80000, verdict: "storage-open-failed", candidateChunkIndex: null,
    yielded: 1, openError: {transport: 0, result: 0x328e02}}),
             "DRAIN: mode=best-effort · opens=7 · depth=unavailable · slabs=0 · state=0x80000→0x80000 · "
             + "verdict=storage-open-failed · yielded=1 · "
             + "open-error=transport 0x0 · cmif 0x328e02");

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

console.log("Heap state log tests passed.");
