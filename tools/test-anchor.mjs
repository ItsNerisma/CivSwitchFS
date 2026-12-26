/*
 * Host-side checks for the candidate anchor: the lifecycle of the reservation group opened
 * around the candidate storage.
 */

import assert from "node:assert/strict";
import fs from "node:fs";

const calls = {counters: 0, opens: [], closes: []};
const output = [];
let openFailureIndex = -1;
let groupSerial = 0;

globalThis.log = message => {
    output.push(String(message));
    return Promise.resolve();
};
globalThis.__CIVSWITCH_CORE_API__ = {
    readAllocationCounters: () => {
        calls.counters++;
        return [0, 0, 0, 0, 0, 0x1000000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    },
    openReservationGroup: (rootSession, pktBuf, count) => {
        const index = calls.opens.length;

        calls.opens.push({rootSession, pktBuf, count});

        if (index === openFailureIndex) {
            return {ok: false, error: "anchor-open-failed"};
        }

        groupSerial++;

        return {ok: true, id: groupSerial, reserved: count};
    },
    closeReservationGroup: (group, force, pktBuf) => {
        calls.closes.push({group, force, pktBuf});
    }
};

const {closeAnchorDecoy, closeCandidateAnchor, discardAnchorDecoy, openAnchorDecoy, openCandidateAnchor} =
    await import("../src/core/steps/alias.mjs");
const {setVerboseLogging} = await import("../src/core/logger.mjs");

function resetCalls() {
    calls.counters = 0;
    calls.opens = [];
    calls.closes = [];
    openFailureIndex = -1;
    groupSerial = 0;
}

// ----- open and close -----

const pktBuf = 0x2000n;
const rootSession = 7n;

resetCalls();
const opened = await openCandidateAnchor({pktBuf, rootSession});
assert.equal(opened.ok, true);
assert.equal(opened.groups.length, 1, "the anchor holds exactly one reservation group");
assert.equal(calls.opens.length, 1);
assert.equal(calls.opens[0].count, 59, "the group holds the 59-object class-13 slab");
assert.equal(calls.opens[0].rootSession, rootSession);
assert.equal(calls.opens[0].pktBuf, pktBuf);
assert.equal(calls.counters, 0, "normal mode reads no counters for the verbose footprint bracket");
assert.equal(opened.before, null);
assert.equal(opened.after, null);

/* Verbose mode keeps the footprint bracket and its two log lines. */
setVerboseLogging(true);

try {
    resetCalls();
    output.length = 0;
    const traced = await openCandidateAnchor({pktBuf, rootSession});
    assert.equal(traced.ok, true);
    assert.equal(calls.counters, 2, "the verbose footprint bracket reads the counters before and after");
    assert.equal(traced.before[5], 0x1000000);
    assert.equal(traced.after[5], 0x1000000);
    assert.ok(output.some(line => line.startsWith("ANCHOR: 1 group(s) held")),
              "verbose mode logs the anchor footprint");
    assert.ok(output.some(line => line.startsWith("ANCHOR counters:")),
              "verbose mode logs the anchor counter vectors");
} finally {
    setVerboseLogging(false);
}

await closeCandidateAnchor(opened.groups, pktBuf);
assert.equal(calls.closes.length, 1);
assert.equal(calls.closes[0].group, opened.groups[0]);
assert.equal(calls.closes[0].force, true, "the release does not depend on a timer");
assert.equal(calls.closes[0].pktBuf, pktBuf);

resetCalls();
openFailureIndex = 0;
const failed = await openCandidateAnchor({pktBuf, rootSession});
assert.equal(failed.ok, false);
assert.equal(failed.error, "anchor-open-failed");
assert.equal(calls.opens.length, 1);
assert.equal(calls.closes.length, 0, "a failed open leaves nothing to release");

resetCalls();
await closeCandidateAnchor([], pktBuf);
await closeCandidateAnchor(null, pktBuf);
assert.equal(calls.closes.length, 0);

// ----- decoy group -----

resetCalls();
const decoy = await openAnchorDecoy({pktBuf, rootSession});
assert.equal(decoy.ok, true);
assert.equal(calls.opens.length, 1);
assert.equal(calls.opens[0].count, 59, "the decoy holds the same 59-object class-13 slab as the anchor");
assert.equal(calls.opens[0].rootSession, rootSession);
assert.equal(calls.opens[0].pktBuf, pktBuf);
assert.equal(decoy.before, null, "normal mode reads no counters for the decoy");
assert.equal(decoy.after, null);

await closeAnchorDecoy(decoy.group, pktBuf, rootSession);
assert.equal(calls.closes.length, 1);
assert.equal(calls.closes[0].group, decoy.group);
assert.equal(calls.closes[0].force, true, "the decoy release does not depend on a timer");
assert.equal(calls.closes[0].pktBuf, pktBuf);

resetCalls();
discardAnchorDecoy(decoy.group, pktBuf);
assert.equal(calls.closes.length, 1, "the cleanup path closes a decoy the window never consumed");
discardAnchorDecoy(null, pktBuf);
await closeAnchorDecoy(null, pktBuf);
assert.equal(calls.closes.length, 1, "a missing decoy closes nothing");

resetCalls();
openFailureIndex = 0;
const failedDecoy = await openAnchorDecoy({pktBuf, rootSession});
assert.equal(failedDecoy.ok, false);
assert.equal(failedDecoy.error, "anchor-open-failed");
assert.equal(calls.closes.length, 0, "a failed decoy open leaves nothing to release");

/* Verbose mode brackets the decoy open and its release with counters, like the anchor. */
setVerboseLogging(true);

try {
    resetCalls();
    output.length = 0;
    const tracedDecoy = await openAnchorDecoy({pktBuf, rootSession});
    assert.equal(tracedDecoy.ok, true);
    assert.equal(calls.counters, 2, "the verbose decoy footprint reads the counters before and after");
    assert.ok(output.some(line => line.startsWith("ANCHOR DECOY: 1 group(s) held")),
              "verbose mode logs the decoy footprint");
    assert.ok(output.some(line => line.startsWith("ANCHOR DECOY counters:")),
              "verbose mode logs the decoy counter vectors");

    output.length = 0;
    await closeAnchorDecoy(tracedDecoy.group, pktBuf, rootSession);
    assert.ok(output.some(line => line.startsWith("ANCHOR DECOY: released the group before the sixth")),
              "the decoy release names the sixth content storage open");
    assert.ok(output.some(line => line.startsWith("ANCHOR DECOY close counters:")),
              "verbose mode logs the decoy release counters");
} finally {
    setVerboseLogging(false);
}

// ----- pipeline contract -----

const core = fs.readFileSync(new URL("../src/core.js", import.meta.url), "utf8");
const phaseStart = core.indexOf("async function prepareCandidatePhase");
const phaseEnd = core.indexOf("async function prepareDirectPinPhase", phaseStart);
const phase = core.slice(phaseStart, phaseEnd);
const anchorOpenIndex = phase.indexOf("openCandidateAnchor(");
const candidateIndex = phase.indexOf("prepareCandidateStorage(");
const anchorCloseIndex = phase.indexOf("closeCandidateAnchor(anchor.groups, ctx.pktBuf, handles.rootSession)");

assert.ok(phaseStart >= 0, "the candidate phase exists");
assert.ok(anchorOpenIndex >= 0 && anchorOpenIndex < candidateIndex,
          "the anchor opens before the candidate storage");
assert.ok(anchorCloseIndex > candidateIndex,
          "the anchor closes after the candidate storage");
assert.match(phase, /try\s*\{[\s\S]*?prepareCandidateStorage\([\s\S]*?\}\s*finally\s*\{[\s\S]*?closeCandidateAnchor\(/,
             "the anchor releases in a finally, so a failed candidate open cannot leak the slab");
assert.match(phase, /try\s*\{[\s\S]*?openRescueAbsorbers\(ctx, rescueExtras, openStorages, decoy\)[\s\S]*?prepareCandidateStorage\(/,
             "rescue absorbers open inside the anchor window before the candidate");

const decoyOpenIndex = phase.indexOf("openAnchorDecoy(");
const decoyReleaseIndex = phase.indexOf("releaseDecoyBeforeSixthOpen(ctx, decoy, openStorages)");

assert.ok(decoyOpenIndex >= 0 && decoyOpenIndex < anchorOpenIndex,
          "the decoy group opens before the anchor so its block sits below it or takes the bin-3 block");
assert.ok(decoyReleaseIndex > anchorOpenIndex && decoyReleaseIndex < candidateIndex,
          "the decoy releases inside the anchor window before the candidate open");
assert.match(phase, /finally\s*\{[\s\S]*?discardAnchorDecoy\(/,
             "a decoy the window never consumed is released in the finally");
assert.match(phase, /if \(!anchor\.ok\)[\s\S]*?discardAnchorDecoy\(/,
             "a failed anchor open releases the decoy already held");

const rescueStart = core.indexOf("async function releaseDecoyBeforeSixthOpen");
const rescueEnd = core.indexOf("async function openRescueAbsorbers", rescueStart);
const rescueSource = core.slice(rescueStart, rescueEnd);

assert.ok(rescueStart >= 0 && rescueEnd > rescueStart, "the decoy release helper exists");
assert.match(rescueSource, /opensDone < CLASS55_SLAB_CHUNKS/,
             "the decoy is released once five content storages are open, so the next open is the sixth");
assert.match(rescueSource, /closeAnchorDecoy\(decoy\.group, ctx\.pktBuf, ctx\.handles\.rootSession\)/,
             "the release closes the decoy group in the anchor window");

// ----- stock rescue coverage -----

const maxExtras = Number(/STOCK_RESCUE_MAX_EXTRAS\s*=\s*(\d+)/.exec(core)?.[1]);
const extrasStep = Number(/STOCK_RESCUE_EXTRAS_STEP\s*=\s*(\d+)/.exec(core)?.[1]);
const baseAttempts = Number(/BASE_ATTEMPTS\s*=\s*(\d+)/.exec(core)?.[1]);

assert.equal(baseAttempts, 3, "the three base attempts stay");
assert.equal(maxExtras, 5, "five extras fill the session's ten-storage table with the base four opens");
assert.equal(extrasStep, 3, "the first rescue attempt jumps to three extras");

const schedule = [0];

for (let attempt = 2; attempt <= baseAttempts; attempt++) {
    schedule.push(Math.min(schedule[schedule.length - 1] + extrasStep, maxExtras));
}

assert.deepEqual(schedule, [0, 3, 5], "the attempts spend 0, 3 then 5 extras");

/*
 * Model the class-55 and class-51 slabs across one attempt's opens. The class-55 slab holds
 * five chunks and carves before the class-51 slab at the sixth content storage open. The
 * decoy group, released just before that open, gives the class-55 carve its block, so the
 * class-51 carve keeps the front directly above the anchor for every open up to the tenth.
 * Returns the open whose storage owns the class-51 slab, or null when the attempt misses.
 */
function attemptCarveOpen(stock, extras) {
    const totalOpens = 3 + 1 + extras + 1;
    let stockLeft = stock;
    let carveOpen = null;

    for (let open = 1; open <= totalOpens; open++) {
        const class55Carve = open > 1 && (open - 1) % 5 === 0;

        if (class55Carve && open >= 4 && open !== 6) {
            return null;
        }

        if (stockLeft > 0) {
            stockLeft--;
            continue;
        }

        if (!carveOpen) {
            carveOpen = open;
        }
    }

    return carveOpen;
}

function rescueAttemptFor(stock) {
    for (let index = 0; index < schedule.length; index++) {
        if (attemptCarveOpen(stock, schedule[index]) !== null) {
            return index + 1;
        }
    }

    return null;
}

assert.equal(rescueAttemptFor(3), 1, "the base attempt still takes stock 3");
assert.equal(rescueAttemptFor(4), 1, "the base attempt still takes stock 4");
assert.equal(rescueAttemptFor(5), 2, "stock 5 is caught by the first rescue attempt");
assert.equal(rescueAttemptFor(6), 2, "stock 6 is caught by the first rescue attempt");
assert.equal(rescueAttemptFor(7), 2, "stock 7 is caught by the first rescue attempt");
assert.equal(rescueAttemptFor(8), 3, "stock 8 is caught by the second rescue attempt");
assert.equal(rescueAttemptFor(9), 3, "stock 9 is caught by the second rescue attempt");
assert.equal(rescueAttemptFor(10), null, "stock 10 still needs more than one session");

const swapStart = core.indexOf("async function applyAliasSwap");
const swapEnd = core.indexOf("async function closeUnusedAliasHandles", swapStart);
const swapSource = core.slice(swapStart, swapEnd);

assert.ok(swapStart >= 0 && swapEnd > swapStart, "the alias swap helper exists");
assert.match(swapSource, /target === "storage"[\s\S]*?redirectBottleneckHandle\(ctx, storageReplacement\)/,
             "a storage swap redirects the bottleneck read before the address waves");

const readbackStart = core.indexOf("async function confirmAliasReadback");
const readbackEnd = core.indexOf("async function applyAliasSwap", readbackStart);
const readbackSource = core.slice(readbackStart, readbackEnd);
const retireStart = core.indexOf("async function retireUnswappedAliasWitness");
const retireEnd = core.indexOf("function clearAliasWitnessSlot", retireStart);
const retireSource = core.slice(retireStart, retireEnd);

assert.ok(readbackStart >= 0 && readbackEnd > readbackStart, "the alias readback helper exists");
assert.match(readbackSource, /retireUnswappedAliasWitness\(ctx, swapTarget,/,
             "an aliased witness whose swap fails is retired through the cache path");
assert.match(readbackSource, /workerStateSafe: false/,
             "a witness retirement failure stops the attempt unsafe instead of closing the handle");
assert.ok(retireStart >= 0 && retireEnd > retireStart, "the witness retirement helper exists");
assert.match(retireSource, /retireCandidateCacheAndClose\(\{[\s\S]*?candidateCacheNeedsRetirement: true[\s\S]*?handleLabel: target/,
             "the witness retirement invalidates and verifies the cache before closing");

console.log("anchor placement checks passed");
