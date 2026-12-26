/*
 * Host-side source proof for the cleanup thaw order: a stop before the neighbour openings (a
 * clean miss is the common one) must thaw the game threads once the candidate cache is retired
 * and before the filesystem cleanup. The save-mount delete and commit run on the payload
 * thread, and a frozen game thread holding the lock the delete needs turns the synchronous
 * send into a console freeze at CLEANUP: delete /hole.
 */

import assert from "node:assert/strict";
import fs from "node:fs";

const core = fs.readFileSync(new URL("../src/core.js", import.meta.url), "utf8");

const stopStart = core.indexOf("async function stopWithCleanup");
const stopEnd = core.indexOf("\nasync function traceHeapCounters", stopStart);
const stopSource = core.slice(stopStart, stopEnd);

assert.ok(stopStart >= 0 && stopEnd > stopStart, "the stopWithCleanup helper exists");

const retireIndex = stopSource.indexOf("retireCandidateCacheAndClose(");
const thawIndex = stopSource.indexOf("thawThreadFreeze(attemptState, \"before the cleanup filesystem operations\")");
const cleanupIndex = stopSource.indexOf("cleanupScratchAndHandles(");

assert.ok(retireIndex >= 0, "the candidate cache retirement stays in the stop path");
assert.ok(thawIndex > retireIndex, "the game threads thaw after the candidate cache retirement");
assert.ok(cleanupIndex > thawIndex,
          "the game threads thaw before the filesystem cleanup (delete /hole, commit, closes)");

const attemptStart = core.indexOf("async function runTrackedAttempt");
const attemptEnd = core.indexOf("\nasync function ", attemptStart + 1);
const attemptSource = core.slice(attemptStart, attemptEnd);

assert.match(attemptSource,
             /finally\s*\{[\s\S]*?thawThreadFreeze\(attemptState, "attempt cleanup"\)/,
             "the attempt finally keeps the thaw as the symmetric fallback");

const thawStart = core.indexOf("async function thawThreadFreeze");
const thawEnd = core.indexOf("\nfunction formatHeapDelta", thawStart);
const thawSource = core.slice(thawStart, thawEnd);

assert.match(thawSource, /if \(!Array\.isArray\(paused\) \|\| !paused\.length\) \{\s*return;/,
             "a second thaw call after the first one is a no-op");
assert.match(thawSource, /attemptState\.frozenThreads = null;/,
             "the thaw clears the frozen list before resuming so the fallback cannot resume twice");

console.log("cleanup thaw order checks passed");
