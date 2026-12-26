/*
 * Host-side test for the regime gate's retry drain. The console is the only place the drain
 * cycles park real pages, so this test fakes the runtime and checks the contract: the gate
 * reports whether it played a phase, a retry pass never purges the parked files, names its
 * own files after its pass number, stops when a create answers nonzero, and runs the cache
 * pass before the save battery.
 */

import assert from "node:assert/strict";

let logLines = [];
let closedHandles = [];
let createdFiles = [];
let existingFiles = new Set();
let deletedPaths = [];
let dirtyWrites = [];
let counterVectors = [];
let cloneSeq = 0x500;

globalThis.log = message => {
    logLines.push(message);
};

globalThis.openFspSession = () => 0x400;
globalThis.allocPage = () => 0x1000;
globalThis.getMountHandle = name => {
    if (name === "save") {
        return {handle: 0x200, objId: 1};
    }

    if (name === "cache") {
        return {handle: 0x300, objId: 2};
    }

    return null;
};
globalThis.cloneObject = () => {
    cloneSeq += 1;
    return cloneSeq;
};
globalThis.closeHandle = handle => {
    closedHandles.push(handle);
    return 0;
};
globalThis.ipcDeleteDirectoryRecursivelyChecked = (session, path) => {
    deletedPaths.push(path);
    return {transport: 0, result: 0};
};
globalThis.ipcCommitChecked = () => ({transport: 0, result: 0});
globalThis.ipcCreateDirectory = () => 0;
globalThis.ipcCreateFile = (session, filePath, size) => {
    createdFiles.push({path: filePath, size});

    if (existingFiles.has(filePath)) {
        return 0x1c202;
    }

    existingFiles.add(filePath);
    return 0;
};
globalThis.ipcFreeSpace = () => ({error: 0, bytes: 0x20000000});
globalThis.writeDirtyData = (session, filePath, size) => {
    dirtyWrites.push({path: filePath, size});
    return true;
};
globalThis.readAllocationCounters = () => {
    return counterVectors.length ? counterVectors.shift() : null;
};

const {runRegimeGate, runRetryDrain} = await import("../src/core/steps/regime.mjs");

const config = {
    REGIME_TARGET_C3: 0x40000,
    REGIME_CACHE_FILE_BYTES: 0x100000,
    REGIME_CACHE_MAX_CYCLES: 8,
    REGIME_CACHE_FREE_GUARD_BYTES: 0x800000,
    REGIME_DRAIN_MAX_CYCLES: 8,
    REGIME_DRAIN_FILE_BYTES: 0x700000,
    REGIME_DRAIN_SAVE_GUARD_BYTES: 0x1000000
};

function stateVector(value) {
    return [0x16ec000, 0, 0, value, 0, 0x3a15c0, 0x5afa10, 0, 0, 0x1f48000, 0, 0, 0, 0, 0, 0];
}

function resetRun(values) {
    logLines = [];
    closedHandles = [];
    createdFiles = [];
    existingFiles = new Set();
    deletedPaths = [];
    dirtyWrites = [];
    counterVectors = values.map(stateVector);
    cloneSeq = 0x500;
}

/* ----- An in-band boot plays no phase and leaves the drain card unplayed ----- */

resetRun([0x14000]);
const inBand = await runRegimeGate({config});

assert.equal(inBand.ok, true);
assert.equal(inBand.played, false);
assert.equal(inBand.cycles, 0);
assert.equal(inBand.cacheCycles, 0);
assert.equal(inBand.drained, 0);
assert.equal(inBand.reachedBand, true);
assert.deepEqual(createdFiles, [], "no drain file is created in band");
assert.deepEqual(deletedPaths, ["/NS2_REGIME"], "the gate purges leftover files");
assert.ok(logLines.some(line => line.includes("already sits in the shot band")));

/* ----- A boot above the band drains and reports the card played ----- */

resetRun([0x94000, 0x58000, 0x58000, 0x58000, 0x58000, 0x30000]);
const drained = await runRegimeGate({config});

assert.equal(drained.ok, true);
assert.equal(drained.played, true);
assert.equal(drained.cacheCycles, 3, "two productive cache cycles then two flat ones stop the pass");
assert.equal(drained.cycles, 1, "one save cycle reaches the band");
assert.equal(drained.level, 0x30000);
assert.equal(drained.reachedBand, true);
assert.equal(drained.drained, 0x64000);
assert.deepEqual(createdFiles.map(file => file.path),
                 ["/NS2_CACHE_DRAIN/park0", "/NS2_CACHE_DRAIN/park1", "/NS2_CACHE_DRAIN/park2",
                     "/NS2_REGIME/drain0"]);
assert.deepEqual(createdFiles.map(file => file.size), [0x100000, 0x100000, 0x100000, 0x700000]);
assert.ok(deletedPaths.includes("/NS2_REGIME"), "the gate purges before draining");
assert.ok(logLines.some(line => line.includes("closing it before the attempts")));

/* ----- A retry pass never purges and names its files after the pass number ----- */

resetRun([0xb0000, 0x74000, 0x70000, 0x70000, 0x70000, 0x70000, 0x48000, 0x3c000]);
existingFiles.add("/NS2_REGIME/drain0");
const retry = await runRetryDrain({config, pass: 1});

assert.equal(retry.ok, true);
assert.equal(retry.played, true);
assert.equal(retry.reachedBand, true);
assert.equal(retry.level, 0x3c000);
assert.equal(retry.drained, 0x74000);
assert.ok(!deletedPaths.includes("/NS2_REGIME"), "a retry pass keeps the parked files");
assert.deepEqual(createdFiles.map(file => file.path),
                 ["/NS2_CACHE_DRAIN/park0", "/NS2_CACHE_DRAIN/park1", "/NS2_CACHE_DRAIN/park2",
                     "/NS2_CACHE_DRAIN/park3", "/NS2_REGIME/p1-drain0", "/NS2_REGIME/p1-drain1"]);
assert.ok(logLines.some(line => line.includes("closing it before the retry.")));
assert.ok(!logLines.some(line => line.includes("already sits in the shot band")),
          "the retry pass stays quiet when it drains");

/* ----- A second pass uses its own file names ----- */

resetRun([0x58000, 0x58000, 0x58000, 0x58000, 0x50000, 0x3c000]);
existingFiles.add("/NS2_REGIME/p1-drain0");
const secondPass = await runRetryDrain({config, pass: 2});

assert.equal(secondPass.ok, true);
assert.equal(secondPass.played, true);
assert.ok(createdFiles.some(file => file.path === "/NS2_REGIME/p2-drain0"),
          "a second pass does not collide with a file the first pass left parked");

/* ----- A create refusal stops the battery and reports the error ----- */

resetRun([0xb0000, 0xb0000, 0xb0000, 0xb0000, 0xb0000, 0xb0000, 0x90000]);
existingFiles.add("/NS2_REGIME/p1-drain0");
const collision = await runRetryDrain({config, pass: 1});

assert.equal(collision.ok, true);
assert.equal(collision.played, true);
assert.equal(collision.reachedBand, false);
assert.equal(collision.level, 0xb0000, "a refused create leaves the level where it was");
assert.ok(String(collision.error).startsWith("cycle-create="), "the refusal names the create");

/* ----- A retry pass in band plays nothing ----- */

resetRun([0x20000]);
const quiet = await runRetryDrain({config, pass: 1});

assert.equal(quiet.ok, true);
assert.equal(quiet.played, false);
assert.deepEqual(createdFiles, []);
assert.deepEqual(logLines, []);

console.log("Regime retry drain tests passed.");
