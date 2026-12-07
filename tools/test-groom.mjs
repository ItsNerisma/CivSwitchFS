/*
 * Host-side test for the cache groom. The real allocations only exist on the console,
 * so this test drives the planner over synthetic sizes, the orchestrator over a fake IO,
 * and the formatter over synthetic counter vectors.
 */

import assert from "node:assert/strict";

globalThis.__CIVSWITCH_CORE_API__ = {
    waitMs: () => Promise.resolve()
};

const {planGroom, groomContentCache} = await import("../src/core/steps/groom.mjs");
const {formatGroomMessage} = await import("../src/core/log-format.mjs");

// ----- planner -----

assert.deepEqual(planGroom({blocks: 0, size: 0x100000, blockSize: 0x4000}),
                 {count: 0, offsets: [], range: {offset: 0, size: 0}});
assert.deepEqual(planGroom({blocks: 3, size: 0x10000, blockSize: 0x4000}), {
    count: 3,
    offsets: [0, 0x4000, 0x8000],
    range: {offset: 0, size: 0x10000}
});
assert.deepEqual(planGroom({blocks: 10, size: 0x8000, blockSize: 0x4000}), {
    count: 2,
    offsets: [0, 0x4000],
    range: {offset: 0, size: 0x8000}
});
assert.equal(planGroom({blocks: 2, size: 0x10000, blockSize: 0}).count, 0);

// ----- orchestrator -----

const COUNTERS = [0, 0, 0, 0x100000, 0, 0x200000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

function makeIo(overrides = {}) {
    const calls = [];
    const io = {
        openContentStorage: () => 0x1234,
        ipcStorageGetSize: () => ({error: 0, size: 0x10000}),
        ipcStorageRead: (handle, offset, size) => {
            calls.push({op: "read", handle, offset, size});
            return {error: 0};
        },
        ipcStorageInvalidate: (handle, offset, size) => {
            calls.push({op: "invalidate", handle, offset, size});
            return {error: 0, transport: 0};
        },
        closeHandle: handle => {
            calls.push({op: "close", handle});
        },
        allocPage: () => ({size: 0x4000}),
        readAllocationCounters: () => COUNTERS,
        ...overrides
    };

    return {calls, io};
}

const config = {GROOM_FILL_BLOCKS: 2, GROOM_BLOCK_SIZE: 0x4000};
const success = makeIo();
const result = await groomContentCache({config, pktBuf: null, rootSession: 7, io: success.io});

assert.equal(result.ok, true);
assert.equal(result.plan.count, 2);
assert.deepEqual(success.calls.filter(call => call.op === "read").map(call => call.offset),
                 [0, 0x4000]);
assert.deepEqual(success.calls.find(call => call.op === "invalidate"),
                 {op: "invalidate", handle: 0x1234, offset: 0, size: 0x10000});
assert.equal(success.calls.filter(call => call.op === "close").length, 1);

const disabled = makeIo();
const skipped = await groomContentCache({
    config: {GROOM_FILL_BLOCKS: 0, GROOM_BLOCK_SIZE: 0x4000},
    pktBuf: null, rootSession: 7, io: disabled.io
});

assert.deepEqual(skipped, {ok: true, skipped: true, reason: "disabled"});
assert.equal(disabled.calls.length, 0);

const capped = makeIo({ipcStorageGetSize: () => ({error: 0, size: 0x8000})});
const cappedResult = await groomContentCache({
    config: {GROOM_FILL_BLOCKS: 10, GROOM_BLOCK_SIZE: 0x4000},
    pktBuf: null, rootSession: 7, io: capped.io
});

assert.equal(cappedResult.plan.count, 2);
assert.equal(cappedResult.requested, 10);

const readCalls = [];
const failingRead = makeIo({
    ipcStorageRead: (handle, offset, size) => {
        readCalls.push({handle, offset, size});
        return {error: readCalls.length === 2 ? 0x2EE202 : 0};
    }
});
const readFailure = await groomContentCache({config, pktBuf: null, rootSession: 7,
    io: failingRead.io});

assert.equal(readFailure.ok, false);
assert.equal(readFailure.error, "fill-failed");
assert.equal(readFailure.block, 1);
assert.equal(readCalls.length, 2);
assert.equal(failingRead.calls.filter(call => call.op === "invalidate").length, 0);
assert.equal(failingRead.calls.filter(call => call.op === "close").length, 1);

const failingInvalidate = makeIo({
    ipcStorageInvalidate: () => ({error: 0x2EE202, transport: 0})
});
const invalidateFailure = await groomContentCache({config, pktBuf: null, rootSession: 7,
    io: failingInvalidate.io});

assert.equal(invalidateFailure.ok, false);
assert.equal(invalidateFailure.error, "invalidate-failed");
assert.equal(invalidateFailure.result, 0x2EE202);
assert.equal(failingInvalidate.calls.filter(call => call.op === "close").length, 1);

const failingOpen = makeIo({openContentStorage: () => 0});
const openFailure = await groomContentCache({config, pktBuf: null, rootSession: 7,
    io: failingOpen.io});

assert.equal(openFailure.ok, false);
assert.equal(openFailure.error, "open-failed");
assert.equal(failingOpen.calls.length, 0);

// ----- formatter -----

function counters(c3, c5) {
    const vector = new Array(16).fill(0);
    vector[3] = c3;
    vector[5] = c5;
    return vector;
}

const line = formatGroomMessage({
    ok: true,
    requested: 2,
    plan: {count: 2, range: {offset: 0, size: 0x10000}},
    before: counters(0x100000, 0x200000),
    afterFill: counters(0xC000, 0x1C000),
    afterInvalidate: counters(0x10000, 0x200000),
    invalidation: {error: 0, transport: 0}
});

assert.match(line, /^GROOM: blocks=2\/2 · size=0x10000/);
assert.match(line, /fill c3=0x100000→0xc000 c5=0x200000→0x1c000/);
assert.match(line, /invalidate c3=0xc000→0x10000/);
assert.match(line, /result=0x00000000 transport=0x00000000/);
assert.match(line, /handle-closed=1/);

assert.equal(formatGroomMessage({ok: true, skipped: true}), null);
assert.equal(formatGroomMessage(null), null);

const fillFailure = formatGroomMessage({
    ok: false,
    error: "fill-failed",
    block: 3,
    plan: {count: 7, range: {offset: 0, size: 0x1C000}},
    result: 0x2EE202,
    requested: 7
});

assert.match(fillFailure, /^GROOM: fill failed at block 4\/7/);
assert.match(fillFailure, /error=0x002ee202/);
assert.match(fillFailure, /continuing without the groom/);

const openMessage = formatGroomMessage({ok: false, error: "open-failed"});

assert.match(openMessage, /result=n\/a/);

const unavailable = formatGroomMessage({
    ok: true,
    requested: 1,
    plan: {count: 1, range: {offset: 0, size: 0x4000}},
    before: null,
    afterFill: null,
    afterInvalidate: null,
    invalidation: {error: 0, transport: 0}
});

assert.match(unavailable, /c3=unavailable→unavailable/);

console.log("Groom tests passed.");
