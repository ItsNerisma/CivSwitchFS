/*
 * Host tests for the raw worker frame: literal call lists become a ROP chain whose
 * tables, stack slots and result sentinels sit at the offsets orchestration.js reads
 * (frameArgSlot, readFrameResult). The frame is built into a fake memory map so the
 * test can check the layout without a console.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import {ROOT} from "./bundle.mjs";

const SENTINEL = 0xfedcba9876543210n;
const words = new Map();
let nextAllocation = 0x100000n;

function read32(address) {
    return BigInt(words.get(Number(address)) || 0);
}

function write8(address, value) {
    words.set(Number(address), Number(value) & 0xff);
}

function write64(address, value) {
    const base = Number(address);
    const word = BigInt(value);

    for (let index = 0; index < 8; index++) {
        words.set(base + index, Number((word >> BigInt(index * 8)) & 0xffn));
    }
}

function read64(address) {
    let value = 0n;

    for (let index = 0; index < 8; index++) {
        value |= BigInt(words.get(Number(address) + index) || 0) << BigInt(index * 8);
    }

    return value;
}

const context = vm.createContext({
    BigInt,
    Error,
    Math,
    Number,
    Object,
    Array,
    FRAME_STEP: 0x140,
    FRAME_RESULT: 0x800,
    FRAME_SENTINEL: SENTINEL,
    GADGET_CALL4: 0xbb00n,
    GADGET_LOAD_TABLE: 0xcc00n,
    GADGET_SAVE_RESULT: 0xdd00n,
    GADGET_MEMSET: 0xee00n,
    SVC_ExitThread: 0xff00n,
    allocPage: size => {
        const base = nextAllocation;

        nextAllocation += BigInt(size);
        return base;
    },
    call_rop: () => 0n,
    write8,
    write32: () => {},
    write64,
    read32,
    read64
});

for (const file of ["src/core/rop.js", "src/core/threads.js"]) {
    vm.runInContext(fs.readFileSync(`${ROOT}/${file}`, "utf8"), context, {filename: file});
}

const {buildRawFrame} = context;

/* ----- A literal two-step frame lays out its tables, stack and results ----- */

const frame = buildRawFrame([
    {fn: 0x1000n, args: [0x10n, 0x11n, 0x12n, 0x13n]},
    {fn: 0x2000n, args: [null, 0x21n]}
]);

const base = 0x100000n;
const tables = 0x1000;
const stack = 0x12000;
const size = 0x17000;

assert.equal(frame.frame, base, "the frame is one page-aligned allocation");
assert.equal(frame.size, size, "two steps reserve the tables, the stack and the slack");
assert.equal(nextAllocation, base + BigInt(size), "the frame consumes its whole allocation");
assert.equal(frame.count, 2, "two native steps");

assert.equal(read64(base + 0x30n), 0x10n, "step 0 takes its x0 from the entry arg slot");
assert.equal(read64(base + 0x58n), context.GADGET_LOAD_TABLE, "the entry loads the first table");
assert.equal(read64(base + 0x68n), base + BigInt(stack), "the entry points at the stack");

for (const [index, fn] of [0x1000n, 0x2000n].entries()) {
    const table = base + BigInt(tables + index * 0x100);
    const sp = base + BigInt(stack + index * 0x140);

    assert.equal(read64(table), table + 0x10n, "step " + index + " table cursor");
    assert.equal(read64(table + 0x80n), fn, "step " + index + " function word");
    assert.equal(read64(base + BigInt(0x800 + index * 8)), SENTINEL,
                 "step " + index + " result starts as the sentinel");
    assert.equal(read64(sp + 8n), context.GADGET_CALL4, "step " + index + " calls through CALL4");
    assert.equal(read64(sp + 0xd8n), context.GADGET_SAVE_RESULT, "step " + index + " saves its result");
    assert.equal(read64(sp + 0x118n), base + BigInt(0x800 + index * 8),
                 "step " + index + " result slot");
}

assert.equal(read64(base + BigInt(stack + 0x10)), 0x11n, "x1 of step 0");
assert.equal(read64(base + BigInt(stack + 0x20)), 0x12n, "x2 of step 0");
assert.equal(read64(base + BigInt(stack + 0x28)), 0x13n, "x3 of step 0");
assert.equal(read64(base + BigInt(stack + 0x108)), base + BigInt(tables + 0x100),
             "step 0 chains to the next table");
assert.equal(read64(base + BigInt(stack + 0xe8)), 0n, "a missing x0 of step 1 becomes zero");
assert.equal(read64(base + BigInt(stack + 0x128)), context.GADGET_LOAD_TABLE,
             "step 0 reloads the table for step 1");
assert.equal(read64(base + BigInt(stack + 0x140 + 0x10)), 0x21n, "x1 of step 1");
assert.equal(read64(base + BigInt(stack + 0x140 + 0x20)), 0n, "a missing x2 becomes zero");
assert.equal(read64(base + BigInt(stack + 0x140 + 0x28)), 0n, "a missing x3 becomes zero");
assert.equal(read64(base + BigInt(stack + 0x140 + 0x128)), context.SVC_ExitThread,
             "the last step exits the thread");

/* ----- Rejections: an empty frame and a step count beyond the result page ----- */

assert.throws(() => buildRawFrame([]), /unsupported step count/);
assert.throws(() => buildRawFrame(new Array(257).fill({fn: 1n, args: []})),
              /unsupported step count/);

console.log("raw frame tests passed");
