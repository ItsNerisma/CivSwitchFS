/*
 * Host checks for the pure FS allocator-state parser.
 *
 * The parser takes a `read` callback, so the fixture is a byte map and no console
 * or native memory is involved. These checks pin the two things the grooming bench
 * depends on: the state header offsets (T74/T109) and the slab/page-map shapes.
 */

import assert from "node:assert/strict";
import {
    ALLOCATOR_STATE_BYTES, isPlausibleState, isWithinStateBlock,
    parseAllocatorState, readPageMap, walkSlabList
} from "../src/core/helpers/fs-allocator-state.mjs";
import {describeSlabNode} from "../src/core/helpers/fs-allocator.mjs";

const POOL_START = 0x600000000;
const POOL_END = POOL_START + 0x600000;
const POOL = {start: POOL_START, end: POOL_END};
const PAGE_TABLE = POOL_START + 0xa40;
const CLASS_TABLE = POOL_START + 0x3a40;
const NODE_42 = POOL_START + 0x2000;
const NODE_51 = POOL_START + 0x3000;
const PAGES = 0x600;

const regions = new Map();

function putU64(bytes, offset, value) {
    let word = BigInt(value);

    for (let index = 0; index < 8; index++) {
        bytes[offset + index] = Number(word & 0xFFn);
        word >>= 8n;
    }
}

function region(base, length) {
    const bytes = new Uint8Array(length);
    regions.set(base, bytes);
    return bytes;
}

function read(address, length) {
    const numeric = Number(address);

    for (const [base, bytes] of regions) {
        if (numeric >= base && numeric + length <= base + bytes.length) {
            return Promise.resolve(Array.from(bytes.slice(numeric - base,
                                                          numeric - base + length)));
        }
    }

    throw new Error("fixture read outside every region at " +
        numeric.toString(16) + "+" + length);
}

function slabNode(address, charClass, used, next) {
    const bytes = new Uint8Array(0x50);
    const pages = charClass === 51 ? 3 : 1;
    const slabBytes = pages * 0x1000;

    putU64(bytes, 0x00, next);
    putU64(bytes, 0x18, address);
    putU64(bytes, 0x20, slabBytes / 0x200);
    putU64(bytes, 0x28, address);
    bytes[0x10] = used;
    bytes[0x12] = charClass;
    putU64(bytes, 0x30, (1n << BigInt(used)) - 1n);
    return bytes;
}

/* The state header, the two slab nodes, and the per-page tables. */
const state = region(POOL_START, ALLOCATOR_STATE_BYTES);
putU64(state, 0x00, PAGES);
putU64(state, 0x08, PAGE_TABLE);
putU64(state, 0x10, CLASS_TABLE);
putU64(state, 0x58, 0x600300000n);
putU64(state, 0x60, 0n);
putU64(state, 0x858, 0x3n);
putU64(state, 0x878 + 42 * 8, NODE_42);
putU64(state, 0x878 + 51 * 8, NODE_51);

const node42 = region(NODE_42, 0x50);
node42.set(slabNode(NODE_42, 42, 2, 0));

const node51 = region(NODE_51, 0x50);
node51.set(slabNode(NODE_51, 51, 3, 0));

const pageTable = region(PAGE_TABLE, 0x3000);
putU64(pageTable, 0, 0x600400000n);
putU64(pageTable, 10 * 8, 0x600400300n);

const classTable = region(CLASS_TABLE, 0x5c0);

for (let page = 0; page < 5; page++) {
    classTable[page] = 2;
}

for (let page = 10; page < 13; page++) {
    classTable[page] = 51;
}

/* ----- Parse ----- */

const parsed = parseAllocatorState(Array.from(state));
assert.equal(parsed.ok, true, "a full header parses");
assert.equal(parsed.nbPages, BigInt(PAGES), "the page count is read at +0x00");
assert.equal(parsed.pageTable, BigInt(PAGE_TABLE), "the page table is read at +0x08");
assert.equal(parsed.classTable, BigInt(CLASS_TABLE), "the class table is read at +0x10");
assert.equal(parsed.bins[0], 0x600300000n, "the first buddy bin is read at +0x58");
assert.equal(parsed.bitmap[0], 0x3n, "the first bitmap word is read at +0x858");
assert.equal(parsed.heads[42], BigInt(NODE_42), "the class-42 head is read at +0x878+42*8");
assert.equal(parsed.heads[51], BigInt(NODE_51), "the class-51 head is read at +0x878+51*8");
assert.equal(isPlausibleState(parsed), true, "a canonical state is plausible");
assert.equal(isPlausibleState({...parsed, nbPages: 0n}), false,
             "a zero page count is implausible");
assert.equal(isPlausibleState({...parsed, pageTable: 0x10n}), false,
             "a non-canonical table pointer is implausible");
assert.equal(parseAllocatorState(new Array(0x10).fill(0)).ok, false,
             "a short header is refused");

/* ----- Slab walk ----- */

const walk42 = await walkSlabList({
    read,
    head: BigInt(NODE_42),
    charClass: 42,
    stride: 0x330,
    pool: POOL
});

assert.equal(walk42.refused, null, "the class-42 walk ends cleanly");
assert.equal(walk42.nodes.length, 1, "one class-42 node is parsed");
assert.equal(walk42.nodes[0].used, 2, "the used count is read");
assert.equal(walk42.nodes[0].chunks, 5, "a class-42 slab holds five chunks");
assert.deepEqual(walk42.nodes[0].free, [2, 3, 4], "the bitmap leaves three chunks free");

const walk51 = await walkSlabList({
    read,
    head: BigInt(NODE_51),
    charClass: 51,
    stride: 0x600,
    pool: POOL
});

assert.equal(walk51.refused, null, "the class-51 walk ends cleanly");
assert.equal(walk51.nodes.length, 1, "one class-51 node is parsed");
assert.equal(walk51.nodes[0].chunks, 8, "a class-51 slab holds eight chunks");
assert.deepEqual(walk51.nodes[0].free, [3, 4, 5, 6, 7],
                 "the used bitmap leaves five chunks free");

const outside = await walkSlabList({
    read,
    head: 0x1000n,
    charClass: 51,
    stride: 0x600,
    pool: POOL
});

assert.equal(outside.refused, "head-outside-pool", "a head outside the pool is refused");
assert.equal(outside.nodes.length, 0, "no node is read for an outside head");

const wrongClass = await walkSlabList({
    read,
    head: BigInt(NODE_42),
    charClass: 51,
    stride: 0x600,
    pool: POOL
});

assert.equal(wrongClass.refused, "class-mismatch", "a node of another class stops the walk");
assert.equal(wrongClass.nodes.length, 0, "the mismatched node is not kept");

/* ----- Page map ----- */

const pageMap = await readPageMap({
    read,
    state: parsed,
    expectedPages: PAGES,
    pool: POOL
});

assert.equal(pageMap.readable, true, "the page map reads inside the state block");
assert.equal(pageMap.pages, 0x5c0, "the class table is read up to the block end");
assert.equal(pageMap.freePages, 0x5c0 - 8, "free pages are the zero class bytes");
assert.deepEqual(pageMap.zeroRuns[0], {startPage: 5, pages: 5},
                 "the first free run sits between the two class spans");
assert.deepEqual(pageMap.histogram, {"0": 0x5b8, "2": 5, "51": 3},
                 "the histogram counts every class byte");
assert.equal(pageMap.slabPages, 2, "two pages carry a slab pointer");

assert.equal(isWithinStateBlock(PAGE_TABLE, 0x3000, POOL), true,
             "the page table lies inside the first block");
assert.equal(isWithinStateBlock(CLASS_TABLE, 0x5c0, POOL), true,
             "the class table ends at the block boundary");
assert.equal(isWithinStateBlock(POOL_START + 0x4000, 0x10, POOL), false,
             "a read past the first block is refused");

/* The node parser is the same one the native chain used; keep its shape pinned. */
const decoded = describeSlabNode(Array.from(node51), NODE_51, 0x600);
assert.equal(decoded.ok, true, "the fixture node is a valid slab node");
assert.equal(decoded.class, 51, "the class byte is at +0x12");
assert.equal(decoded.slabBytes, 0x3000, "a class-51 slab is three pages");

console.log("allocator-state parser: all checks passed");
