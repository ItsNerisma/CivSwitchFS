/*
 * Host checks for the allocator anchor; no console and no FS memory involved.
 *
 * The anchor is the one step that can go wrong invisibly: a module base computed from a
 * vtable constant lands in the wrong global and a walk can return plausible numbers. The
 * checks below pin the arithmetic, the node layout, and above all the gates: the bracket
 * that must refuse a wrong base before any read, and the pool bound that must refuse a
 * stray link before it is dereferenced. The 2026-12-07 console run died on exactly those
 * two missing gates, so here they are checked with readers that throw if a forbidden read
 * happens.
 */

import assert from "node:assert/strict";
import {
    ALLOCATOR_POOL_BYTES,
    ALLOCATOR_STATE_OFFSET,
    CLASS_LIST_OFFSET,
    ROOT_VTABLE_OFFSET,
    SLAB_NODE_BYTES,
    allocatorPoolBounds,
    classListOffset,
    describeAnchor,
    describeSlabNode,
    findChunkSlab,
    moduleBaseFromRootVptr,
    resolveState
} from "../src/core/helpers/fs-allocator.mjs";

const MODULE_BASE = 0x500000000;
const ROOT_VPTR = MODULE_BASE + ROOT_VTABLE_OFFSET;
const POOL = allocatorPoolBounds(MODULE_BASE);
const SLAB_BASE = POOL.start + 0x100000;
const NODE = POOL.start + 0x800;
const STRIDE = 0x600;
const CLASS = 51;

/* A reader over an exact-address fixture: a read at any other address is a bug in the
 * helper under test, so it throws instead of returning zeroes. */
function readerFor(memory) {
    return async (address, length) => {
        const bytes = memory.get(address);

        if (!bytes) {
            throw new Error("read outside the fixture: " + address.toString(16));
        }

        return bytes.slice(0, length);
    };
}

/* A reader that must never be called: the bracket refusals have to happen without reads. */
const refusingReader = async () => {
    throw new Error("this refusal must not read");
};

/* ----- The base, the pool, and the refusals that come free ----- */

const derived = moduleBaseFromRootVptr(ROOT_VPTR);

assert.equal(derived.ok, true, "a canonical vtable pointer gives a base");
assert.equal(derived.moduleBase, MODULE_BASE, "the base is the vtable pointer minus its image offset");

/*
 * The flat image puts the root vtable at 0x2b5400 while two boots measured the pointer 0x2b5420
 * above a page boundary. A module base is page aligned, so the derivation rounds down and
 * reports the distance it absorbed.
 */
const shifted = moduleBaseFromRootVptr(0x47a0cb1420);

assert.equal(shifted.moduleBase, 0x47a09fc000, "a 0x20-shifted vtable still lands on a page base");
assert.equal(shifted.moduleBase % 0x1000, 0, "the derived base is page aligned");
assert.equal(shifted.vtableDelta, 0x2b5420, "the absorbed distance is reported");

const anchor = describeAnchor({rootVptr: 0x47a0cb1420, manager: 0x47a1ad90e8,
    object: 0x47a174be40, domain: 0x47a1b0f658});

assert.equal(anchor.ok, true, "the anchor describes a published layout");
assert.equal(anchor.lowBits, 0x420, "the low twelve bits are the measurement");
assert.equal(anchor.alignedBase, 0x47a0cb1000, "the aligned page is reported");
assert.equal(anchor.poolStart, 0x47a14d5000, "the pool start follows the aligned base");
assert.equal(anchor.fields.manager, 0x47a1ad90e8, "the heap anchors are carried through");
assert.equal(describeAnchor({}).reason, "no-root-vptr", "a snapshot without a vptr is refused");

assert.equal(moduleBaseFromRootVptr(0x1000).reason, "root-vptr-not-canonical",
             "a game-side address is not a vtable pointer");
assert.equal(moduleBaseFromRootVptr(ROOT_VPTR, 0).reason, "invalid-vtable-offset",
             "a zero offset is refused");

assert.equal(ALLOCATOR_STATE_OFFSET, 0xad9000, "the class state is the 0xad9000 pool, per T109");
assert.equal(ALLOCATOR_POOL_BYTES, 0x600000, "the pool is 6 MiB");
assert.deepEqual(POOL, {start: MODULE_BASE + 0xad9000, end: MODULE_BASE + 0x10d9000},
                 "the pool ends where the expHeap wrapper sits");
assert.equal(classListOffset(CLASS), CLASS_LIST_OFFSET + CLASS * 8, "one class head per class slot");

/* ----- The node layout ----- */

function slabNode({base = SLAB_BASE, pages = 3, used = 3, cursor = null, next = 0,
    charClass = CLASS, bitmap = null} = {}) {
    const bytes = new Array(SLAB_NODE_BYTES).fill(0);
    const size = (pages * 0x1000) / 0x200;

    putU64(bytes, 0x00, next);
    bytes[0x10] = used & 0xFF;
    bytes[0x11] = used >> 8;
    bytes[0x12] = charClass;
    putU64(bytes, 0x18, base);
    putU64(bytes, 0x20, size);
    putU64(bytes, 0x28, cursor === null ? base + used * STRIDE : cursor);

    putU64(bytes, 0x30, bitmap ?? ((1 << used) - 1));
    return bytes;
}

const node = describeSlabNode(slabNode(), NODE, STRIDE);

assert.equal(node.ok, true, "a well-shaped node decodes");
assert.equal(node.class, CLASS, "the class byte is read");
assert.equal(node.used, 3, "the used counter is read");
assert.equal(node.slabBytes, 0x3000, "three pages");
assert.equal(node.chunks, 8, "eight 0x600 chunks");
assert.deepEqual(node.free, [3, 4, 5, 6, 7], "the bitmap gives the free chunks");
assert.equal(node.cursor, SLAB_BASE + 3 * STRIDE, "the cursor is a pointer, not an index");

assert.equal(describeSlabNode(slabNode({cursor: SLAB_BASE - 8}), NODE, STRIDE).reason,
             "cursor-outside-slab", "a cursor below the block is refused");
assert.equal(describeSlabNode(slabNode({base: 0x1000}), NODE, STRIDE).reason, "node-not-shaped",
             "a game-side base is not a slab");

/* ----- The walk, bounded to the pool ----- */

const pool = {start: POOL.start, end: POOL.end};

const single = new Map([[NODE, slabNode()]]);
const found = await findChunkSlab({read: readerFor(single), head: NODE,
    chunkAddress: SLAB_BASE + 3 * STRIDE, charClass: CLASS, stride: STRIDE, pool});

assert.equal(found.ok, true, "the list reaches the watched chunk");
assert.equal(found.index, 3, "the chunk index inside the slab");
assert.equal(found.slabs.length, 1, "one node walked");

const missing = await findChunkSlab({read: readerFor(single), head: NODE,
    chunkAddress: SLAB_BASE + 0x2000, charClass: CLASS, stride: STRIDE, pool});

assert.equal(missing.ok, false, "a chunk outside every block is not found");
assert.equal(missing.reason, "end-of-list", "the list ends first");

const loop = new Map([[NODE, slabNode({next: NODE, used: 8, bitmap: 0xFF})]]);
const cycle = await findChunkSlab({read: readerFor(loop), head: NODE,
    chunkAddress: SLAB_BASE + 0x2000, charClass: CLASS, stride: STRIDE, pool});

assert.equal(cycle.reason, "cycle", "a self-linked node stops the walk");

const wrongClass = new Map([[NODE, slabNode({charClass: 42})]]);
const mismatch = await findChunkSlab({read: readerFor(wrongClass), head: NODE,
    chunkAddress: SLAB_BASE, charClass: CLASS, stride: STRIDE, pool});

assert.equal(mismatch.reason, "class-mismatch", "a node of another class stops the walk");

/* A head outside the pool is refused before it is read: the fixture does not contain the
 * address, so a dereference would throw. */
const outsideHead = await findChunkSlab({read: readerFor(single), head: POOL.end + 0x1000,
    chunkAddress: SLAB_BASE, charClass: CLASS, stride: STRIDE, pool});

assert.equal(outsideHead.reason, "head-outside-pool", "a stray head never reaches the reader");

/* The same gate on a link: the node is valid, its link points out of the pool, and the
 * watched chunk is outside its block so the walk has to follow that link. */
const strayLink = new Map([[NODE, slabNode({next: POOL.end + 0x1000, used: 8, bitmap: 0xFF})]]);
const outsideLink = await findChunkSlab({read: readerFor(strayLink), head: NODE,
    chunkAddress: SLAB_BASE + 0x2000, charClass: CLASS, stride: STRIDE, pool});

assert.equal(outsideLink.reason, "link-outside-pool", "a stray link is refused, not followed");

assert.equal((await findChunkSlab({read: readerFor(single), head: NODE,
    chunkAddress: SLAB_BASE, charClass: CLASS, stride: STRIDE})).reason,
             "pool-bounds-required", "no pool bounds, no walk");

/* ----- The anchor: bracket first, reads only inside the pool ----- */

const chunkAddress = SLAB_BASE + 2 * STRIDE;

function stateMemory({embeddedHead = 0, pointer = 0, pointerHead = 0} = {}) {
    const memory = new Map();

    memory.set(POOL.start, bytesOfU64(pointer));
    memory.set(POOL.start + classListOffset(CLASS), bytesOfU64(embeddedHead));
    memory.set(NODE, slabNode());

    if (pointer) {
        memory.set(pointer + classListOffset(CLASS), bytesOfU64(pointerHead));
    }

    return memory;
}

const embedded = await resolveState({read: readerFor(stateMemory({embeddedHead: NODE})),
    rootVptr: ROOT_VPTR, chunkAddress, charClass: CLASS, stride: STRIDE});

assert.equal(embedded.ok, true, "the embedded state resolves");
assert.equal(embedded.hypothesis, "embedded", "the state is the pool's own header");
assert.equal(embedded.moduleBase, MODULE_BASE, "the base is reported");
assert.equal(embedded.stateAddress, POOL.start, "the state sits at the pool start");
assert.equal(embedded.index, 2, "the watched chunk is found in the list");

/* A pointer-shaped state is followed only inside the pool. */
const pointedState = POOL.start + 0x2000;
const indirect = await resolveState({read: readerFor(stateMemory({pointer: pointedState,
    pointerHead: NODE})), rootVptr: ROOT_VPTR, chunkAddress, charClass: CLASS, stride: STRIDE});

assert.equal(indirect.ok, true, "a pointer state inside the pool resolves too");
assert.equal(indirect.hypothesis, "pointer");
assert.equal(indirect.stateAddress, pointedState, "the followed state is reported");

/* A pointer outside the pool is refused without being dereferenced. */
const strayPointer = await resolveState({read: readerFor(stateMemory({pointer: POOL.end + 0x1000})),
    rootVptr: ROOT_VPTR, chunkAddress, charClass: CLASS, stride: STRIDE});

assert.equal(strayPointer.ok, false, "a stray state pointer resolves nothing");
assert.equal(strayPointer.reason, "state-not-proven", "both hypotheses are reported");

/* A base that puts the watched chunk outside the pool is refused with zero reads. */
const bracket = await resolveState({read: refusingReader, rootVptr: ROOT_VPTR + 0x8000000,
    chunkAddress, charClass: CLASS, stride: STRIDE});

assert.equal(bracket.ok, false, "a wrong anchor is not accepted");
assert.equal(bracket.reason, "chunk-outside-pool-bracket", "the bracket is what refused it");
assert.equal(Number.isSafeInteger(bracket.poolStart), true, "the refusal carries the bounds");
assert.equal(bracket.attempts, undefined, "the bracket refusal reads nothing and tries nothing");

console.log("fs-allocator: ok");

function bytesOfU64(value) {
    const bytes = new Array(8).fill(0);

    putU64(bytes, 0, value);
    return bytes;
}

function putU64(bytes, offset, value) {
    let word = BigInt(value);

    for (let index = 0; index < 8; index++) {
        bytes[offset + index] = Number(word & 0xFFn);
        word >>= 8n;
    }
}
