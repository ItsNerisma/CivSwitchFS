/*
 * Host checks for the class-51 slab decoder; no console and no FS memory involved.
 *
 * The decoder is what turns the retained array address into the two numbers the wave model
 * has only ever inferred: the chunk index inside the slab, and how many contiguous cache
 * arrays the last storage open carved. Both claims are arithmetic over bytes, so they are
 * cheap to prove here and expensive to get wrong on the console: a wrong chunk index sends
 * the probe's read outside the slab, where an unmapped page kills the FS process.
 */

import assert from "node:assert/strict";
import {
    ARRAY_CHUNK_BYTES,
    ARRAY_SLAB_BYTES,
    CACHE_BLOCK_BYTES,
    DESCRIPTOR_BYTES,
    PAGE_BYTES,
    chunkIndexFromAddress,
    describeArrayEntry,
    describeSlab,
    diffSlabs,
    findSlabNode,
    harvestSlabNodes,
    walkFreeChain,
    formatSlabChunk,
    formatSlabDelta,
    formatSlabSummary
} from "../src/core/helpers/fs-heap.mjs";
import {SLAB_NODE_BYTES} from "../src/core/helpers/fs-allocator.mjs";

const SLAB_BASE = 0x200000000;

/* ----- The chunk index is in the address ----- */

/*
 * The claim the whole probe rests on: chunk j is at base + j * 0x600 over three pages, so
 * the page offset of an address names j. If two indices produced the same page offset, an
 * address alone could not be decoded and the probe would have to read a header first.
 */
const pageOffsets = new Map();

for (let index = 0; index < 8; index++) {
    const address = SLAB_BASE + index * ARRAY_CHUNK_BYTES;
    const position = chunkIndexFromAddress(address);

    assert.equal(position.ok, true, "chunk " + index + " decodes");
    assert.equal(position.index, index, "chunk " + index + " keeps its index");
    assert.equal(position.slabBase, SLAB_BASE, "chunk " + index + " finds the slab base");
    assert.equal(position.chunks, 8, "a class-51 slab holds eight chunks");

    assert.ok(!pageOffsets.has(position.pageOffset),
              "page offset " + position.pageOffset.toString(16) + " is unique");
    pageOffsets.set(position.pageOffset, index);

    const fromAbove = chunkIndexFromAddress(SLAB_BASE + 2 * ARRAY_SLAB_BYTES + index * ARRAY_CHUNK_BYTES);

    assert.equal(fromAbove.index, index, "a later slab decodes the same way");
    assert.equal(fromAbove.slabBase, SLAB_BASE + 2 * ARRAY_SLAB_BYTES, "and keeps its own base");
}

/*
 * An address the ladder cannot produce is a wrong input, not a chunk zero: the probe must
 * refuse rather than read a page that is not the slab it thinks it has.
 */
const offLadder = chunkIndexFromAddress(SLAB_BASE + 0x100);

assert.equal(offLadder.ok, false, "an address between chunks is refused");
assert.equal(offLadder.reason, "address-not-on-a-chunk");
assert.equal(offLadder.pageOffset, 0x100, "the refusal names the page offset it read");

assert.equal(chunkIndexFromAddress(0x1000).reason, "address-not-canonical",
             "a game-side address is not an FS address");
assert.equal(chunkIndexFromAddress(SLAB_BASE, {stride: 0}).reason, "invalid-stride",
             "a zero stride is refused");
assert.equal(chunkIndexFromAddress(SLAB_BASE, {slabBytes: 0x1800}).reason, "invalid-slab-size",
             "a slab that is not whole pages is refused");

/* ----- The descriptor shape ----- */

function cacheDescriptor(offset = 0) {
    const bytes = new Array(DESCRIPTOR_BYTES).fill(0);
    const blockPointer = offset + 0x1000000000;

    putU64(bytes, 0x00, offset);
    putU64(bytes, 0x08, CACHE_BLOCK_BYTES);
    bytes[0x10] = 1;
    bytes[0x11] = 1;
    putU64(bytes, 0x18, 14);
    putU64(bytes, 0x20, blockPointer);
    putU64(bytes, 0x28, CACHE_BLOCK_BYTES);
    return bytes;
}

const cached = describeArrayEntry(cacheDescriptor(0x1400000));

assert.equal(cached.kind, "live-array", "a cache descriptor is recognized");
assert.equal(cached.next, 0x1400000, "the cached file offset is read");
assert.equal(cached.length, CACHE_BLOCK_BYTES, "the entry length is one block");

assert.equal(describeArrayEntry(new Array(DESCRIPTOR_BYTES).fill(0)).kind, "free",
             "an all-zero chunk is a free slot");

const truncated = describeArrayEntry(new Array(DESCRIPTOR_BYTES - 1).fill(0));

assert.equal(truncated.kind, "unreadable", "a short descriptor is not decoded");

const wrongLength = cacheDescriptor(0);

putU64(wrongLength, 0x08, 0x2000);

assert.equal(describeArrayEntry(wrongLength).kind, "other",
             "a block that is not 0x4000 long is not a cache block");

/* ----- The neighbour run ----- */

/* A slab image where chunks 2, 3 and 4 hold cache arrays and the rest are free. */
function slabImage(liveChunks) {
    const bytes = new Array(ARRAY_SLAB_BYTES).fill(0);

    for (const index of liveChunks) {
        const entry = cacheDescriptor(0);

        for (let byte = 0; byte < DESCRIPTOR_BYTES; byte++) {
            bytes[index * ARRAY_CHUNK_BYTES + byte] = entry[byte];
        }
    }

    return bytes;
}

function readerFor(bytes) {
    const calls = [];

    return {
        calls,
        read: async (address, length) => {
            calls.push({address, length});

            if (address !== SLAB_BASE || length !== ARRAY_SLAB_BYTES) {
                throw new Error("read outside the slab: " + address.toString(16) + "+" + length);
            }

            return bytes.slice(0, length);
        }
    };
}

const runReader = readerFor(slabImage([2, 3, 4]));
const runSlab = await describeSlab({read: runReader.read, chunkAddress: SLAB_BASE + 3 * ARRAY_CHUNK_BYTES});

assert.equal(runSlab.ok, true, "the slab decodes");
assert.equal(runSlab.index, 3, "the requested chunk is reported");
assert.deepEqual(runSlab.live, {start: 2, length: 3}, "the contiguous run is the measurement");
assert.equal(runReader.calls.length, 1, "one read covers the slab");
assert.equal(runReader.calls[0].address, SLAB_BASE, "the read starts at the slab base");
assert.equal(runReader.calls[0].length, ARRAY_SLAB_BYTES, "and covers three pages");
assert.equal(runSlab.chunks.length, 8, "all eight chunks are classified");
assert.deepEqual(runSlab.chunks.map(chunk => chunk.kind),
                 ["free", "free", "live-array", "live-array", "live-array", "free", "free", "free"],
                 "each chunk keeps its own shape");
assert.equal(runSlab.fingerprints, 3, "three chunks carry an array fingerprint");

/*
 * The top chunk is the worst case for the read: chunk 7 ends exactly at the slab end, so a
 * decoder that assumed three pages of neighbours would read past it. The run stops at the
 * slab edge instead.
 */
const topSlab = await describeSlab({read: readerFor(slabImage([6, 7])).read,
    chunkAddress: SLAB_BASE + 7 * ARRAY_CHUNK_BYTES});

assert.equal(topSlab.index, 7, "the top chunk decodes");
assert.deepEqual(topSlab.live, {start: 6, length: 2}, "the run is clamped by the slab");

const aloneSlab = await describeSlab({read: readerFor(slabImage([5])).read,
    chunkAddress: SLAB_BASE + 5 * ARRAY_CHUNK_BYTES});

assert.deepEqual(aloneSlab.live, {start: 5, length: 1}, "a single array is a run of one");

const emptySlab = await describeSlab({read: readerFor(slabImage([])).read,
    chunkAddress: SLAB_BASE + ARRAY_CHUNK_BYTES});

assert.deepEqual(emptySlab.live, {start: 1, length: 0},
                 "a chunk without a cache descriptor has no run");
assert.deepEqual(emptySlab.chain, [], "a blank slab threads no free list");

/* A read that returns less than the slab is a refusal, never a partial decode. */
const shortRead = await describeSlab({read: async () => new Array(ARRAY_SLAB_BYTES - 1).fill(0),
    chunkAddress: SLAB_BASE});

assert.equal(shortRead.ok, false, "a short read is refused");
assert.equal(shortRead.reason, "short-slab-read");

/* ----- The 2026-12-07 console reading ----- */

/*
 * One slab read on the console, byte for byte from logs/20261207-101711-448Z.log: chunk 0
 * holds the endpoint array, and the seven other chunks are a free list threaded through
 * their first word, `1 -> 6 -> 7 -> 5 -> 4 -> 3 -> 2 -> null`. Four of those nodes still
 * carry 0x4000 at +0x08, the length word of the cache descriptor they held before the
 * free; two keep copy filler at +0x20. The shapes below are the ones the classifier has to
 * keep apart, so this block is the console measurement, not a model of it.
 */
function consoleSlabImage() {
    const bytes = new Array(ARRAY_SLAB_BYTES).fill(0);

    writeEntry(bytes, 0, {next: 0, length: CACHE_BLOCK_BYTES, pointer: SLAB_BASE, blockLength: CACHE_BLOCK_BYTES});
    writeEntry(bytes, 1, {next: SLAB_BASE + 6 * ARRAY_CHUNK_BYTES, length: 0, pointer: 0, blockLength: 0});
    writeEntry(bytes, 2, {next: 0, length: CACHE_BLOCK_BYTES, pointer: 0, blockLength: 0});
    writeEntry(bytes, 3, {next: SLAB_BASE + 2 * ARRAY_CHUNK_BYTES, length: CACHE_BLOCK_BYTES, pointer: 0, blockLength: 0});
    writeEntry(bytes, 4, {next: SLAB_BASE + 3 * ARRAY_CHUNK_BYTES, length: CACHE_BLOCK_BYTES, pointer: 0, blockLength: 0});
    writeEntry(bytes, 5, {next: SLAB_BASE + 4 * ARRAY_CHUNK_BYTES, length: CACHE_BLOCK_BYTES, pointer: 0, blockLength: 0});
    writeEntry(bytes, 6, {next: SLAB_BASE + 7 * ARRAY_CHUNK_BYTES, length: 0x79726000, pointer: 0x41414000, blockLength: 0});
    writeEntry(bytes, 7, {next: SLAB_BASE + 5 * ARRAY_CHUNK_BYTES, length: 0x79726000, pointer: 0x41414000, blockLength: 0});

    return bytes;
}

function writeEntry(bytes, index, {next, length, pointer, blockLength}) {
    const offset = index * ARRAY_CHUNK_BYTES;

    putU64(bytes, offset + 0x00, next);
    putU64(bytes, offset + 0x08, length);
    bytes[offset + 0x10] = 1;
    bytes[offset + 0x11] = 1;
    putU64(bytes, offset + 0x18, 14);
    putU64(bytes, offset + 0x20, pointer);
    putU64(bytes, offset + 0x28, blockLength);
}

const consoleSlab = await describeSlab({read: readerFor(consoleSlabImage()).read,
    chunkAddress: SLAB_BASE});

assert.equal(consoleSlab.ok, true, "the console slab decodes");
assert.equal(consoleSlab.index, 0, "the endpoint array decodes to chunk 0");
assert.deepEqual(consoleSlab.chunks.map(chunk => chunk.kind),
                 ["live-array", "free-node", "linked-array", "linked-array", "linked-array",
                     "linked-array", "other", "other"],
                 "live, linked and fingerprinted chunks stay apart");
assert.equal(consoleSlab.fingerprints, 5, "one live array plus four released ones");
assert.deepEqual(consoleSlab.live, {start: 0, length: 1}, "the live run is the one open array");
assert.deepEqual(consoleSlab.chain, [1, 6, 7, 5, 4, 3, 2],
                 "the free list reads in the order the console showed");
assert.match(formatSlabSummary(consoleSlab, "class-51"),
             /live=1\/8 fingerprints=5 free-list=1>6>7>5>4>3>2 /);

/* ----- The operation delta ----- */

/*
 * The harness measures an operation by reading the same slab twice. The diff must name the
 * chunk that moved, and it must refuse to compare two reads that are not the same slab:
 * a delta across slabs would look like a change and mean nothing.
 */
const beforeOpen = await describeSlab({read: readerFor(slabImage([2, 3])).read,
    chunkAddress: SLAB_BASE + 2 * ARRAY_CHUNK_BYTES});
const afterOpen = await describeSlab({read: readerFor(slabImage([2, 3, 4])).read,
    chunkAddress: SLAB_BASE + 2 * ARRAY_CHUNK_BYTES});
const openedDiff = diffSlabs(beforeOpen, afterOpen);

assert.equal(openedDiff.changes.length, 1, "one chunk changed");
assert.deepEqual(openedDiff.changes[0], {index: 4, from: "free", to: "live-array"},
                 "the diff names the chunk the open took");
assert.equal(openedDiff.live, 1, "the live count moved by one");
assert.equal(openedDiff.fingerprints, 1, "the fingerprint count moved with it");
assert.match(formatSlabDelta(openedDiff, "step open 1"),
             /^ORACLE step open 1: · live \+1 · fingerprints \+1 · free-list .* · chunks 4 free->live-array$/);

const otherSlab = await describeSlab({read: async () => slabImage([2, 3]),
    chunkAddress: SLAB_BASE + 2 * ARRAY_SLAB_BYTES + 2 * ARRAY_CHUNK_BYTES});

assert.equal(diffSlabs(beforeOpen, otherSlab), null,
             "two reads of different slabs are not comparable");

const freedDiff = diffSlabs(afterOpen, beforeOpen);

assert.equal(freedDiff.live, -1, "a close reads as a negative live delta");
assert.match(formatSlabDelta(freedDiff, "step close all"), /live -1 · /);

/* ----- The free chain, and the window it is allowed to leave ----- */

/*
 * The chain is followed only inside a proven window. The console slab's chain is local, and a
 * link out of the slab must come back as a refusal with its address, not as a read: that
 * refusal is the whole reason the walk exists.
 */
const chainWindow = {start: SLAB_BASE, end: SLAB_BASE + ARRAY_SLAB_BYTES};
const chainImage = consoleSlabImage();
const chainReader = async (address, length) => {
    const offset = address - SLAB_BASE;

    if (offset < 0 || offset + length > ARRAY_SLAB_BYTES) {
        throw new Error("read outside the slab: " + address.toString(16) + "+" + length);
    }

    return chainImage.slice(offset, offset + length);
};
const walked = await walkFreeChain({read: chainReader, head: SLAB_BASE + ARRAY_CHUNK_BYTES,
    start: chainWindow.start, end: chainWindow.end});

assert.equal(walked.ok, true, "the console chain walks");
assert.equal(walked.leftInterval, false, "every link stays inside the slab");
assert.deepEqual(walked.hops.map(hop => hop.index), [1, 6, 7, 5, 4, 3, 2],
                 "the walk reads the chunks in chain order");
assert.equal(walked.ended, "null", "the chain ends on the null link of chunk 2");

const escapee = await walkFreeChain({read: chainReader, head: SLAB_BASE + ARRAY_CHUNK_BYTES,
    start: SLAB_BASE + 2 * ARRAY_CHUNK_BYTES, end: SLAB_BASE + ARRAY_SLAB_BYTES});

assert.equal(escapee.leftInterval, true, "a head outside the window is refused");
assert.equal(escapee.hops.length, 0, "and nothing was read");
assert.equal(escapee.refused, SLAB_BASE + ARRAY_CHUNK_BYTES, "the refused address is reported");

const singlePage = await walkFreeChain({read: chainReader, head: SLAB_BASE + ARRAY_CHUNK_BYTES,
    start: SLAB_BASE, end: SLAB_BASE + PAGE_BYTES});

assert.equal(singlePage.leftInterval, true, "a link past the window end is refused");
assert.equal(singlePage.hops.length, 1, "the walk stopped at the first escaping link");

/* ----- The node search, inside a window the caller chose ----- */

const slabBase = SLAB_BASE;
const nodeBytes = new Array(SLAB_NODE_BYTES).fill(0);

putU64(nodeBytes, 0x18, slabBase);
putU64(nodeBytes, 0x20, 0x18);
putU64(nodeBytes, 0x28, slabBase);
nodeBytes[0x12] = 51;

/* A reader over exact pages, so a read the search was not allowed to make throws. */
function pageReader(pages) {
    return async (address, length) => {
        const page = pages.get(address);

        if (!page) {
            throw new Error("read outside the window: " + address.toString(16));
        }

        return page.slice(0, length);
    };
}

const nodeWindow = new Map();
const nodePage = SLAB_BASE + 0x80000;
const pageImage = new Array(PAGE_BYTES).fill(0);

pageImage.splice(0x120, SLAB_NODE_BYTES, ...nodeBytes);
nodeWindow.set(nodePage, pageImage);

const foundNode = await findSlabNode({read: pageReader(nodeWindow),
    windowStart: nodePage, windowEnd: nodePage + PAGE_BYTES,
    slabBase, charClass: 51, stride: ARRAY_CHUNK_BYTES});

assert.equal(foundNode.ok, true, "the node is found in its page");
assert.equal(foundNode.address, nodePage + 0x120, "at the offset it sits");
assert.equal(foundNode.node.class, 51, "and it decodes as class 51");
assert.equal(foundNode.node.chunks, 8, "with eight chunks");

const emptyPage = new Map([[nodePage, new Array(PAGE_BYTES).fill(0)]]);
const missingNode = await findSlabNode({read: pageReader(emptyPage),
    windowStart: nodePage, windowEnd: nodePage + PAGE_BYTES,
    slabBase, charClass: 51, stride: ARRAY_CHUNK_BYTES});

assert.equal(missingNode.ok, false, "an empty window holds no node");
assert.equal(missingNode.reason, "not-in-window");

/* ----- Harvesting nodes of several classes from one window ----- */

/*
 * The harvest is what makes a single window worth reading: a class-42 node (the path buffers
 * that carry the wave dose) is as useful as a class-51 one (the array slabs), and one node
 * per class is enough to walk that class's list afterwards.
 */
function nodeImage({charClass, base, pages = 3, used = 2}) {
    const bytes = new Array(SLAB_NODE_BYTES).fill(0);

    putU64(bytes, 0x18, base);
    putU64(bytes, 0x20, (pages * 0x1000) / 0x200);
    putU64(bytes, 0x28, base + used * 0x330);
    bytes[0x10] = used;
    bytes[0x12] = charClass;
    putU64(bytes, 0x30, (1 << used) - 1);
    return bytes;
}

const harvestPage = new Array(PAGE_BYTES).fill(0);

/* A class-42 slab is one page with five 0x330 chunks, unlike the three-page class-51 slab. */
harvestPage.splice(0x40, SLAB_NODE_BYTES, ...nodeImage({charClass: 42, base: 0x300000000, pages: 1}));
harvestPage.splice(0x200, SLAB_NODE_BYTES, ...nodeImage({charClass: 51, base: 0x300003000}));

const harvest = await harvestSlabNodes({read: pageReader(new Map([[0x300100000, harvestPage]])),
    windowStart: 0x300100000, windowEnd: 0x300100000 + PAGE_BYTES,
    strideByClass: {42: 0x330, 51: 0x600}});

assert.equal(harvest.ok, true, "the harvest runs");
assert.equal(harvest.pages, 1, "one page read");
assert.deepEqual(harvest.nodes.map(node => node.class), [42, 51],
                 "both classes are harvested from one page");
assert.equal(harvest.nodes[0].address, 0x300100000 + 0x40, "the class-42 node address");
assert.deepEqual(harvest.nodes[0].free, [2, 3, 4], "its stride gives the free chunks");

const junkPage = new Array(PAGE_BYTES).fill(0x41);
const junk = await harvestSlabNodes({read: pageReader(new Map([[0x300200000, junkPage]])),
    windowStart: 0x300200000, windowEnd: 0x300200000 + PAGE_BYTES});

assert.equal(junk.ok, true, "a junk page is still read");
assert.equal(junk.nodes.length, 0, "and yields no node");

/* ----- Log lines ----- */

const summary = formatSlabSummary(runSlab, "class-51");

assert.match(summary, /^ORACLE class-51 slab=0x200000000 k=3 live=3\/8 fingerprints=3 /);
assert.match(summary, /free-list=[0-9>]* \(stride=0x600\)$/);

assert.match(formatSlabChunk(runSlab.chunks[3], true),
             /^ORACLE chunk 3 @0x200001200 <- array: live-array offset=0x0 length=0x4000 flags=1\/1$/);
assert.match(formatSlabChunk(runSlab.chunks[0], false),
             /^ORACLE chunk 0 @0x200000000: free next=0x0 raw=0{64}$/);

/* A block pointer that is not canonical marks a descriptor the decoder will not trust. */
const poisoned = cacheDescriptor(0);

putU64(poisoned, 0x20, 0x1000);
assert.equal(describeArrayEntry(poisoned).kind, "other",
             "a game-side block pointer is not an FS block");

console.log("fs-heap: ok");

function putU64(bytes, offset, value) {
    let word = BigInt(value);

    for (let index = 0; index < 8; index++) {
        bytes[offset + index] = Number(word & 0xFFn);
        word >>= 8n;
    }
}
