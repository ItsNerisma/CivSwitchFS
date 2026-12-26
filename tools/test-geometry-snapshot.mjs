/*
 * Host-side checks for the pre-promotion geometry snapshot: parse a synthetic allocator
 * layout through the collector, assert the inverse labels, and prove a refusal stays safe.
 */

import assert from "node:assert/strict";
import {
    collectPrePromotionGeometry,
    formatPrePromotionGeometryLines
} from "../src/core/helpers/fs-wave-geometry.mjs";

const PAGE_BYTES = 0x1000;
const POOL_BYTES = 0x600000;
const moduleBase = 0x4a0000000;
const rootVptr = moduleBase + 0x2b1420;
const state = moduleBase + 0xad9000;
const memory = new Uint8Array(POOL_BYTES);

function writeU64(poolOffset, value) {
    let word = BigInt(value);

    for (let index = 0; index < 8; index++) {
        memory[poolOffset + index] = Number(word & 0xFFn);
        word >>= 8n;
    }
}

function writeNode(poolOffset, fields) {
    writeU64(poolOffset + 0x00, fields.next || 0);
    writeU64(poolOffset + 0x08, fields.prev || 0);
    memory[poolOffset + 0x10] = fields.used & 0xFF;
    memory[poolOffset + 0x11] = (fields.used >> 8) & 0xFF;
    memory[poolOffset + 0x12] = fields.classId;
    memory[poolOffset + 0x13] = fields.mode;
    writeU64(poolOffset + 0x18, fields.base);
    writeU64(poolOffset + 0x20, fields.pages);
    writeU64(poolOffset + 0x28, fields.cursor || 0);
    writeU64(poolOffset + 0x30, fields.bitmap || 0n);
}

const stateOffset = state - state; // 0: the pool starts at the state header.
const pageTableOffset = 0xa40;
const classMapOffset = 0x3a40;
const node51 = state + 0x5000;
const node42 = state + 0x5080;
const nodeBin = state + 0x5100;
const page51 = 654;
const page42 = 660;
const pageBin = 640;
const slab51Base = state + page51 * PAGE_BYTES;
const slab42Base = state + page42 * PAGE_BYTES;
const binBase = state + pageBin * PAGE_BYTES;
const arrayAddress = slab51Base;

writeU64(stateOffset + 0x00, 0x600);
writeU64(stateOffset + 0x08, state + 0xa40);
writeU64(stateOffset + 0x10, state + 0x3a40);
writeU64(stateOffset + 0x58 + (2 - 1) * 8, nodeBin);
writeU64(stateOffset + 0x878 + 51 * 8, node51);
writeU64(stateOffset + 0x878 + 42 * 8, node42);

writeNode(node51 - state, {
    prev: state + 0x878 + 51 * 8,
    used: 1,
    classId: 51,
    mode: 1,
    base: slab51Base,
    pages: 3,
    bitmap: 1n
});
writeNode(node42 - state, {
    prev: state + 0x878 + 42 * 8,
    used: 2,
    classId: 42,
    mode: 1,
    base: slab42Base,
    pages: 1,
    bitmap: 3n
});
writeNode(nodeBin - state, {
    prev: state + 0x58 + (2 - 1) * 8,
    classId: 0,
    mode: 2,
    base: binBase,
    pages: 2
});

const classBytes = memory.subarray(classMapOffset, classMapOffset + 0x600);

classBytes[650] = 5;
classBytes[651] = 2;
classBytes[654] = 51;
classBytes[655] = 51;
classBytes[656] = 51;
classBytes[660] = 42;

writeU64(pageTableOffset + 654 * 8, node51);
writeU64(pageTableOffset + 655 * 8, node51);
writeU64(pageTableOffset + 656 * 8, node51);
writeU64(pageTableOffset + 660 * 8, node42);
writeU64(pageTableOffset + 640 * 8, nodeBin);
writeU64(pageTableOffset + 641 * 8, nodeBin);

const chunk0 = page51 * PAGE_BYTES;
const chunk1 = chunk0 + 0x600;

writeU64(chunk0 + 0x08, 0x4000);
writeU64(chunk0 + 0x20, state + 0x1234000);
writeU64(chunk0 + 0x28, 0x4000);
writeU64(chunk1 + 0x00, slab51Base + 2 * 0x600);

let counterReads = 0;
const beforeVector = [0x16ec000, 0, 0, 0x14000, 0, 0x3a15c0, 0x5afa10,
    0, 0, 0x1f48000, 0, 0, 0, 0, 0, 0];
const afterVector = [0x16ec000, 0, 0, 0x14000, 0, 0x3a15c0, 0x5af810,
    0, 0, 0x1f48000, 0, 0, 0, 0, 0, 0];

function readCounters() {
    counterReads++;
    return counterReads === 1 ? beforeVector.slice() : afterVector.slice();
}

const readCalls = [];

async function readPool(address, length) {
    const offset = address - state;

    assert.ok(offset >= 0 && offset + length <= POOL_BYTES,
              "snapshot read stays inside the pool bracket");
    readCalls.push({address, length});
    return Array.from(memory.slice(offset, offset + length));
}

const features = {
    attempt: 1,
    markerOffset: 0x670,
    burstPages: 1,
    burstHeld: 1,
    anchorGroups: 1,
    guardCount: 4,
    guardRoles: [7, 8, 10, 11],
    guardDelays: [100000, 150000, 200000, 250000],
    fragmentRoles: [2],
    payloadBytes: 0x1000,
    aliasReadbackState: "aliased",
    aliasReadbackMiss: "hit",
    aliasLandingSlot: 0,
    aliasStepsCompleted: 7,
    copyWaves: 5,
    copyGroupDelta: 0x2ff0,
    canaryFlipWaves: 0,
    canaryTypeFlipWaves: 0,
    canaryReadFailWaves: 0,
    pinWaves: 1,
    warmupWaves: 0,
    pinCost: 6960,
    baselineVector: beforeVector,
    aliasEntryState: beforeVector,
    pinStateAfter: beforeVector,
    copyEndState: afterVector
};

const snapshot = await collectPrePromotionGeometry({
    read: readPool,
    rootVptr,
    arrayAddress,
    features,
    readCounters
});

assert.equal(snapshot.ok, true, snapshot.reason || "snapshot parses");
assert.equal(snapshot.state.signature, true);
assert.equal(snapshot.bins.pagesTotal, 2);
assert.equal(snapshot.classSummaries.class42.headFree, 3);
assert.equal(snapshot.classSummaries.class51.headFree, 7);
assert.equal(snapshot.classSummaries.class55.headFree, null);
assert.equal(snapshot.array.index, 0);
assert.equal(snapshot.array.slots[0].kind, "live-array");
assert.deepEqual(snapshot.array.chain, [1, 2]);
assert.equal(snapshot.mapping.freeRunBelowV, 2);
assert.equal(snapshot.mapping.mixedRunBelowV.freePages, 2);
assert.equal(snapshot.mapping.mixedRunBelowV.class2Pages, 1);
assert.equal(snapshot.mapping.zReconstructed, 3);
assert.equal(snapshot.mapping.pteGroups, 3);
assert.equal(snapshot.counters.delta[6], -0x200);
assert.equal(snapshot.stateRecheck.same, true);

const lines = formatPrePromotionGeometryLines(snapshot);
const text = lines.join("\n");

assert.match(text, /FS-GEO start: label=pre-promotion status=ok/);
assert.match(text, /FS-GEO row: attempt=1 marker=0x670 burstConfig=1 burstHeld=1 guardCount=4 guardChunks=8/);
assert.match(text, / alias=aliased miss=hit /);
assert.doesNotMatch(text, /swap=/);
assert.match(text, /FS-GEO wave: guardRoles=7,8,10,11 guardDelays=100µs,150µs,200µs,250µs/);
assert.match(text, /FS-GEO anchor: rootVptr=0x4a02b1420 moduleBase=0x4a0000000/);
assert.match(text, /FS-GEO state: pages=0x600 .* signature=match/);
assert.match(text, /FS-GEO bin 2: head=0x4a0ade100 blocks=1 pages=2/);
assert.match(text, /FS-GEO class 51: .* nodes=1 used=1 free=7/);
assert.match(text, /FS-GEO node 51 @0x4a0ade000: used=1\/8 free=\[1,2,3,4,5,6,7\]/);
assert.match(text, /FS-GEO class42: slabs=1 usedChunks=2 freeChunks=3 headFree=3/);
assert.match(text, /FS-GEO array: V=0x4a0d67000 k=0\/8 .* chain=1>2 nodeUsed=1\/8/);
assert.match(text, /FS-GEO map: pages=1536 .* freeRunBelowV=2 mixedBelowV=2\/1\/3/);
assert.match(text, /FS-GEO inverse: marker=0x670 k=0\/8 guardChunks=8 burstHeld=1 freeRunBelowV=2 mixedBelowV=2\/1\/3 zReconstructed=3/);
assert.match(text, /FS-GEO counters before: .*c6=0x5afa10/);
assert.match(text, /FS-GEO counters after: .*c6=0x5af810/);
assert.match(text, /FS-GEO counters delta: .*c6=-0x200/);
assert.match(text, /FS-GEO state recheck: same=yes changedBytes=0/);
assert.match(text, /FS-GEO footprint: calls=/);
assert.match(text, /FS-GEO done/);

const swapText = formatPrePromotionGeometryLines({
    ...snapshot,
    features: {...features, aliasSwapTarget: "absorber"}
}, "pre-promotion").join("\n");

assert.match(swapText, / alias=aliased swap=absorber miss=hit /);

const refused = await collectPrePromotionGeometry({
    read: readPool,
    rootVptr: 1,
    arrayAddress,
    features,
    readCounters
});
const refusedText = formatPrePromotionGeometryLines(refused).join("\n");

assert.equal(refused.ok, false);
assert.match(refused.reason, /root-vptr/);
assert.match(refusedText, /status=refused/);
assert.match(refusedText, /FS-GEO reason: anchor refused: root-vptr-not-canonical/);
assert.match(refusedText, /FS-GEO done/);

console.log("pre-promotion geometry snapshot checks passed");
