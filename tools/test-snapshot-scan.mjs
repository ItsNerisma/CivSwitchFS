/*
 * Host-side test for the snapshot block scan over typed views.
 *
 * scanChangedBlocksWithWords replaces the per-word read64 pass of the memory-search
 * rounds (PLAT-10: 0.17 µs/word against 1.46). It must find exactly the same blocks,
 * changed links and candidates as the read64 loop it replaces, so this test freezes
 * that loop as a reference over a DataView, feeds both the same synthetic snapshot
 * pair, and compares the whole result word for word.
 */

import assert from "node:assert/strict";

globalThis.__CIVSWITCH_CORE_API__ = {
    waitMs: () => Promise.resolve()
};

const {scanChangedBlocksWithWords} = await import("../src/core/steps/discovery.mjs");

const BLOCK = 0x4000;
const BLOCKS = 6;
const END = (BLOCKS + 1) * BLOCK;
const ROUND = {round: 2, name: "extra0"};

function buildSnapshot() {
    const buffer = new ArrayBuffer(END);
    const view = new DataView(buffer);

    for (let block = 1; block <= BLOCKS; block++) {
        const base = block * BLOCK;
        view.setBigUint64(base, 0x1111111100000000n + BigInt(block), true);

        for (let t = 8; t < BLOCK; t += 8) {
            view.setBigUint64(base + t, 0x0101010101010101n + BigInt(t), true);
        }
    }

    return {buffer, view};
}

function cloneSnapshot(snapshot) {
    const buffer = snapshot.buffer.slice(0);
    return {buffer, view: new DataView(buffer)};
}

const previous = buildSnapshot();
const current = cloneSnapshot(previous);

/* Block 1: aligned pointer with the high low-word bit set, tail unchanged -> strength 3. */
current.view.setBigUint64(BLOCK, 0x7F80004000n, true);

/* Block 2: aligned pointer, tail zeroed -> tail changed, zero tail -> strength 2. */
current.view.setBigUint64(2 * BLOCK, 0x5D75644000n, true);

for (let t = 8; t < BLOCK; t += 8) {
    current.view.setBigUint64(2 * BLOCK + t, 0n, true);
}

/* Block 3: aligned pointer, only the first 32 bytes non-zero after the head -> strength 1. */
current.view.setBigUint64(3 * BLOCK, 0x5D75644000n, true);
current.view.setBigUint64(3 * BLOCK + 8, 0x99n, true);

for (let t = 32; t < BLOCK; t += 8) {
    current.view.setBigUint64(3 * BLOCK + t, 0n, true);
}

/* Block 4 (0x10000) is unchanged and must be skipped by the head comparison. */

/* Block 5: aligned pointer whose low 24 bits are zero -> no candidate, link counted. */
current.view.setBigUint64(5 * BLOCK, 0x5D00000000n, true);

/* Block 6: unaligned in-range value with a changed tail -> counted changed, no candidate. */
current.view.setBigUint64(6 * BLOCK, 0x123456789n, true);
current.view.setBigUint64(6 * BLOCK + 0x100, 0n, true);

/* The reference is the read64 loop this change replaces, driven through a DataView. */
function referenceScan(prev, cur, effectiveEnd, roundInfo) {
    let blockCount = 0;
    let changed = 0;
    let clCount = 0;
    const candidates = [];

    for (let off = BLOCK; off + BLOCK <= effectiveEnd; off += BLOCK) {
        blockCount++;
        const prevHead = prev.view.getBigUint64(off, true);
        const curHead = cur.view.getBigUint64(off, true);

        if (prevHead === curHead) {
            continue;
        }

        changed++;

        let tailMatch = true;

        for (let t = 8; t < BLOCK; t += 8) {
            if (prev.view.getBigUint64(off + t, true) !==
                cur.view.getBigUint64(off + t, true)) {
                tailMatch = false;
                break;
            }
        }

        if (tailMatch) {
            clCount++;
        }

        const cBig = curHead;
        const isPtr = cBig >= 0x100000000n && cBig < (1n << 39n);
        const isAligned = isPtr && cBig % 0x4000n === 0n;
        const low24ok = isPtr && (cBig & 0xFFFFFFn) !== 0n;

        let zeroTail = false;
        let zeroAfter32 = false;

        if (isPtr && isAligned && low24ok) {
            zeroTail = true;

            for (let zt = 8; zt < 64; zt += 8) {
                if (cur.view.getBigUint64(off + zt, true) !== 0n) {
                    zeroTail = false;
                    break;
                }
            }

            zeroAfter32 = true;

            for (let za = 32; za < BLOCK; za += 8) {
                if (cur.view.getBigUint64(off + za, true) !== 0n) {
                    zeroAfter32 = false;
                    break;
                }
            }
        }

        let strength = 0;

        if (tailMatch && isPtr && isAligned && low24ok) {
            strength = 3;
        } else if (isPtr && isAligned && low24ok && zeroTail) {
            strength = 2;
        } else if (isPtr && isAligned && low24ok && zeroAfter32) {
            strength = 1;
        }

        if (strength > 0) {
            candidates.push({
                offset: off, target: cBig, round: roundInfo.round,
                previous: prevHead,
                neighbor: roundInfo.name, changedLink: tailMatch,
                zeroTail, zeroAfter32, strength
            });
        }
    }

    return {blockCount, changed, clCount, candidates};
}

const config = {CONTROL_SIZE: BLOCK};
const reference = referenceScan(previous, current, END, ROUND);
const actual = scanChangedBlocksWithWords(new Uint32Array(previous.buffer),
                                          new Uint32Array(current.buffer),
                                          END, config, ROUND);

assert.deepEqual(actual, reference, "the view scan matches the read64 loop on every field");
assert.equal(actual.blockCount, 6);
assert.equal(actual.changed, 5);
assert.equal(actual.clCount, 2);
assert.deepEqual(actual.candidates.map(candidate => [candidate.offset, candidate.strength,
    candidate.changedLink, candidate.zeroTail,
    candidate.zeroAfter32]),
                 [[BLOCK, 3, true, false, false], [2 * BLOCK, 2, false, true, true],
                     [3 * BLOCK, 1, false, false, true]]);

/* The high low-word bit must survive as an unsigned 32-bit read. */
assert.equal(actual.candidates[0].target, 0x7F80004000n);

/* A short effective end stops the scan at the last full block, like the reference. */
const cutoff = 3 * BLOCK + 0x2000;
assert.deepEqual(scanChangedBlocksWithWords(new Uint32Array(previous.buffer),
                                            new Uint32Array(current.buffer),
                                            cutoff, config, ROUND),
                 referenceScan(previous, current, cutoff, ROUND));

console.log("Snapshot scan tests passed.");
