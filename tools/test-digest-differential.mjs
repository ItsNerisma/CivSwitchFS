/*
 * Host-side test for the probe differential. Two probes over the same content storage read
 * identical bytes when nothing was rewritten, so the first differing digest block is the read
 * a rewritten entry served, and a full identical comparison bounds the landing zone to heap
 * no readable entry covers instead of staying silent about it.
 */

import assert from "node:assert/strict";

globalThis.__CIVSWITCH_CORE_API__ = {waitMs: () => Promise.resolve()};

const {firstDigestMismatch} = await import("../src/core/helpers/alias-probe.mjs");

// Identical digests over the shared window.
assert.deepEqual(firstDigestMismatch({digests: [1n, 2n, 3n]}, {digests: [1n, 2n, 3n]}),
                 {compared: 3, mismatchBlock: null});

// The first differing block is reported with the shared window length.
assert.deepEqual(firstDigestMismatch({digests: [1n, 2n, 3n]}, {digests: [1n, 9n, 3n]}),
                 {compared: 3, mismatchBlock: 1});

// The shorter result bounds the comparison.
assert.deepEqual(firstDigestMismatch({digests: [1n, 2n]}, {digests: [1n, 2n, 3n]}),
                 {compared: 2, mismatchBlock: null});

// A block limit bounds it further, for the candidate's shorter window.
assert.deepEqual(firstDigestMismatch({digests: [1n, 2n, 3n]}, {digests: [1n, 2n, 9n]}, 2),
                 {compared: 2, mismatchBlock: null});
assert.deepEqual(firstDigestMismatch({digests: [1n, 2n, 3n]}, {digests: [1n, 2n, 9n]}, 3),
                 {compared: 3, mismatchBlock: 2});

// Missing digests compare nothing rather than throw.
assert.deepEqual(firstDigestMismatch(null, {digests: [1n]}), {compared: 0, mismatchBlock: null});
assert.deepEqual(firstDigestMismatch({digests: [1n]}, {}), {compared: 0, mismatchBlock: null});

console.log("digest differential: all checks passed");
