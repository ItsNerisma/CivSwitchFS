/*
 * Host-side test for the marker correction. A readback that lands on descriptor `k` means
 * the cache array sits k * 0x90 bytes before the copy position, so the next attempt moves
 * the marker back by that much and never below the payload window.
 */

import assert from "node:assert/strict";

globalThis.__CIVSWITCH_CORE_API__ = {waitMs: () => Promise.resolve()};

const {nextMarkerOffset} = await import("../src/core/helpers/util.mjs");

const MARKER = 0x2340;
const LOWER = 0x800;

assert.equal(nextMarkerOffset(MARKER, 1, LOWER), 0x22B0);
assert.equal(nextMarkerOffset(MARKER, 3, LOWER), 0x2190);
assert.equal(nextMarkerOffset(MARKER, 9, LOWER), 0x1E30);

// The correction stops at the payload window instead of wrapping below it.
assert.equal(nextMarkerOffset(0x810, 3, LOWER), LOWER);

// No correction without a real landing slot.
assert.equal(nextMarkerOffset(MARKER, 0, LOWER), MARKER);
assert.equal(nextMarkerOffset(MARKER, -2, LOWER), MARKER);
assert.equal(nextMarkerOffset(MARKER, 1.5, LOWER), MARKER);
assert.equal(nextMarkerOffset(MARKER, 3, Number.NaN), MARKER);
assert.ok(Number.isNaN(nextMarkerOffset(Number.NaN, 3, LOWER)));

console.log("marker correction: all checks passed");
