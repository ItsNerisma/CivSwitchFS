/*
 * Host-side test for the RO main.npdm cache validation contract. The cache
 * read/write themselves need console IPC; this checks the bounds and magic
 * that accept a file as a cached policy.
 */

import assert from "node:assert/strict";

/* The runtime is only destructured at import time, never called here. */
globalThis.__CIVSWITCH_CORE_API__ = {};

const {RO_NPDM_CACHE_PATH, RO_NPDM_MAX_BYTES, isValidRoNpdm} =
    await import("../src/kaihen/npdm-cache.mjs");

assert.equal(RO_NPDM_CACHE_PATH, "/main.npdm");
assert.equal(RO_NPDM_MAX_BYTES, 0x10000);

function npdm(size, magic = [0x4e, 0x50, 0x44, 0x4d]) {
    const bytes = new Array(size).fill(0);
    for (let i = 0; i < magic.length && i < size; i++) {
        bytes[i] = magic[i];
    }
    return bytes;
}

assert.equal(isValidRoNpdm(npdm(0x100)), true, "minimum-size NPDM is accepted");
assert.equal(isValidRoNpdm(npdm(RO_NPDM_MAX_BYTES)), true, "maximum-size NPDM is accepted");
assert.equal(isValidRoNpdm(npdm(0xff)), false, "too-short NPDM is rejected");
assert.equal(isValidRoNpdm(npdm(RO_NPDM_MAX_BYTES + 1)), false, "oversized NPDM is rejected");
assert.equal(isValidRoNpdm(npdm(0x100, [0x50, 0x4e, 0x44, 0x4d])), false,
             "wrong magic is rejected");
assert.equal(isValidRoNpdm(null), false, "non-array is rejected");

console.log("RO npdm cache validation tests passed");
