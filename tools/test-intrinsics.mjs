/*
 * Host tests for the SDK intrinsic scanner. A fake 0x602000-byte text image
 * carries the reference instruction patterns at known offsets; findIntrinsics()
 * must locate each one without reading past the image.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import {ROOT} from "./bundle.mjs";

const TEXT_BYTES = 0x602000;
const WORDS = new Uint32Array(TEXT_BYTES / 4);
const SDK_BASE = 0x400000n;

const context = vm.createContext({
    BigInt,
    Error,
    Math,
    Number,
    Object,
    Map,
    Set,
    Array,
    sdk_base: SDK_BASE,
    read32: address => {
        const index = Number((BigInt(address) - SDK_BASE) / 4n);

        return BigInt(WORDS[index] === undefined ? 0 : WORDS[index]);
    },
    F_CloseHandle: SDK_BASE + 0x168be4n,
    SVC_StartThread: SDK_BASE + 0x168b44n,
    IPC_SEND_DISPATCHER: SDK_BASE + 0x14ba90n,
    GADGET_MEMCPY: SDK_BASE + 0x5224e0n,
    GADGET_MEMSET: SDK_BASE + 0x522af0n
});

vm.runInContext(fs.readFileSync(`${ROOT}/src/core/offsets.js`, "utf8"), context,
                {filename: "src/core/offsets.js"});

const PATTERNS = vm.runInContext("INTRINSIC_PATTERNS", context);
const PATTERN_OFFSETS = new Map();
let offset = 0x1000;

for (const [name, words] of Object.entries(PATTERNS)) {
    const wordOffset = offset / 4;

    PATTERN_OFFSETS.set(name, offset);

    for (let index = 0; index < words.length; index++) {
        WORDS[wordOffset + index] = words[index];
    }

    offset += 0x100;
}

const intrinsics = context.findIntrinsics();
const names = Object.keys(PATTERNS);

for (const [index, name] of names.entries()) {
    const expected = SDK_BASE + BigInt(index * 0x100 + 0x1000);

    assert.equal(intrinsics[name], expected, name + " points at its pattern");
    assert.equal(context.findIntrinsics()[name], expected, name + " is cached");
}

/*
 * Civ VII ships no memoryLessThan64 function shape. A caller that only asks for
 * the intrinsics its frame uses must scan cleanly; a caller requiring the missing
 * shape must still get a precise error.
 */
const missingOffset = PATTERN_OFFSETS.get("memoryLessThan64") / 4;

for (let index = 0; index < PATTERNS.memoryLessThan64.length; index++) {
    WORDS[missingOffset + index] = 0;
}

vm.runInContext("INTRINSIC_ADDRESSES = null", context);

const fieldCopyIntrinsics = context.findIntrinsics([
    "equal64", "and32", "memoryEqual64", "memoryZero32"
]);

assert.equal(fieldCopyIntrinsics.equal64, SDK_BASE + 0x1000n,
             "a required subset resolves without the absent SDK shape");
assert.equal(fieldCopyIntrinsics.memoryEqual64, SDK_BASE + BigInt(names.indexOf("memoryEqual64") * 0x100 + 0x1000),
             "the required subset finds memoryEqual64 at its own offset");
assert.equal("memoryLessThan64" in fieldCopyIntrinsics, false,
             "the absent helper stays out of the resolved table");
assert.throws(() => context.findIntrinsics(), /memoryLessThan64/,
              "requiring every reference pattern reports the missing one");

/* The partial scan uses a short synthetic pattern map over the same image. */
const partial = vm.runInContext("scanIntrinsicPatterns", context)(SDK_BASE, 0x1200, {
    equal64: PATTERNS.equal64,
    and32: PATTERNS.and32,
    memoryZero32: PATTERNS.memoryZero32
}, context.read32
);

assert.equal(partial.found.equal64, SDK_BASE + 0x1000n, "small scan finds present pattern");
assert.equal(partial.found.and32, SDK_BASE + 0x1100n, "small scan finds second pattern");
assert.deepEqual([...partial.missing], ["memoryZero32"], "patterns after the end stay missing");

assert.equal(intrinsics.identity64, SDK_BASE + 0x168b48n,
             "identity64 is the ret immediately after the StartThread SVC wrapper");
assert.equal(intrinsics.memcpy, SDK_BASE + 0x5224e0n, "memcpy intrinsic is the SDK memcpy");
assert.equal(intrinsics.memset, SDK_BASE + 0x522af0n, "memset intrinsic is the SDK memset");

/*
 * Precompiled offsets: on the tested build the patterns sit at the cached
 * sdk-relative offsets, so findIntrinsics() resolves them after the word
 * check without scanning the image. A pattern that no longer matches falls
 * back to the scan.
 */
const OFFSETS = vm.runInContext("INTRINSIC_OFFSETS", context);
const cached = Object.keys(OFFSETS);

WORDS.fill(0);

for (const name of cached) {
    const wordOffset = OFFSETS[name] / 4;

    for (let index = 0; index < PATTERNS[name].length; index++) {
        WORDS[wordOffset + index] = PATTERNS[name][index];
    }
}

let reads = 0;
const countingContext = vm.createContext({
    BigInt, Error, Math, Number, Object, Map, Set, Array,
    sdk_base: SDK_BASE,
    read32: address => {
        reads += 1;
        const index = Number((BigInt(address) - SDK_BASE) / 4n);

        return BigInt(WORDS[index] === undefined ? 0 : WORDS[index]);
    },
    F_CloseHandle: SDK_BASE + 0x168be4n,
    SVC_StartThread: SDK_BASE + 0x168b44n,
    IPC_SEND_DISPATCHER: SDK_BASE + 0x14ba90n,
    GADGET_MEMCPY: SDK_BASE + 0x5224e0n,
    GADGET_MEMSET: SDK_BASE + 0x522af0n
});

vm.runInContext(fs.readFileSync(`${ROOT}/src/core/offsets.js`, "utf8"), countingContext,
                {filename: "src/core/offsets.js"});

const fast = countingContext.findIntrinsics(cached);

for (const name of cached) {
    assert.equal(fast[name], SDK_BASE + BigInt(OFFSETS[name]), name + " resolves at its precompiled offset");
}

assert.ok(reads < 1000, "precompiled offsets resolve without scanning the image (reads=" + reads + ")");

WORDS[OFFSETS.equal64 / 4] = 0;

for (let index = 0; index < PATTERNS.equal64.length; index++) {
    WORDS[0x1000 / 4 + index] = PATTERNS.equal64[index];
}

vm.runInContext("INTRINSIC_ADDRESSES = null", countingContext);
const fallback = countingContext.findIntrinsics(["equal64"]);

assert.equal(fallback.equal64, SDK_BASE + 0x1000n, "a moved pattern falls back to the scan");

console.log("intrinsic scan tests passed");
