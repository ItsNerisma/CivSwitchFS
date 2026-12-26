/*
 * Verify that every SDK intrinsic required by the resident VM is present in
 * INTRINSIC_PATTERNS and resolvable by findIntrinsics().
 *
 * Three tiers:
 *   CORE    — the fetch-decode-execute interpreter loop (resident-vm.cjs)
 *   FRAME   — the branching frame builder (vm-frame.cjs / vm-arena.cjs)
 *   PROGRAM — user programs: field-copy machine, cache channel, etc.
 *
 * Run: node tools/test-vm-intrinsics.mjs
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import {ROOT} from "./bundle.mjs";

const TEXT_BYTES = 0x602000;
const WORDS = new Uint32Array(TEXT_BYTES / 4);
const SDK_BASE = 0x400000n;

const context = vm.createContext({
    BigInt, Error, Math, Number, Object, Map, Set, Array,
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

// --- Plant all patterns in the fake SDK image ---
let offset = 0x1000;
for (const [_name, words] of Object.entries(PATTERNS)) {
    const wordOffset = offset / 4;
    for (let index = 0; index < words.length; index++) {
        WORDS[wordOffset + index] = words[index];
    }
    offset += 0x100;
}

// --- Tier definitions ---

const VM_CORE_INTRINSICS = [
    "equal64",           // dispatch: is mode == NEXT / BRANCH / RETURN?
    "memoryNonzero64",   // validate next-row pointer is non-null
    "normalizeStatus",   // normalize branch result (!=0 → 1)
    "identity64",        // no-op start instruction
    "memcpy",            // load rows, save results, copy state
    "memset",            // zero regions
];

const VM_FRAME_INTRINSICS = [
    "normalizeStatus",   // branch dispatch in ROP frame
    "scaleBool8",        // byte selector for branch targets
];

const VM_PROGRAM_INTRINSICS = [
    "equal64",
    "and32",
    "store64",
    "load64",
    "load32",
    "memoryEqual64",
    "memoryEqualValue64",
    "memoryZero64",
    "memoryZero32",
    "memoryNonzero64",
    "memoryNonzero32",
    "addMemory64",
    "incrementMemory64",
    "decrementMemory64",
    "decrement64",
    "discardResult64",
    "identityArgument2",
    "subtract8",
    "callX19"
];

const VM_OPTIONAL_INTRINSICS = [
    "memoryLessThan64",
];

const ALL_VM = [...new Set([
    ...VM_CORE_INTRINSICS,
    ...VM_FRAME_INTRINSICS,
    ...VM_PROGRAM_INTRINSICS,
])];

// --- Test: every required name exists in INTRINSIC_PATTERNS or as a known alias ---

const KNOWN_ALIASES = new Set(["identity64", "memcpy", "memset"]);

for (const name of ALL_VM) {
    assert.ok(name in PATTERNS || KNOWN_ALIASES.has(name),
              `VM intrinsic "${name}" must be in INTRINSIC_PATTERNS or known aliases`
    );
}

// --- Test: findIntrinsics resolves every tier when all patterns are present ---

const resolved = context.findIntrinsics(ALL_VM);

for (const name of ALL_VM) {
    assert.ok(typeof resolved[name] === "bigint" && resolved[name] > 0n,
              `findIntrinsics must resolve "${name}" — got ${resolved[name]}`);
}

// --- Test: core-only subset resolves independently ---

vm.runInContext("INTRINSIC_ADDRESSES = null", context);
const coreOnly = context.findIntrinsics(VM_CORE_INTRINSICS);

for (const name of VM_CORE_INTRINSICS) {
    assert.ok(typeof coreOnly[name] === "bigint" && coreOnly[name] > 0n,
              `core intrinsic "${name}" must resolve — got ${coreOnly[name]}`);
}

// --- Test: frame subset resolves independently ---

vm.runInContext("INTRINSIC_ADDRESSES = null", context);
const frameOnly = context.findIntrinsics(VM_FRAME_INTRINSICS);

for (const name of VM_FRAME_INTRINSICS) {
    assert.ok(typeof frameOnly[name] === "bigint" && frameOnly[name] > 0n,
              `frame intrinsic "${name}" must resolve — got ${frameOnly[name]}`);
}

// --- Summary ---

for (const name of VM_OPTIONAL_INTRINSICS) {
    assert.ok(name in PATTERNS, `Optional intrinsic "${name}" must have a pattern defined`);
}

console.log("VM intrinsic inventory:");
console.log(`  Core interpreter:  ${VM_CORE_INTRINSICS.length} intrinsics`);
console.log(`  Frame builder:     ${VM_FRAME_INTRINSICS.length} intrinsics`);
console.log(`  User programs:     ${VM_PROGRAM_INTRINSICS.length} intrinsics`);
console.log(`  Optional (absent): ${VM_OPTIONAL_INTRINSICS.length} intrinsics`);
console.log(`  Total required:    ${ALL_VM.length} intrinsics`);
console.log("");

const tiers = {
    "CORE": VM_CORE_INTRINSICS,
    "FRAME": VM_FRAME_INTRINSICS,
    "PROGRAM": VM_PROGRAM_INTRINSICS,
};

for (const [tier, names] of Object.entries(tiers)) {
    for (const name of names) {
        const addr = resolved[name];
        const inPatterns = name in PATTERNS;
        const source = inPatterns ? "scan" : "alias";
        console.log(`  [${tier.padEnd(7)}] ${name.padEnd(22)} ${source.padEnd(5)} → 0x${(addr - SDK_BASE).toString(16)}`);
    }
}

console.log("\nAll VM intrinsic tests passed");
