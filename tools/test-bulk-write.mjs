/*
 * Host tests for the bulk memory writer in src/core/memory.js.
 *
 * The retargeted-view path needs the console's V8 to prove itself, so the host
 * exercises what it can: without addrof, and with a view that fails its marker
 * check, writeMemoryBytes must fall back to the write64 loop and still write
 * every byte; small arrays never touch the view.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import {ROOT} from "./bundle.mjs";

const BASE = 0x100000n;
const memory = new Uint8Array(0x40000);
const calls = {write64: 0, addrof: 0};

const write64 = (address, value) => {
    calls.write64 += 1;

    const index = Number(BigInt(address) - BASE);

    if (index < 0 || index + 8 > memory.length) {
        return;
    }

    let current = BigInt(value);

    for (let offset = 0; offset < 8; offset++) {
        memory[index + offset] = Number(current & 0xffn);
        current >>= 8n;
    }
};

const read64 = address => {
    const index = Number(BigInt(address) - BASE);

    if (index < 0 || index + 8 > memory.length) {
        return 0n;
    }

    let value = 0n;

    for (let offset = 7; offset >= 0; offset--) {
        value = (value << 8n) | BigInt(memory[index + offset]);
    }

    return value;
};

const context = vm.createContext({
    BigInt, Uint8Array, Object, Math, Number, Error, Array,
    malloc: () => 0n,
    free: () => undefined,
    read64,
    write64,
    write8: () => undefined,
    read_buffer: () => new Uint8Array(0)
});

vm.runInContext(fs.readFileSync(`${ROOT}/src/core/memory.js`, "utf8"), context,
                {filename: "src/core/memory.js"});

const source = new Uint8Array(0x1000);

for (let index = 0; index < source.length; index++) {
    source[index] = (index * 7) & 0xff;
}

/* Without addrof the bulk path is skipped: the write64 loop covers the array. */
memory.fill(0);
calls.write64 = 0;
context.writeMemoryBytes(BASE, source);

assert.equal(calls.write64, 0x1000 / 8, "a 4 KiB write without addrof is 512 write64 calls");
assert.deepEqual(memory.subarray(0, 0x1000), source, "the fallback writes every byte");

/* A small array never consults the view, even when addrof exists. */
context.addrof = () => {
    calls.addrof += 1;

    return 0xffffffff00000000n;
};
context.writeMemoryBytes(BASE, source.subarray(0, 0x800));
assert.equal(calls.addrof, 0, "arrays below the bulk threshold stay on the write64 loop");

/* With addrof, a view that fails its marker check must restore and fall back. */
context.addrof = () => {
    calls.addrof += 1;

    return 0xffffffff00000000n;
};
vm.runInContext("bulkWriteState = null;", context);
memory.fill(0);
calls.write64 = 0;
context.writeMemoryBytes(BASE, source);

assert.equal(calls.addrof, 1, "the bulk path ran once");
assert.deepEqual(memory.subarray(0, 0x1000), source, "the fallback completes after a failed marker");
assert.equal(calls.write64, 0x1000 / 8 + 5, "marker check adds one marker and two pointer pairs");


console.log("bulk write tests passed");
