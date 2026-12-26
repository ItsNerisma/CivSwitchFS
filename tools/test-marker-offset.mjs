/*
 * Host-side test for the fixed copy payload: the 0x1000 payload is two 0x800 slots, the
 * trigger carries the first, role 2 carries the second, and the marker sits at the fixed
 * 0x670 aim with its terminator right after the tail. A tail that does not fit is refused
 * before any byte is written.
 */

import assert from "node:assert/strict";
import {MARKER_OFFSET, createFspIdentityConfig} from "../src/core/config.mjs";

let activeCapture = null;

globalThis.__CIVSWITCH_CORE_API__ = {
    write8(address, value) {
        activeCapture.bytes.set(address, Number(value));
    },
    /* The payload writer emits 64-bit words; split them back so the capture stays byte-keyed. */
    write64(address, value) {
        const word = BigInt(value);

        for (let i = 0; i < 8; i++) {
            activeCapture.bytes.set(address + BigInt(i),
                                    Number((word >> BigInt(i * 8)) & 0xFFn));
        }
    },
    writeXDesc(request, mode, buffer, length) {
        activeCapture.descriptors.push({request, mode, buffer, length});
    }
};

const {configurePayload} = await import("../src/core/helpers/wave.mjs");
const baseConfig = createFspIdentityConfig();
const triggerBuf = 0x100000n;
const fragmentBufs = [0x200000n];
const REQ = Array.from({length: 13}, (_, index) => 0x300000n + BigInt(index * 0x10000));
const tailBytes = [0xC2, 0x80, 0x02, 0x00];

/*
 * The shipped geometry: a 0x1000 payload carried by the trigger and role 2, aimed at 0x670,
 * with two primed readback slots so a crossing reads back as `displaced`.
 */
assert.equal(baseConfig.MARKER_OFFSET, 0x670);
assert.equal(MARKER_OFFSET, 0x670, "the aim is a module constant");
assert.equal(baseConfig.PAYLOAD_BYTES, baseConfig.SLOT_SIZE * 2, "two 0x800 payload pieces");
assert.deepEqual(baseConfig.FRAGMENT_ROLES, [2], "one fragment role carries the second piece");
assert.equal(baseConfig.ALIAS_READBACK_SLOTS, 2, "two primed readback slots");
assert.ok(baseConfig.ALIAS_READBACK_SLOTS < 10, "the primed slots stay inside the cache descriptors");
assert.equal("SWEEP_MODE" in baseConfig, false);
assert.equal("MARKER_OFFSET_SWEEP" in baseConfig, false);

// ----- helpers -----

/** Build one payload and keep the writes so the buffers can be read back in order. */
function buildPayload(tail = tailBytes) {
    activeCapture = {bytes: new Map(), descriptors: []};

    const result = configurePayload(tail, {config: baseConfig, REQ, fragmentBufs, triggerBuf});

    return {captured: activeCapture, result};
}

/** Rebuild the payload from the bytes the builder wrote, piece after piece. */
function readPayload(captured, length) {
    const bytes = [];

    for (let offset = 0; offset < length; offset++) {
        let address;

        if (offset < baseConfig.SLOT_SIZE) {
            address = triggerBuf + BigInt(offset);
        } else {
            address = fragmentBufs[0] + BigInt(offset - baseConfig.SLOT_SIZE);
        }

        assert.ok(captured.bytes.has(address), "missing payload byte at 0x" + offset.toString(16));
        bytes.push(captured.bytes.get(address));
    }

    return bytes;
}

const maximumTail = baseConfig.PAYLOAD_BYTES - MARKER_OFFSET - 1;

// ----- the production offset reproduces the shipped payload -----

{
    const {captured, result} = buildPayload();
    const tailEnd = MARKER_OFFSET + tailBytes.length;

    assert.equal(result.configured, true);

    const payload = readPayload(captured, baseConfig.PAYLOAD_BYTES);

    assert.deepEqual(payload.slice(0, 4), [0x2F, 0x2E, 0x2E, 0x5C]);
    assert.deepEqual(payload.slice(MARKER_OFFSET, tailEnd), tailBytes);
    assert.equal(payload[tailEnd], 0, "the terminator sits right after the tail");
    assert.equal(payload[tailEnd + 1], 0x42, "filler behind the terminator is inert");
    assert.equal(payload[baseConfig.PAYLOAD_BYTES - 1], 0x42, "the filler fills the second slot");
    assert.deepEqual(captured.descriptors, [{
        request: REQ[2], mode: 8, buffer: fragmentBufs[0], length: baseConfig.SLOT_SIZE
    }], "one descriptor sends piece 1 through role 2");
}

// ----- the longest tail ends on the last payload byte -----

{
    const {captured, result} = buildPayload(new Array(maximumTail).fill(0x41));

    assert.equal(result.configured, true, "the longest tail fits");

    const payload = readPayload(captured, baseConfig.PAYLOAD_BYTES);

    assert.equal(payload[MARKER_OFFSET + maximumTail], 0, "the terminator lands on the last byte");
}

// ----- an empty tail arms the marker head and its terminator -----

{
    const {captured, result} = buildPayload([]);

    assert.equal(result.configured, true);

    const payload = readPayload(captured, MARKER_OFFSET + 1);

    assert.equal(payload[MARKER_OFFSET], 0, "the terminator follows an empty tail");
    assert.equal(payload[MARKER_OFFSET - 1], 0x42, "and nothing precedes it but filler");
}

// ----- rejected shapes write nothing -----

{
    const {captured, result} = buildPayload(new Array(maximumTail + 1).fill(0));

    assert.equal(result.configured, false, "a tail past the payload end is refused");
    assert.equal(result.error, "marker-out-of-range", "and names why");
    assert.equal(captured.bytes.size, 0, "nothing is written");
    assert.equal(captured.descriptors.length, 0, "no descriptor armed");
}

console.log("Fixed marker payload tests passed.");
