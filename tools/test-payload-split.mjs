/*
 * Host-side test for the copy-payload split. The console is the only place the path is
 * normalised, so this test checks what the payload builder emits: the trigger carries the
 * first 0x800 piece, role 2's fragment carries the second, whatever the tail length.
 */

import assert from "node:assert/strict";
import {MARKER_OFFSET, createFspIdentityConfig} from "../src/core/config.mjs";

const SLOT = 0x800;

/* The builders tested here call no core binding. */
globalThis.__CIVSWITCH_CORE_API__ = {};

const {buildCopyPayloadPieces} = await import("../src/core/helpers/wave.mjs");
const config = createFspIdentityConfig();

assert.equal(config.SLOT_SIZE, SLOT, "one slot is 0x800 bytes");
assert.equal(config.PAYLOAD_BYTES, SLOT * 2, "the payload is two slots");
assert.equal(config.FRAGMENT_ROLES.length, 1, "one fragment role carries the second piece");

/* ----- Every tail yields two full slots ----- */

for (const tail of [[], [0x50, 0, 0, 0], new Array(0x100).fill(0x33)]) {
    const built = buildCopyPayloadPieces(tail, config);

    assert.equal(built.configured, true, "a short tail builds");
    assert.equal(built.pieces.length, 2, "the trigger and role 2 carry one piece each");
    assert.deepEqual(built.pieces.map(piece => piece.length), [SLOT, SLOT],
                     "both pieces are full slots whatever the tail length");
    assert.deepEqual(built.pieces[0].slice(MARKER_OFFSET, MARKER_OFFSET + tail.length), tail,
                     "the tail starts at the fixed aim");
}

/* ----- A tail crossing the 0x800 boundary continues in the fragment piece ----- */

{
    const wire = Array.from({length: 0x200}, (unused, index) => (index + 1) & 0xFF);
    const built = buildCopyPayloadPieces(wire, config);
    const headBytes = SLOT - MARKER_OFFSET;

    assert.equal(built.configured, true);
    assert.deepEqual(built.pieces[0].slice(0, 4),
                     [0x2F, 0x2E, 0x2E, 0x5C], "the marker head stays at byte 0");
    assert.deepEqual(built.pieces[0].slice(MARKER_OFFSET), wire.slice(0, headBytes),
                     "the first piece ends inside the tail");
    assert.deepEqual(built.pieces[1].slice(0, wire.length - headBytes), wire.slice(headBytes),
                     "the fragment piece starts exactly at the boundary");
    assert.equal(built.pieces[1][wire.length - headBytes], 0, "the terminator follows the tail");
    assert.equal(built.pieces[1][wire.length - headBytes + 1], 0x42, "filler follows the terminator");
}

console.log("copy payload split tests passed");
