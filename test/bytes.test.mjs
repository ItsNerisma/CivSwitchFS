// Characterization + property tests for src/core/analysis/bytes.js
// (AnalysisBytes). Pure, side-effect-free; the cleanest unit in the payload.
import { describe, it, expect, beforeAll } from "vitest";
import { loadCoreScript } from "./helpers/load-core-script.mjs";

let B;
beforeAll(() => {
    B = loadCoreScript("analysis/bytes.js").context.AnalysisBytes;
});

describe("AnalysisBytes u32 LE", () => {
    it("reads a known little-endian vector", () => {
        expect(B.readU32LE([0x78, 0x56, 0x34, 0x12], 0)).toBe(0x12345678);
    });
    it("reads unsigned (high bit set)", () => {
        expect(B.readU32LE([0x00, 0x00, 0x00, 0x80], 0)).toBe(0x80000000);
    });
    it("round-trips write -> read at an offset", () => {
        const buf = new Array(8).fill(0);
        B.writeU32LE(buf, 2, 0xDEADBEEF);
        expect(buf.slice(2, 6)).toEqual([0xEF, 0xBE, 0xAD, 0xDE]);
        expect(B.readU32LE(buf, 2)).toBe(0xDEADBEEF);
    });
});

describe("AnalysisBytes u64 LE", () => {
    it("reads a known 64-bit vector as BigInt", () => {
        expect(B.readU64LE([0x01, 0, 0, 0, 0, 0, 0, 0x80], 0))
            .toBe(0x8000000000000001n);
    });
    it("round-trips a BigInt", () => {
        const buf = new Array(8).fill(0);
        B.writeU64LE(buf, 0, 0x1122334455667788n);
        expect(B.readU64LE(buf, 0)).toBe(0x1122334455667788n);
    });
    it("masks writes to 64 bits", () => {
        const buf = new Array(8).fill(0);
        B.writeU64LE(buf, 0, -1n);
        expect(B.readU64LE(buf, 0)).toBe(0xFFFFFFFFFFFFFFFFn);
    });
});

describe("AnalysisBytes bounds checking", () => {
    // Match on message, not constructor identity: the error is thrown inside the
    // vm sandbox, whose RangeError is a different realm's constructor.
    it("throws when a read runs past the buffer", () => {
        expect(() => B.readU32LE([0, 0], 0)).toThrow(/byte range is outside/);
    });
    it("throws on a negative offset", () => {
        expect(() => B.readU32LE([0, 0, 0, 0], -1)).toThrow(/byte range is outside/);
    });
});

describe("AnalysisBytes equal / toHex", () => {
    it("equal compares elementwise and by length", () => {
        expect(B.equal([1, 2, 3], [1, 2, 3])).toBe(true);
        expect(B.equal([1, 2, 3], [1, 2, 4])).toBe(false);
        expect(B.equal([1, 2], [1, 2, 3])).toBe(false);
    });
    it("toHex renders full buffer and a sub-range", () => {
        expect(B.toHex([0x0f, 0xa0, 0xff])).toBe("0fa0ff");
        expect(B.toHex([0x0f, 0xa0, 0xff], 1, 3)).toBe("a0ff");
    });
});

describe("AnalysisBytes utf8Step validator", () => {
    const ok = (state) => state !== null;
    it("accepts ASCII", () => {
        expect(B.utf8Step([0, 0, 0], 0x41)).toEqual([0, 0, 0]);
    });
    it("accepts a 2-byte sequence and rejects a bad continuation", () => {
        const s = B.utf8Step([0, 0, 0], 0xC2);
        expect(s).toEqual([1, 0x80, 0xBF]);
        expect(ok(B.utf8Step(s, 0xA0))).toBe(true);
        expect(B.utf8Step(s, 0x20)).toBeNull();     // continuation out of range
    });
    it("rejects overlong / invalid lead bytes", () => {
        expect(B.utf8Step([0, 0, 0], 0xC0)).toBeNull();
        expect(B.utf8Step([0, 0, 0], 0xFF)).toBeNull();
    });
    it("walks a full 3-byte sequence back to the ground state", () => {
        let s = B.utf8Step([0, 0, 0], 0xE1);
        expect(s).toEqual([2, 0x80, 0xBF]);
        s = B.utf8Step(s, 0x80);
        expect(s).toEqual([1, 0x80, 0xBF]);
        s = B.utf8Step(s, 0x80);
        expect(s).toEqual([0, 0, 0]);
    });
});
