// Characterization tests for the HIPC packet/descriptor builders and the CMIF
// reply parser. These pin the exact byte layout emitted today, so any refactor
// of the IPC primitives is provably byte-preserving.
import { describe, it, expect, beforeEach } from "vitest";
import { createFakeMemory } from "./helpers/fake-memory.mjs";
import { loadCoreScripts } from "./helpers/load-core-script.mjs";

let mem, ctx;
beforeEach(() => {
    mem = createFakeMemory();
    ctx = loadCoreScripts(["ipc/transport.js", "ipc/decode.js"], { memory: mem }).context;
});

const rd32 = (a) => Number(mem.read32(a)) >>> 0;

describe("prepPacket", () => {
    it("zeros 0x200 bytes then writes header words + extras", () => {
        const buf = mem.allocPage(0x2000);
        mem.write32(buf + 0x40n, 0xAAAAAAAAn);          // dirty byte inside the zeroed span
        ctx.prepPacket(buf, (4 | (1 << 24)) >>> 0, 0x0E, [[0x30, 0x1234]]);
        expect(rd32(buf)).toBe((4 | (1 << 24)) >>> 0);  // tag0
        expect(rd32(buf + 4n)).toBe(0x0E);              // tag1
        expect(rd32(buf + 0x30n)).toBe(0x1234);         // extra word
        expect(rd32(buf + 0x40n)).toBe(0);              // was cleared
    });
});

describe("writeXDesc (X / pointer descriptor)", () => {
    const oracle = (addr, size, idx) => {
        const a3235 = Number((addr >> 32n) & 0xFn);
        const a3638 = Number((addr >> 36n) & 0x7n);
        const word0 = ((size << 16) | (a3638 << 6) | (a3235 << 12) | (idx & 0x3F)) >>> 0;
        return { word0, word1: Number(addr & 0xFFFFFFFFn) >>> 0 };
    };
    it.each([
        [0x1000n, 0x301, 0],
        [0x712345678n, 0x40, 1],         // 39-bit address, non-zero high bits
        [0x7FFFFFFFFn, 0xFFFF, 0x3F],    // max address + fields
    ])("packs addr=%s size=%s idx=%s per the switchbrew layout", (addr, size, idx) => {
        const buf = mem.allocPage(0x2000);
        ctx.writeXDesc(buf, 8, addr, size, idx);
        const exp = oracle(addr, size, idx);
        expect(rd32(buf + 8n)).toBe(exp.word0);
        expect(rd32(buf + 12n)).toBe(exp.word1);
    });
    it("defaults descriptorIndex to 0", () => {
        const buf = mem.allocPage(0x2000);
        ctx.writeXDesc(buf, 8, 0x2000n, 0x10);
        expect(rd32(buf + 8n) & 0x3F).toBe(0);
    });
});

describe("cmifReply (SFCO parse)", () => {
    it("parses a plain reply: no special header, no descriptors", () => {
        const buf = mem.allocPage(0x2000);
        mem.write32(buf, 0n);            // t0: no descriptor counts
        mem.write32(buf + 4n, 0n);       // t1: bit31 clear -> no special header
        mem.write32(buf + 24n, 0x2EE4n); // result at aligned(8)+8 = 24
        const r = ctx.cmifReply(buf);
        expect(r.at).toBe(16);
        expect(r.data).toBe(32);
        expect(r.result >>> 0).toBe(0x2EE4);
        expect(r.copies).toEqual([]);
        expect(r.moves).toEqual([]);
    });
    it("extracts copy + move handles from the special header", () => {
        const buf = mem.allocPage(0x2000);
        mem.write32(buf, 0n);
        mem.write32(buf + 4n, 0x80000000n);           // special header present
        mem.write32(buf + 8n, (1 | (1 << 1) | (1 << 5)) >>> 0); // pid + 1 copy + 1 move
        // layout: sp@8, pid(8B) since bit0 set -> at=12+8=20, copy@20, move@24
        mem.write32(buf + 20n, 0xCA11n);
        mem.write32(buf + 24n, 0x3077n);
        const r = ctx.cmifReply(buf);
        expect(r.copies.map((x) => x >>> 0)).toEqual([0xCA11]);
        expect(r.moves.map((x) => x >>> 0)).toEqual([0x3077]);
    });
});
