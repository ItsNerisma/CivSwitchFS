// Characterization test for writeMapAliasDesc (src/core/ipc/transport.js), the
// shared A/B (map-alias) buffer-descriptor writer. Six IPC builders used to
// inline the same three-word layout; this pins the helper to that exact layout
// via an independent oracle, so the dedup is provably byte-preserving, including
// for addresses and sizes with high bits set.
import { describe, it, expect, beforeAll } from "vitest";
import { createFakeMemory } from "./helpers/fake-memory.mjs";
import { loadCoreScripts } from "./helpers/load-core-script.mjs";

let ctx, mem;
beforeAll(() => {
    mem = createFakeMemory();
    ctx = loadCoreScripts(["ipc/transport.js"], { memory: mem }).context;
});

// The map-alias descriptor layout exactly as the inline call sites encoded it.
const oracle = (addr, size, mode) => ({
    word0: Number(size & 0xFFFFFFFFn) >>> 0,
    word1: Number(addr & 0xFFFFFFFFn) >>> 0,
    word2: (Number(mode >>> 0) |
        (Number((addr >> 36n) & 0x7n) << 2) |
        (Number((size >> 32n) & 0xFn) << 24) |
        (Number((addr >> 32n) & 0xFn) << 28)) >>> 0,
});

describe("writeMapAliasDesc", () => {
    const rd32 = (a) => Number(mem.read32(a)) >>> 0;
    const cases = [
        ["B recv, low addr/size", 0x80000000n, 0x10000n, 1],
        ["A send, mode 0", 0x712340000n, 0x200000n, 0],
        ["high address bits 32-38 set", 0x7FFFFFFFFn, 0x700000n, 1],
        ["size over 4 GiB (bits 32-35)", 0x40000000n, 0x300000000n, 1],
        ["max address and size fields", 0x7FFFFFFFFn, 0xF00000000n, 1],
    ];
    it.each(cases)("%s matches the inline layout", (_name, addr, size, mode) => {
        const buf = mem.allocPage(0x2000);
        ctx.writeMapAliasDesc(buf, 0x08, addr, size, mode);
        const exp = oracle(addr, size, mode);
        expect(rd32(buf + 0x08n)).toBe(exp.word0);
        expect(rd32(buf + 0x0Cn)).toBe(exp.word1);
        expect(rd32(buf + 0x10n)).toBe(exp.word2);
    });

    it("writes the three words at the given descOffset", () => {
        const buf = mem.allocPage(0x2000);
        ctx.writeMapAliasDesc(buf, 0x20, 0x1000n, 0x40n, 1);
        expect(rd32(buf + 0x20n)).toBe(0x40);
        expect(rd32(buf + 0x24n)).toBe(0x1000);
        expect(rd32(buf + 0x28n)).toBe(1);
    });
});
