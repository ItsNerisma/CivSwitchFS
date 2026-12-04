// Characterization test for the shared CMIF framing magics defined in
// src/core/ipc/transport.js. The IPC builders used to write the raw words
// 0x49434653 / 0x4F434653 inline at ~40 sites; these pin the named constants to
// those exact values (and to the ASCII tags they encode) so the rename can't
// silently change what lands in a request or what a reply is checked against.
import { describe, it, expect, beforeAll } from "vitest";
import { createFakeMemory } from "./helpers/fake-memory.mjs";
import { loadCoreScripts } from "./helpers/load-core-script.mjs";

let ctx, mem;
beforeAll(() => {
    mem = createFakeMemory();
    ctx = loadCoreScripts(["ipc/transport.js"], { memory: mem }).context;
});

// A 4-char tag stored little-endian: tag[0] is the u32's low byte.
const leWord = (tag) =>
    tag.split("").reduce((w, ch, i) => (w + (ch.charCodeAt(0) << (8 * i))) >>> 0, 0);

describe("CMIF magic constant values", () => {
    it("SFCI_MAGIC_WORD is the number 'SFCI', little-endian", () => {
        expect(ctx.SFCI_MAGIC_WORD).toBe(0x49434653);
        expect(ctx.SFCI_MAGIC_WORD).toBe(leWord("SFCI"));
    });

    it("SFCO_MAGIC is the number 'SFCO', little-endian", () => {
        expect(ctx.SFCO_MAGIC).toBe(0x4F434653);
        expect(ctx.SFCO_MAGIC).toBe(leWord("SFCO"));
    });

    it("SFCI_MAGIC is the BigInt form of the same request tag", () => {
        expect(ctx.SFCI_MAGIC).toBe(0x49434653n);
        expect(ctx.SFCI_MAGIC).toBe(BigInt(ctx.SFCI_MAGIC_WORD));
    });
});

describe("the magic as written into a packet", () => {
    const rd32 = (a) => Number(mem.read32(a)) >>> 0;

    it("prepPacket writes SFCI_MAGIC_WORD as a tag whose bytes spell 'SFCI'", () => {
        const buf = mem.allocPage(0x2000);
        ctx.prepPacket(buf, 4, 8, [[16, ctx.SFCI_MAGIC_WORD]]);
        const word = rd32(buf + 16n);
        expect(word).toBe(0x49434653);
        const bytes = [word & 0xff, (word >> 8) & 0xff, (word >> 16) & 0xff, (word >>> 24) & 0xff];
        expect(bytes).toEqual(["S", "F", "C", "I"].map((c) => c.charCodeAt(0)));
    });
});
