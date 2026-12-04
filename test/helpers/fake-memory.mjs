// A DataView-backed fake of the loader's memory runtime, so the global-style
// core scripts (ipc/*, format.js, analysis/*) can be exercised off-console.
//
// The payload runs as a classic script sharing loader globals (write8/32/64,
// read8/32/64, allocPage, writeStr, ...). Here those globals read and write a
// single little-endian ArrayBuffer. Addresses are BigInt byte offsets, exactly
// as on-console; reads return BigInt (callers wrap with Number()).

export function createFakeMemory(options = {}) {
    const size = options.size ?? 0x1000000;        // 16 MiB arena
    const base = BigInt(options.base ?? 0x10000);  // first allocation address
    const buf = new ArrayBuffer(size);
    const dv = new DataView(buf);
    const u8 = new Uint8Array(buf);
    let brk = base;

    const off = (addr) => {
        const n = Number(BigInt(addr));
        if (n < 0 || n + 8 > size) throw new RangeError("fake-memory OOB @" + addr);
        return n;
    };
    const mask = (val, bits) => BigInt.asUintN(bits, BigInt(val));

    const write8  = (a, v) => dv.setUint8(off(a), Number(mask(v, 8)));
    const write16 = (a, v) => dv.setUint16(off(a), Number(mask(v, 16)), true);
    const write32 = (a, v) => dv.setUint32(off(a), Number(mask(v, 32)), true);
    const write64 = (a, v) => dv.setBigUint64(off(a), mask(v, 64), true);
    const read8   = (a) => BigInt(dv.getUint8(off(a)));
    const read16  = (a) => BigInt(dv.getUint16(off(a), true));
    const read32  = (a) => BigInt(dv.getUint32(off(a), true));
    const read64  = (a) => dv.getBigUint64(off(a), true);

    // Bump allocators. allocPage rounds the result up to a page boundary, like
    // the on-console helper; both return BigInt addresses.
    const allocRaw = (bytes) => {
        const at = brk;
        brk += BigInt(Math.max(1, Number(bytes)));
        brk = (brk + 15n) & ~15n;                 // keep 16-byte alignment
        return at;
    };
    const allocPage = (bytes) => {
        brk = (brk + 0xFFFn) & ~0xFFFn;
        return allocRaw(bytes);
    };
    const writeStr = (a, str) => {
        let p = BigInt(a);
        for (let i = 0; i < str.length; i++) { write8(p, BigInt(str.charCodeAt(i))); p += 1n; }
        write8(p, 0n);
    };

    // Snapshot `len` bytes at `addr` as a plain number[] (for golden assertions).
    const snapshot = (addr, len) => {
        const start = off(addr);
        return Array.from(u8.subarray(start, start + Number(len)));
    };
    const hex = (addr, len) =>
        snapshot(addr, len).map((b) => b.toString(16).padStart(2, "0")).join("");

    // The set of names a loaded core script sees as loader globals.
    const globals = {
        write8, write16, write32, write64,
        read8, read16, read32, read64,
        allocPage, allocRawTracked: allocRaw, allocRaw, writeStr,
        SYSTEM_TICK_FREQUENCY_HZ: options.tickHz ?? 19200000,
    };

    return {
        buf, dv, u8, base,
        write8, write16, write32, write64,
        read8, read16, read32, read64,
        allocPage, allocRaw, writeStr,
        snapshot, hex, globals,
        get brk() { return brk; },
    };
}
