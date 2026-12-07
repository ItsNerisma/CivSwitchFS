/*
 * Reach the fsp-srv class allocator from the retained endpoint, and prove every address
 * before it is read.
 *
 * The class allocator owns one 6 MiB pool inside the module image: the state starts at image
 * offset 0xad9000 (`FUN_002052e0(&DAT_002ba130, 0xad9000, 0x600000, 0)`, report T109), the
 * pool ends at 0x10d9008 where the expHeap wrapper pointer sits. Slab lists live at
 * `state + 0x878 + class * 8` (`FUN_0020afc0`), free lists at `state + 0x10f + class * 8`
 * (`FUN_0020ba20`). Every slab, node and chunk the allocator hands out is carved inside that
 * pool, which is one contiguous module mapping: any address inside it is readable, and any
 * address outside it is nobody's guess.
 *
 * DAT_011e13b0 is a different subsystem: the 26 MiB region-B manager
 * (`FUN_00183a40(&DAT_011e13b0, …, 0x1a00000, 0x1000, 0xb)`). Mistaking it for the class
 * state cost a console run on 2026-12-07: the state read returned a manager field, the field
 * passed a shape-only guard, and the node read at it killed the FS process. That is why the
 * resolution below refuses to read anything until a zero-read bracket places the watched
 * chunk inside the pool, and then bounds every further read to the pool.
 *
 * The module base comes from a vtable pointer the payload already holds:
 *
 *   moduleBase = rootVptr - 0x2b5400
 *
 * That constant is not a guess. The root-domain scan validates a domain by three vtables
 * related by fixed offsets (`rootVptr`, `rootVptr + 0x28E0`, `rootVptr + 0x2938`), and the
 * decrypted 23.0.1 image holds exactly one such triple: 0x2b5400, 0x2b7ce0 and 0x2b7d38.
 * `rootVptr` is the root object's own vptr, re-read and compared by the scan before the
 * snapshot is published, so a wrong constant now fails the bracket instead of reading.
 */

export const PAGE_BYTES = 0x1000;
export const SIZE_UNIT_BYTES = 0x200;
export const SLAB_NODE_BYTES = 0x50;
export const CLASS_LIST_OFFSET = 0x878;
export const ALLOCATOR_STATE_OFFSET = 0xad9000;
export const ALLOCATOR_POOL_BYTES = 0x600000;
export const ROOT_VTABLE_OFFSET = 0x2b5400;

/*
 * What the snapshot alone says about the module, without reading a single byte.
 *
 * The vtable pointer's low twelve bits are the measurement that decides whether an absolute
 * image offset can be trusted here. A module base is page aligned, so a fixed offset means a
 * fixed low half-word; a shift between boots means the distance is not a constant and every
 * absolute offset derived from it is a guess. CivSwitchNativeLoader learned that the hard way
 * (`llm/findings/fs-process-map.md`: the derived seed landed in an unmapped hole and faulted
 * the FS server), which is why this line exists before any deeper read.
 */
export function describeAnchor(layout) {
    if (!layout || !Number.isSafeInteger(layout.rootVptr)) {
        return {ok: false, reason: "no-root-vptr"};
    }

    const rootVptr = layout.rootVptr;
    const aligned = rootVptr - (rootVptr % PAGE_BYTES);
    const fields = {};

    for (const name of ["manager", "object", "domain", "table"]) {
        const value = layout[name];
        fields[name] = Number.isSafeInteger(value) ? value : null;
    }

    const base = moduleBaseFromRootVptr(rootVptr);

    return {ok: true, rootVptr, lowBits: rootVptr % PAGE_BYTES, alignedBase: aligned,
        moduleBase: base.moduleBase, vtableDelta: base.vtableDelta,
        poolStart: base.moduleBase + ALLOCATOR_STATE_OFFSET,
        fields};
}

/**
 * The module load address, from a vtable pointer inside that module.
 *
 * `rootVptr` is a runtime .rodata address, the image offset is fixed, so their difference is
 * the base the loader picked for this boot.
 */
export function moduleBaseFromRootVptr(rootVptr, vtableOffset = ROOT_VTABLE_OFFSET) {
    if (!Number.isSafeInteger(rootVptr) || rootVptr < 0x100000000) {
        return {ok: false, reason: "root-vptr-not-canonical"};
    }

    if (!Number.isSafeInteger(vtableOffset) || vtableOffset <= 0) {
        return {ok: false, reason: "invalid-vtable-offset"};
    }

    /*
     * The flat image puts the root vtable at 0x2b5400, but two boots measured the pointer
     * 0x2b5420 above a page boundary, and a module base is always page aligned. Rounding
     * down absorbs that 0x20 without pretending to know which entry the loader picked.
     */
    const moduleBase = Math.floor((rootVptr - vtableOffset) / PAGE_BYTES) * PAGE_BYTES;

    return {ok: true, moduleBase, vtableDelta: rootVptr - moduleBase};
}

/**
 * Read the class-51 list head and stop there.
 *
 * NOT USABLE ON 23.0.1: three console runs died on this read. The address is inside the span
 * the NSO declares, the base it derives is corroborated by the retained array landing
 * page-aligned inside the pool, and it still aborts, so the retained endpoint reaches heap
 * pages but not the module image. Kept for the day a mapping oracle exists; the payload has
 * the caller disabled.
 *
 * One read, no follow. The head is the whole test: if the address is right it is a slab node
 * inside the pool, and a later run can walk it with bounds. If it is wrong, this line says so
 * and nothing has been dereferenced. Two console runs died by following a value that a shape
 * check had let through, so the value gets logged before anything is allowed to use it.
 */
export async function probeStateHead({read, layout}) {
    const base = moduleBaseFromRootVptr(layout.rootVptr);

    if (!base.ok) {
        return base;
    }

    const pool = allocatorPoolBounds(base.moduleBase);
    const address = pool.start + classListOffset(51);
    const bytes = await read(address, 8);
    const head = readU64(bytes, 0);

    return {ok: true, moduleBase: base.moduleBase, vtableDelta: base.vtableDelta,
        poolStart: pool.start, poolEnd: pool.end, address, head,
        headInPool: head >= pool.start && head < pool.end,
        headAligned: head % 8 === 0};
}

/** The offset of one class's slab-list head inside the allocator state. */
export function classListOffset(charClass) {
    return CLASS_LIST_OFFSET + charClass * 8;
}

/** The bounds of the 6 MiB class pool a module base implies. */
export function allocatorPoolBounds(moduleBase) {
    return {start: moduleBase + ALLOCATOR_STATE_OFFSET,
        end: moduleBase + ALLOCATOR_STATE_OFFSET + ALLOCATOR_POOL_BYTES};
}

/**
 * Parse one slab node.
 *
 * `size` is the field the allocator compares its cursor against, `base + size * 0x200`, so
 * it is a length in 0x200-byte units, not a chunk count. `free` reads the bitmap the same
 * way the allocator does, one bit per chunk index.
 */
export function describeSlabNode(bytes, address, stride) {
    if (!bytes || bytes.length < SLAB_NODE_BYTES) {
        return {ok: false, reason: "short-node-read"};
    }

    const next = readU64(bytes, 0x00);
    const used = bytes[0x10] | (bytes[0x11] << 8);
    const charClass = bytes[0x12];
    const base = readU64(bytes, 0x18);
    const size = readU64(bytes, 0x20);
    const cursor = readU64(bytes, 0x28);
    const bitmap = [readU64Big(bytes, 0x30), readU64Big(bytes, 0x38),
        readU64Big(bytes, 0x40), readU64Big(bytes, 0x48)];
    const slabBytes = size * SIZE_UNIT_BYTES;

    if (base < 0x100000000 || slabBytes <= 0 || slabBytes > 0x4000000) {
        return {ok: false, reason: "node-not-shaped", base, size};
    }

    if (cursor < base || cursor > base + slabBytes) {
        return {ok: false, reason: "cursor-outside-slab", base, size, cursor};
    }

    const chunks = Number.isSafeInteger(stride) && stride > 0 ? Math.floor(slabBytes / stride) : 0;
    const free = [];

    for (let index = 0; index < chunks; index++) {
        const word = bitmap[index >> 6] ?? 0n;
        const taken = ((word >> BigInt(index & 63)) & 1n) === 1n;

        if (!taken) {
            free.push(index);
        }
    }

    return {ok: true, address, next, used, class: charClass,
        base, size, cursor, slabBytes, chunks, free};
}

/**
 * Walk one class list and find the slab whose block holds `chunkAddress`.
 *
 * Every node address is bounded to the pool before it is read, so a wrong list head or a
 * corrupt link costs a refusal with the offending address in it, never a blind read.
 */
export async function findChunkSlab({read, head, chunkAddress, charClass, stride, pool, maxNodes = 64}) {
    if (!pool || !Number.isSafeInteger(pool.start) || !Number.isSafeInteger(pool.end)) {
        return {ok: false, reason: "pool-bounds-required"};
    }

    const visited = new Set();
    const slabs = [];
    let node = head;
    let reason = "not-found";

    for (let step = 0; step < maxNodes; step++) {
        if (node === 0) {
            reason = "end-of-list";
            break;
        }

        if (node < pool.start || node >= pool.end) {
            reason = step === 0 ? "head-outside-pool" : "link-outside-pool";
            break;
        }

        if (visited.has(node)) {
            reason = "cycle";
            break;
        }

        visited.add(node);

        const bytes = await read(node, SLAB_NODE_BYTES);
        const slab = describeSlabNode(bytes, node, stride);

        if (!slab.ok) {
            reason = slab.reason;
            break;
        }

        if (slab.class !== charClass) {
            reason = "class-mismatch";
            break;
        }

        slabs.push(slab);

        const offset = chunkAddress - slab.base;

        if (offset >= 0 && offset < slab.slabBytes && offset % stride === 0) {
            return {ok: true, slabs, match: slab, index: offset / stride};
        }

        node = slab.next;
    }

    return {ok: false, reason, slabs, refused: node};
}

/**
 * Resolve the allocator state from `rootVptr`, then prove it on the watched chunk.
 *
 * The bracket comes first and reads nothing: the module base this vtable implies must place
 * the watched chunk inside the 6 MiB class pool, because the chunk was carved from that
 * pool. A wrong vtable constant, a rootVptr from another module, or a stale snapshot fails
 * here with the bounds in the result, before any byte is touched.
 *
 * The state global may hold the state or point at it; both shapes are tried, and the second
 * one is only followed inside the pool. The resolution is accepted when the class list
 * reaches the slab that holds the watched chunk — a wrong address somewhere in the chain
 * refuses instead of returning plausible numbers.
 */
export async function resolveState({read, rootVptr, chunkAddress, charClass, stride}) {
    const base = moduleBaseFromRootVptr(rootVptr);

    if (!base.ok) {
        return base;
    }

    const pool = allocatorPoolBounds(base.moduleBase);

    if (chunkAddress < pool.start || chunkAddress >= pool.end) {
        return {ok: false, reason: "chunk-outside-pool-bracket", moduleBase: base.moduleBase,
            poolStart: pool.start, poolEnd: pool.end};
    }

    const attempts = [];

    for (const hypothesis of ["embedded", "pointer"]) {
        let stateAddress = pool.start;

        if (hypothesis === "pointer") {
            const pointerBytes = await read(stateAddress, 8);
            const pointer = readU64(pointerBytes, 0);

            if (pointer < pool.start || pointer + classListOffset(charClass) + 8 > pool.end) {
                attempts.push({hypothesis, reason: "pointer-outside-pool"});
                continue;
            }

            stateAddress = pointer;
        }

        const headBytes = await read(stateAddress + classListOffset(charClass), 8);
        const head = readU64(headBytes, 0);
        const walk = await findChunkSlab({read, head, chunkAddress, charClass, stride, pool});

        attempts.push({hypothesis, reason: walk.reason});

        if (walk.ok) {
            return {ok: true, moduleBase: base.moduleBase, stateAddress, hypothesis,
                poolStart: pool.start, poolEnd: pool.end, head,
                slabs: walk.slabs, match: walk.match, index: walk.index};
        }
    }

    return {ok: false, reason: "state-not-proven", moduleBase: base.moduleBase,
        poolStart: pool.start, poolEnd: pool.end, attempts};
}

function readU64(bytes, offset) {
    let value = 0;

    for (let index = 7; index >= 0; index--) {
        value = value * 256 + bytes[offset + index];
    }

    return value;
}

/* The free bitmap uses the top bit of its last word, so it is read without rounding. */
function readU64Big(bytes, offset) {
    let value = 0n;

    for (let index = 7; index >= 0; index--) {
        value = (value << 8n) | BigInt(bytes[offset + index]);
    }

    return value;
}
