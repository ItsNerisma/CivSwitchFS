/*
 * Read-only decoding of one fsp-srv class-51 slab, for follow-up payloads.
 *
 * The payload can read FS-server memory through the retained cache endpoint
 * (helpers/fs-memory.mjs). This module turns one address the payload already knows, the
 * retained 0x5A0 cache array, into allocator facts the wave model keeps guessing: the
 * array's chunk index inside its slab, which chunks of that slab are live cache arrays,
 * which ones the free list has released, and in what order.
 *
 * Three facts from the decrypted 23.0.1 module and from console reads make the decode
 * exact, and none of them needs the allocator state or the module base:
 *
 *   - The slab node is a separate heap object. The block it describes is pure chunks:
 *     eight 0x600 chunks fill the three pages exactly, and the console confirms chunk 0
 *     sits at the block base (arrays observed at base + 5 * 0x600 and base + 7 * 0x600).
 *   - The block base is page-aligned, so the low twelve bits of a chunk address name its
 *     index: `j * 0x600 mod 0x1000` takes eight distinct values. No header, no scan.
 *   - A free chunk is a node in a LIFO free list threaded through its first word. The
 *     2026-12-07 read shows the chain `1 -> 6 -> 7 -> 5 -> 4 -> 3 -> 2 -> null` inside one
 *     slab, and the four middle nodes still carry the `0x4000` length word of the cache
 *     descriptor they held before they were freed. That fingerprint is how a freed array
 *     is told apart from a chunk that never held one.
 *
 * Everything here is pure: the caller supplies a `read(address, length)` function. That
 * keeps the decoding testable in Node and keeps the payload's read policy in the payload,
 * where the mapping bounds are known.
 */

import {SLAB_NODE_BYTES, describeSlabNode} from "./fs-allocator.mjs";

export const PAGE_BYTES = 0x1000;
export const CACHE_BLOCK_BYTES = 0x4000;
export const DESCRIPTOR_BYTES = 0x30;
export const ARRAY_CHUNK_BYTES = 0x600;
export const ARRAY_SLAB_PAGES = 3;
export const ARRAY_SLAB_BYTES = ARRAY_SLAB_PAGES * PAGE_BYTES;
export const ARRAY_SLAB_CHUNKS = ARRAY_SLAB_BYTES / ARRAY_CHUNK_BYTES;

/* Bytes of each chunk the log keeps verbatim, so an odd reading can be re-read later. */
const RAW_BYTES = 0x20;

/* Lowest address the FS server maps; below it a "pointer" is arithmetic, not memory. */
const MIN_CANONICAL_ADDRESS = 0x100000000;

/**
 * Which chunk of its slab an address is, from the address alone.
 *
 * The slab base is page-aligned and chunks are `stride` apart, so the page offset of the
 * address is `index * stride mod 0x1000`. For the class-51 geometry (0x600 stride over
 * three pages) those eight values are distinct. Returns a refusal instead of a guess when
 * the geometry cannot produce the address.
 */
export function chunkIndexFromAddress(address, {stride = ARRAY_CHUNK_BYTES,
    slabBytes = ARRAY_SLAB_BYTES} = {}) {
    if (!Number.isSafeInteger(address) || address < MIN_CANONICAL_ADDRESS) {
        return {ok: false, reason: "address-not-canonical"};
    }

    if (!Number.isSafeInteger(stride) || stride <= 0 || stride % 8 !== 0) {
        return {ok: false, reason: "invalid-stride"};
    }

    if (!Number.isSafeInteger(slabBytes) || slabBytes <= 0 || slabBytes % PAGE_BYTES !== 0) {
        return {ok: false, reason: "invalid-slab-size"};
    }

    const chunks = Math.floor(slabBytes / stride);
    const pageOffset = address % PAGE_BYTES;

    for (let index = 0; index < chunks; index++) {
        if ((index * stride) % PAGE_BYTES === pageOffset) {
            return {ok: true, index, chunks, slabBytes, stride,
                slabBase: address - index * stride, pageOffset};
        }
    }

    return {ok: false, reason: "address-not-on-a-chunk", pageOffset};
}

/**
 * Classify one chunk from the first 0x30 bytes it holds.
 *
 * Four shapes have been observed or are forced by the allocator:
 *
 *   live-array    a cache descriptor with a canonical block pointer: the array is open
 *   linked-array  a free-list node whose `+0x08` still reads 0x4000: this chunk was a
 *                 cache descriptor and was released
 *   free-node     a free-list node with no array fingerprint: linked, never held one here
 *   free          an all-zero chunk
 *
 * `next` is the free-list link. For a live array the first word is a file offset instead,
 * which is why the link test requires a canonical address or zero.
 */
export function describeArrayEntry(bytes, offset = 0) {
    if (!bytes || offset < 0 || offset + DESCRIPTOR_BYTES > bytes.length) {
        return {kind: "unreadable", next: null, length: null, pointer: null, raw: null};
    }

    const next = readU64(bytes, offset);
    const length = readU64(bytes, offset + 0x08);
    const state = bytes[offset + 0x10];
    const valid = bytes[offset + 0x11];
    const blockId = readU64(bytes, offset + 0x18);
    const pointer = readU64(bytes, offset + 0x20);
    const blockLength = readU64(bytes, offset + 0x28);
    const raw = hexBytes(bytes, offset, RAW_BYTES);
    const fields = {next, length, state, valid, blockId, pointer, blockLength, raw};
    const linked = next === 0 || next >= MIN_CANONICAL_ADDRESS;
    const isLiveBlock = pointer >= MIN_CANONICAL_ADDRESS &&
        blockLength === CACHE_BLOCK_BYTES &&
        length === CACHE_BLOCK_BYTES;
    const isBlank = next === 0 && length === 0 && pointer === 0;

    if (isBlank) {
        return {kind: "free", ...fields};
    }

    if (isLiveBlock) {
        return {kind: "live-array", ...fields};
    }

    /*
     * A block pointer outside the FS range is debris from another user of the chunk: the
     * 2026-12-07 read found two free chunks holding copy filler at that offset. It is still
     * on the free list, which the link at +0x00 says, so the chain keeps it; only the array
     * fingerprint rules it out.
     */
    if (pointer !== 0 && (pointer < MIN_CANONICAL_ADDRESS || length !== CACHE_BLOCK_BYTES)) {
        return {kind: "other", ...fields};
    }

    /*
     * A 0x4000 length means a cache descriptor lives here. Two shapes wear it:
     *
     *   - the chunk is still on the free list, so +0x00 holds a link to another chunk and the
     *     descriptor is stale (a storage was read and then closed);
     *   - +0x00 is an offset, not a link, so this is a live descriptor: the payload's read
     *     wrote it and the storage still owns the chunk.
     *
     * The console showed both on 2026-12-07: the read after an open turned a blank chunk into
     * a descriptor, and reading +0x00 as a link then poisoned the free chain.
     */
    if (length === CACHE_BLOCK_BYTES) {
        if (linked) {
            return {kind: "linked-array", ...fields};
        }

        return {kind: "read-array", ...fields};
    }

    if (linked) {
        return {kind: "free-node", ...fields};
    }

    return {kind: "other", ...fields};
}

/**
 * Classify every chunk of the slab that holds `chunkAddress`.
 *
 * The read covers the slab only: eight 0x600 chunks over three pages, a window the
 * allocator proves mapped because the array lives in it. Nothing outside it is touched,
 * so a wrong chunk index costs a decode failure, never a dead process.
 *
 * `live` is the contiguous run of open cache arrays around the requested chunk. `chain` is
 * the free list rebuilt from the chunk links, which is what a before/after comparison
 * reads: an open pops from its head, a close pushes onto it.
 */
export async function describeSlab({read, chunkAddress, stride = ARRAY_CHUNK_BYTES,
    slabBytes = ARRAY_SLAB_BYTES}) {
    const position = chunkIndexFromAddress(chunkAddress, {stride, slabBytes});

    if (!position.ok) {
        return position;
    }

    const bytes = await read(position.slabBase, slabBytes);

    if (!bytes || bytes.length < slabBytes) {
        return {ok: false, reason: "short-slab-read", slabBase: position.slabBase,
            readBytes: bytes ? bytes.length : 0};
    }

    const chunks = [];

    for (let index = 0; index < position.chunks; index++) {
        chunks.push({index, address: position.slabBase + index * stride,
            ...describeArrayEntry(bytes, index * stride)});
    }

    const fingerprints = chunks.filter(chunk => chunk.kind === "live-array" ||
        chunk.kind === "linked-array").length;

    return {ok: true, slabBase: position.slabBase, index: position.index,
        stride, slabBytes, chunks, fingerprints,
        live: contiguousRun(chunks, "live-array", position.index),
        chain: freeChain(chunks, position.slabBase, stride)};
}

/** The compact line a run log needs, one per slab chunk. */
export function formatSlabChunk(chunk, marker) {
    const prefix = "ORACLE chunk " + chunk.index + " @" + hexValue(chunk.address) +
        (marker ? " <- array" : "") + ": " + chunk.kind;

    if (chunk.kind === "live-array") {
        return prefix + " offset=" + hexValue(chunk.next) + " length=" + hexValue(chunk.length) +
            " flags=" + chunk.state + "/" + chunk.valid;
    }

    if (chunk.raw) {
        return prefix + " next=" + hexValue(chunk.next) + " raw=" + chunk.raw;
    }

    return prefix;
}

/** The one-line verdict of `describeSlab`. */
export function formatSlabSummary(slab, label) {
    return "ORACLE " + label + " slab=" + hexValue(slab.slabBase) + " k=" + slab.index +
        " live=" + slab.live.length + "/" + slab.chunks.length +
        " fingerprints=" + slab.fingerprints +
        " free-list=" + slab.chain.join(">") +
        " (stride=" + hexValue(slab.stride) + ")";
}

/**
 * Follow the per-slab free chain, refusing to leave the interval already proven readable.
 *
 * Every free chunk carries the address of the next free chunk at +0x00. Following it is only
 * safe while the target stays inside a window this probe has read: outside it, an unmapped
 * page kills the FS process with no error to catch. So the walk reports the hop that leaves
 * the window instead of taking it, and the caller learns whether the chain is slab-local
 * without ever reading a guessed address.
 */
export async function walkFreeChain({read, head, start, end, maxHops = 32}) {
    const hops = [];
    const visited = new Set();
    let node = head;

    for (let step = 0; step < maxHops; step++) {
        if (node === 0) {
            return {ok: true, hops, ended: "null", leftInterval: false};
        }

        if (node < start || node + DESCRIPTOR_BYTES > end) {
            return {ok: true, hops, ended: "left-interval", leftInterval: true, refused: node};
        }

        if (visited.has(node)) {
            return {ok: true, hops, ended: "cycle", leftInterval: false, refused: node};
        }

        visited.add(node);

        const index = chunkIndexFromAddress(node);

        if (!index.ok) {
            return {ok: true, hops, ended: "off-ladder", leftInterval: false, refused: node};
        }

        const bytes = await read(node, DESCRIPTOR_BYTES);

        if (!bytes || bytes.length < DESCRIPTOR_BYTES) {
            return {ok: false, reason: "short-read", hops};
        }

        const next = readU64(bytes, 0x00);

        hops.push({address: node, index: index.index, next});
        node = next;
    }

    return {ok: true, hops, ended: "budget", leftInterval: false};
}

/**
 * Look for the slab node that describes `slabBase`, inside a window around the slab.
 *
 * The node is a separate heap object, so the only way to find it without the allocator state
 * is to read a neighbourhood and match the shape: class byte, block base, size, cursor. The
 * window is the caller's risk: each page read is an address this probe has not proven, and a
 * miss costs nothing while an unmapped page costs the server.
 */
export async function findSlabNode({read, windowStart, windowEnd, slabBase, charClass, stride,
    pageBytes = PAGE_BYTES}) {
    for (let cursor = windowStart; cursor + pageBytes <= windowEnd; cursor += pageBytes) {
        const bytes = await read(cursor, pageBytes);

        if (!bytes || bytes.length < pageBytes) {
            continue;
        }

        for (let offset = 0; offset + SLAB_NODE_BYTES <= pageBytes; offset += 8) {
            if (bytes[offset + 0x12] !== charClass) {
                continue;
            }

            if (readU64(bytes, offset + 0x18) !== slabBase) {
                continue;
            }

            const node = describeSlabNode(bytes.slice(offset, offset + SLAB_NODE_BYTES),
                                          cursor + offset, stride);

            if (node.ok && node.class === charClass) {
                return {ok: true, node, address: cursor + offset, page: cursor,
                    pagesScanned: (cursor - windowStart) / pageBytes + 1};
            }
        }
    }

    return {ok: false, reason: "not-in-window", pagesScanned: (windowEnd - windowStart) / pageBytes};
}

/**
 * Harvest every well-formed slab node in a window, whatever its class.
 *
 * A class list is only reachable from the allocator state, and the state is out of reach. A
 * node, though, carries `next` and `prev` for its own class, so one node inside the window
 * unlocks the whole list of its class: harvesting any class is what makes a single read
 * useful for the path classes (42) and not only for the array class (51).
 *
 * Validation is what keeps this from inventing nodes: class in 1..57, page-aligned block
 * base, whole pages of length, cursor inside the block, and a used count the bitmap can
 * explain. A random 0x50-byte stretch of heap almost never passes all of it.
 */
export async function harvestSlabNodes({read, windowStart, windowEnd, pageBytes = PAGE_BYTES,
    maxNodes = 8, strideByClass = {}}) {
    const nodes = [];
    const seen = new Set();
    let pages = 0;

    for (let cursor = windowStart; cursor + pageBytes <= windowEnd; cursor += pageBytes) {
        const bytes = await read(cursor, pageBytes);

        pages++;

        if (!bytes || bytes.length < pageBytes) {
            continue;
        }

        for (let offset = 0; offset + SLAB_NODE_BYTES <= pageBytes; offset += 8) {
            const charClass = bytes[offset + 0x12];

            if (charClass < 1 || charClass > 57) {
                continue;
            }

            const address = cursor + offset;

            if (seen.has(address)) {
                continue;
            }

            const stride = strideByClass[charClass] ?? 0;
            const node = describeSlabNode(bytes.slice(offset, offset + SLAB_NODE_BYTES),
                                          address, stride);

            if (!node.ok || node.base % pageBytes !== 0 || node.slabBytes % pageBytes !== 0) {
                continue;
            }

            seen.add(address);
            nodes.push(node);

            if (nodes.length >= maxNodes) {
                return {ok: true, nodes, pages, truncated: true};
            }
        }
    }

    return {ok: true, nodes, pages, truncated: false};
}

/**
 * What one operation changed between two reads of the same slab.
 *
 * The comparison is per chunk, not per counter: the point of reading FS memory is to see
 * *which* chunks moved, not only how many. A null result means the two reads are not the
 * same slab, so nothing can be compared.
 */
export function diffSlabs(before, after) {
    if (!before?.ok || !after?.ok || before.slabBase !== after.slabBase ||
        before.chunks.length !== after.chunks.length) {
        return null;
    }

    const changes = [];

    for (let index = 0; index < before.chunks.length; index++) {
        const from = before.chunks[index].kind;
        const to = after.chunks[index].kind;

        if (from !== to) {
            changes.push({index, from, to});
        }
    }

    return {changes,
        live: after.live.length - before.live.length,
        fingerprints: after.fingerprints - before.fingerprints,
        chain: {before: before.chain, after: after.chain}};
}

/** One line per observed operation, short enough to sit in a bench log. */
export function formatSlabDelta(diff, label) {
    if (!diff) {
        return "ORACLE " + label + ": the two reads are not the same slab.";
    }

    const moved = diff.changes.map(change =>
        change.index + " " + change.from + "->" + change.to).join(", ");
    const chain = diff.chain.before.join(">") + " => " + diff.chain.after.join(">");
    const parts = ["ORACLE " + label + ":", "live " + signed(diff.live),
        "fingerprints " + signed(diff.fingerprints), "free-list " + chain];

    if (diff.changes.length) {
        parts.push("chunks " + moved);
    } else {
        parts.push("no chunk changed");
    }

    return parts.join(" · ");
}

/*
 * The contiguous run of one kind around `index`. A run of live arrays is how many arrays
 * of the same open sit next to each other; a run of freed ones is the same count after a
 * close. Either way the run is bounded by the slab, never by what the caller hopes to see.
 */
function contiguousRun(chunks, kind, index) {
    if (chunks[index]?.kind !== kind) {
        return {start: index, length: 0};
    }

    let start = index;

    while (start > 0 && chunks[start - 1].kind === kind) {
        start--;
    }

    let end = index;

    while (end + 1 < chunks.length && chunks[end + 1].kind === kind) {
        end++;
    }

    return {start, length: end - start + 1};
}

/*
 * Rebuild the free list from the chunk links. A node is one whose `next` lands on another
 * chunk of this slab, or is null for the tail. The head is the node no other node points
 * to; a slab with no head, a cycle, or a link outside the slab reports the walk it managed
 * instead of a chain, which is exactly the case a bad chunk index would produce.
 */
function freeChain(chunks, slabBase, stride) {
    const links = new Map();
    const targeted = new Set();

    for (const chunk of chunks) {
        if (chunk.kind === "free" || chunk.kind === "live-array" ||
            chunk.kind === "read-array") {
            continue;
        }

        if (chunk.next === 0 || chunk.next === null) {
            links.set(chunk.index, null);
            continue;
        }

        const offset = chunk.next - slabBase;

        if (offset < 0 || offset % stride !== 0) {
            continue;
        }

        const target = offset / stride;

        if (target >= 0 && target < chunks.length) {
            links.set(chunk.index, target);
            targeted.add(target);
        }
    }

    let head = null;

    for (const index of links.keys()) {
        if (!targeted.has(index)) {
            head = index;
            break;
        }
    }

    if (head === null) {
        return [];
    }

    const walk = [];
    const seen = new Set();
    let cursor = head;

    while (cursor !== null && cursor !== undefined && !seen.has(cursor)) {
        seen.add(cursor);
        walk.push(cursor);
        cursor = links.get(cursor) ?? null;
    }

    return walk;
}

function signed(value) {
    return (value >= 0 ? "+" : "") + value;
}

function readU64(bytes, offset) {
    let value = 0;

    for (let index = 7; index >= 0; index--) {
        value = value * 256 + bytes[offset + index];
    }

    return value;
}

function hexBytes(bytes, offset, length) {
    let text = "";

    for (let index = 0; index < length; index++) {
        text += (bytes[offset + index] & 0xFF).toString(16).padStart(2, "0");
    }

    return text;
}

function hexValue(value) {
    if (!Number.isSafeInteger(value) || value < 0) {
        return "0x?";
    }

    return "0x" + value.toString(16);
}
