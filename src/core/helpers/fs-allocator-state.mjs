// Pure parser for the FS class-allocator state.
//
// The state lives in a 0xa40-byte header at the head of the pool it manages
// (report T74, FUN_00208570): page count at +0x00, per-page tables at +0x08
// and +0x10, buddy bins at +0x58, the free-page bitmap at +0x858, and the 57
// class-list heads at +0x878 + class * 8.
//
// This module owns no read primitive. Every function takes a `read(address,
// length)` callback, so the caller can use the retained endpoint, a mapped
// page, or a test fixture. The native chain and the mapping oracle stay out of
// it on purpose: the loader uses the same parser on a page mapped with
// svcMapProcessMemory, and the host test uses a byte fixture.
//
// MIT. `fs-allocator.mjs` owns the slab-node layout and the module anchor.

import {
    SLAB_NODE_BYTES, classListOffset, describeSlabNode
} from "./fs-allocator.mjs";

export const ALLOCATOR_STATE_BYTES = 0xa40;
export const STATE_PAGE_TABLE_BYTES = 0x3000;
export const STATE_CLASS_TABLE_BYTES = 0x5c0;
export const STATE_BLOCK_BYTES = 0x4000;
export const MAX_SLAB_NODES = 16;

const STATE_PAGE_TABLE_OFFSET = 0x08;
const STATE_CLASS_TABLE_OFFSET = 0x10;
const STATE_BINS_OFFSET = 0x58;
const STATE_BINS = 16;
const STATE_BITMAP_OFFSET = 0x858;
const STATE_BITMAP_WORDS = 4;
const STATE_CLASSES = 57;
const MAX_STATE_PAGES = 0x40000;
const MIN_CANONICAL = 0x100000000;
const MAX_CANONICAL = 0x8000000000;

export const CLASS_LISTS = [
    {id: 42, stride: 0x330},
    {id: 51, stride: 0x600}
];

/**
 * Parse the 0xa40-byte allocator header. Pure: no read, no validation beyond
 * the byte length. `isPlausibleState` is the shape check.
 */
export function parseAllocatorState(bytes) {
    if (!bytes || bytes.length < ALLOCATOR_STATE_BYTES) {
        return {ok: false, reason: "short-state-read"};
    }

    const bins = [];
    const bitmap = [];
    const heads = [];

    for (let order = 0; order < STATE_BINS; order++) {
        bins.push(readU64(bytes, STATE_BINS_OFFSET + order * 8));
    }

    for (let index = 0; index < STATE_BITMAP_WORDS; index++) {
        bitmap.push(readU64(bytes, STATE_BITMAP_OFFSET + index * 8));
    }

    for (let charClass = 0; charClass < STATE_CLASSES; charClass++) {
        heads.push(readU64(bytes, classListOffset(charClass)));
    }

    return {
        ok: true,
        nbPages: readU64(bytes, 0x00),
        pageTable: readU64(bytes, STATE_PAGE_TABLE_OFFSET),
        classTable: readU64(bytes, STATE_CLASS_TABLE_OFFSET),
        bins,
        bitmap,
        heads
    };
}

/** The shape check: a page count and canonical table pointers. */
export function isPlausibleState(state) {
    return !!state && state.ok === true &&
        state.nbPages > 0n && state.nbPages <= BigInt(MAX_STATE_PAGES) &&
        (state.pageTable === 0n || isCanonicalPointer(state.pageTable)) &&
        (state.classTable === 0n || isCanonicalPointer(state.classTable));
}

/**
 * Walk one class list from a head, reading each slab node through `read`.
 *
 * Returns `{nodes, refused}`. A list longer than `maxNodes` reports
 * `refused: "max-nodes"` instead of pretending completeness. Every node and
 * every link is bounded to `pool` before the next read.
 */
export async function walkSlabList({read, head, charClass, stride, pool,
    maxNodes = MAX_SLAB_NODES}) {
    const nodes = [];
    const visited = new Set();
    let node = Number(head);
    let refused = null;

    if (head === 0n) {
        return {nodes, refused: null, head};
    }

    if (!isPoolNode(node, pool)) {
        return {nodes, refused: "head-outside-pool", head};
    }

    for (let step = 0; step < maxNodes; step++) {
        if (node === 0) {
            break;
        }

        if (!isPoolNode(node, pool)) {
            refused = "node-outside-pool";
            break;
        }

        if (visited.has(node)) {
            refused = "cycle";
            break;
        }

        visited.add(node);

        const bytes = await read(node, SLAB_NODE_BYTES);
        const slab = describeSlabNode(bytes, node, stride);

        if (!slab.ok) {
            refused = slab.reason;
            break;
        }

        if (slab.class !== charClass) {
            refused = "class-mismatch";
            break;
        }

        const next = Number(slab.next);
        nodes.push({
            address: node,
            next,
            used: slab.used,
            base: slab.base,
            size: slab.slabBytes,
            cursor: slab.cursor,
            chunks: slab.chunks,
            free: slab.free
        });

        if (next !== 0 && !isPoolNode(next, pool)) {
            refused = "link-outside-pool";
            break;
        }

        node = next;
    }

    if (refused === null && node !== 0) {
        refused = "max-nodes";
    }

    return {nodes, refused, head};
}

/**
 * Read the per-page class and slab tables a parsed state points at, and reduce
 * them to the free-page runs and the class histogram the solver reasons about.
 *
 * The tables must lie in the first 0x4000 block after the pool start: that is
 * the block a mapped page or a proven cache block covers, and reading outside
 * it is how the 2026-12-07 runs died.
 */
export async function readPageMap({read, state, expectedPages, pool}) {
    if (!state?.ok) {
        return {readable: false, refused: "state-not-parsed"};
    }

    if (!isPlausibleState(state)) {
        return {readable: false, refused: "state-implausible"};
    }

    const pages = Math.min(Number(state.nbPages), expectedPages);

    if (!Number.isSafeInteger(pages) || pages <= 0) {
        return {readable: false, refused: "page-count-implausible"};
    }

    const pageTableAddress = Number(state.pageTable);
    const classTableAddress = Number(state.classTable);

    if (!isWithinStateBlock(pageTableAddress, STATE_PAGE_TABLE_BYTES, pool) ||
        !isWithinStateBlock(classTableAddress, STATE_CLASS_TABLE_BYTES, pool)) {
        return {readable: false, refused: "tables-outside-committed-block"};
    }

    const classBytes = await read(classTableAddress,
                                  Math.min(pages, STATE_CLASS_TABLE_BYTES));
    const pageBytes = await read(pageTableAddress,
                                 Math.min(pages * 8, STATE_PAGE_TABLE_BYTES));
    const histogram = {};
    const zeroRuns = [];
    let runStart = -1;
    let freePages = 0;

    for (let page = 0; page < classBytes.length; page++) {
        const charClass = classBytes[page];

        histogram[charClass] = (histogram[charClass] || 0) + 1;

        if (charClass === 0) {
            freePages++;

            if (runStart < 0) {
                runStart = page;
            }
        } else if (runStart >= 0) {
            zeroRuns.push({startPage: runStart, pages: page - runStart});
            runStart = -1;
        }
    }

    if (runStart >= 0) {
        zeroRuns.push({startPage: runStart, pages: classBytes.length - runStart});
    }

    let slabPages = 0;

    for (let page = 0; page < Math.floor(pageBytes.length / 8); page++) {
        let empty = true;

        for (let index = 0; index < 8; index++) {
            if (pageBytes[page * 8 + index] !== 0) {
                empty = false;
                break;
            }
        }

        if (!empty) {
            slabPages++;
        }
    }

    return {readable: true, pages: classBytes.length, freePages, zeroRuns,
        histogram, slabPages};
}

export function isPoolNode(address, pool) {
    return Number.isSafeInteger(address) &&
        address >= pool.start && address + SLAB_NODE_BYTES <= pool.end &&
        address >= MIN_CANONICAL && address < MAX_CANONICAL;
}

export function isWithinStateBlock(address, length, pool) {
    return Number.isSafeInteger(address) && Number.isSafeInteger(length) &&
        address >= pool.start &&
        address + length <= pool.start + STATE_BLOCK_BYTES;
}

/** A hex string for logs; BigInt and Number both accepted. */
export function hexValue(value) {
    return "0x" + BigInt(value).toString(16);
}

function isCanonicalPointer(value) {
    const numeric = typeof value === "bigint" ? Number(value) : value;

    return Number.isSafeInteger(numeric) && numeric >= MIN_CANONICAL &&
        numeric < MAX_CANONICAL;
}

function readU64(bytes, offset) {
    let value = 0n;

    for (let index = 7; index >= 0; index--) {
        value = (value << 8n) | BigInt(bytes[offset + index]);
    }

    return value;
}
