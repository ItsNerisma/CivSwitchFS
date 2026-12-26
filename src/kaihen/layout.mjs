// kaiHEN port — FS-process layout: SDK base, domain table walk, Loader root
// entry, server-session pool, waiter array, and the native thread ring.
//
// civ7-fs-kaihen derives this from a heap capture; CivSwitchFS's discovery
// already verified the same manager/table/rootVptr live, so this port
// re-derives the remaining anchors from that layout with live checks.
//
// The domain table is checked first: a single stable, live candidate is found
// in milliseconds instead of scanning the 0x4D8000 capture window in ~310
// chunk reads (about 10 s at 33 ms each). The full capture scan remains the
// fallback when the table result is unclear.

import {check, hex, readU64LE, readU32LE} from "./state.mjs";
import {readFs, fsPointer} from "./endpoint.mjs";

const WINDOW_START = 0x100000000;
const WINDOW_END = 0x8000000000;
const CAPTURE_WINDOW_BYTES = 0x4D8000;

// Domain manager and table entries, as the promoted snapshot named them.
const DOMAIN_MANAGER_BYTES = 0x20;
const DOMAIN_MANAGER_CAPACITY_OFFSET = 0x10;
const DOMAIN_MANAGER_TABLE_OFFSET = 0x18;
const DOMAIN_MANAGER_SELF_OFFSET = 0x18;
const DOMAIN_CAPACITY = 0x4000;
const DOMAIN_ENTRY_BYTES = 0x30;
const DOMAIN_ENTRY_OWNER_OFFSET = 0x18;
const DOMAIN_ENTRY_OBJECT_OFFSET = 0x20;
const DOMAIN_ENTRY_METADATA_OFFSET = 0x28;
const DOMAIN_WRAPPER_BYTES = 0x20;
const DOMAIN_WRAPPER_VTABLE_A = 0x28e0;
const DOMAIN_WRAPPER_VTABLE_B = 0x2938;

// The SDK page sits at a fixed offset from the retained-capture base — the
// same anchor the reference uses (layout.cjs: sdk = range.address + 0x500000;
// CivSwitchFS config enforces captureEnd = target - 0x28000, i.e. the capture
// is the reference's 0x4D8000 retained window ending one 0x28000 bucket before
// the SDK page). The rootVptr + 0xf38be0 distance is NOT stable: it shifts by
// 0x4000 between boots (observed live on boot 11: seed landed one page below
// the true SDK page, inside the unmapped bucket gap — the read faulted the FS
// server and wedged the eval in runs 3 and 4). Only the capture anchor holds.
const SDK_FROM_CAPTURE_START = 0x500000;
const SDK_PAGE_BYTES = 0x1000;
const SDK_RING_HEADER_OFFSET = 0x830;
const SDK_RING_HEADER_BYTES = 0x20;
const SDK_RING_SELF_OFFSET = 0x668;
const SDK_THREAD_POINTER_MIN = 2 ** 32;
const SDK_THREAD_POINTER_MAX = 2 ** 39;
const SDK_CORE_COUNT_MAX = 128;

// FS native pool: the 10 MiB SDK heap is the bottom of the 32 MiB pool, then
// the 8 MiB arena, then the 14 MiB arena. The live SDK page sits 0x9EE000 above
// the pool base and 0x12000 below the 8 MiB base. The 8 MiB descriptor reads
// zero in this process, so this geometry is derived from the verified page and
// capture window, not read from a global.
const SDK_HEAP_BELOW_SDK = 0x9EE000;
const SDK_HEAP_ABOVE_SDK = 0x12000;
const SDK_HEAP_ALIGNMENT = 0x200000;
const CAPTURE_FLOOR_BELOW_START = 0xEE000;
const POOL_BASE_BELOW_CAPTURE_FLOOR = 0x400000;
const SDK_ABOVE_CAPTURE_FLOOR = 0x5EE000;

// The rest of the map, all of it relative to anchors that were just checked.
const HOLDER_FROM_ROOT_VPTR = 0x7d78;
const SLOTS_FROM_MANAGER = 0xd48;
const WAITERS_FROM_MANAGER = 0x410;
const WAITER_STRIDE = 0x110;
const WAITER_COUNT = 7;

// Loader root signature: the metadata word that tags a filesystem-root session
// entry, and the vtable its object carries when that object sits inside the
// window. The metadata value is only a pre-filter; the owner check below is
// what decides.
const LOADER_ROOT_METADATA = 0x5880;
const LOADER_ROOT_VTABLE = 0x1ea0;

// One window chunk, and one page of the table. The manager counts 0x4000
// entries, but the live allocation is not that large: the reference faulted the
// FS server by reading deeper than this. Every walk stays inside this page.
const WINDOW_CHUNK = 0x4000;
const TABLE_SCAN_BYTES = 0x4000;

// Thread ring, as the SDK page describes it: a sentinel at +0x830 whose next
// pointer starts the list, and 0x1c0-byte nodes.
const RING_NODE_BYTES = 0x1c0;
const RING_MAX_NODES = 128;

// ----- Layout -----

export async function deriveLayout(context) {
    const base = context.state.domainLayout;

    check(base && Number.isSafeInteger(base.table) && Number.isSafeInteger(base.manager) &&
        Number.isSafeInteger(base.rootVptr) && Number.isSafeInteger(base.object) &&
        Number.isSafeInteger(base.entry) && Number.isSafeInteger(base.domain) &&
        Number.isSafeInteger(base.captureStart) && Number.isSafeInteger(base.captureEnd),
          "domain layout snapshot is incomplete");

    const layout = {
        manager: base.manager, table: base.table, count: DOMAIN_CAPACITY,
        rootVptr: base.rootVptr,
        captureStart: base.captureStart, captureEnd: base.captureEnd,
        sdk: base.captureStart + SDK_FROM_CAPTURE_START,
        holderVptr: base.rootVptr - HOLDER_FROM_ROOT_VPTR,
        slots: base.manager + SLOTS_FROM_MANAGER,
        waiters: Array.from({length: WAITER_COUNT},
                            (_, index) => base.manager + WAITERS_FROM_MANAGER + index * WAITER_STRIDE)
    };

    check(layout.captureStart >= WINDOW_START &&
        layout.captureStart % 8 === 0 &&
        layout.captureEnd - layout.captureStart === CAPTURE_WINDOW_BYTES &&
        layout.captureEnd <= WINDOW_END && layout.table % 8 === 0 &&
        isCaptureRange(layout, layout.manager, DOMAIN_MANAGER_BYTES) &&
        isCaptureRange(layout, base.entry, DOMAIN_ENTRY_BYTES) &&
        isCaptureRange(layout, base.domain, DOMAIN_WRAPPER_BYTES) &&
        isCaptureRange(layout, layout.table, TABLE_SCAN_BYTES),
          "a published FS address is outside the verified capture window");

    // Live identity checks (reference layout.validate).
    const manager = await readFs(context, layout.manager, DOMAIN_MANAGER_BYTES);
    check(readU32LE(manager, DOMAIN_MANAGER_CAPACITY_OFFSET) === layout.count &&
        readU64LE(manager, DOMAIN_MANAGER_TABLE_OFFSET) === BigInt(layout.table),
          "live domain manager changed");
    const ourEntry = await readFs(context, base.entry, DOMAIN_ENTRY_BYTES);
    check(readU64LE(ourEntry, DOMAIN_ENTRY_OWNER_OFFSET) === BigInt(base.domain) &&
        readU64LE(ourEntry, DOMAIN_ENTRY_OBJECT_OFFSET) === BigInt(base.object),
          "our root domain entry changed");
    const domain = await readFs(context, base.domain, DOMAIN_WRAPPER_BYTES);
    check(readU64LE(domain, 0) === BigInt(layout.rootVptr + DOMAIN_WRAPPER_VTABLE_A) &&
        readU64LE(domain, 8) === BigInt(layout.rootVptr + DOMAIN_WRAPPER_VTABLE_B) &&
        readU64LE(domain, DOMAIN_MANAGER_SELF_OFFSET) === BigInt(layout.manager),
          "our domain session object identity changed");

    // SDK page sanity: thread-ring header at sdk+0x830 (reference sdkPageHeader).
    // Narrow 0x20 read: only this window is checked, and a smaller read keeps
    // the first touch of the SDK page to one IPC.
    const ring = await readFs(context, layout.sdk + SDK_RING_HEADER_OFFSET,
                              SDK_RING_HEADER_BYTES);
    const ringSelf = readU64LE(ring, 0);
    check(readU64LE(ring, 8) === BigInt(layout.sdk + SDK_RING_SELF_OFFSET) &&
        ringSelf >= BigInt(SDK_THREAD_POINTER_MIN) &&
        ringSelf < BigInt(SDK_THREAD_POINTER_MAX) &&
        readU32LE(ring, 0x18) > 0 && readU32LE(ring, 0x18) <= SDK_CORE_COUNT_MAX,
          "FS SDK page does not contain the expected thread-ring header");

    layout.sdkPageStart = Math.floor((layout.sdk + SDK_RING_HEADER_OFFSET) / SDK_PAGE_BYTES) *
        SDK_PAGE_BYTES;
    layout.sdkPageEnd = layout.sdkPageStart + SDK_PAGE_BYTES;
    layout.sdkPageVerified = true;

    // The capture window and the SDK page both sit inside the 10 MiB SDK heap.
    // Those two live regions are the evidence for the heap bounds; the 8 MiB
    // descriptor is not usable here, so a mismatch in this arithmetic refuses
    // before the ring walk rather than widening the read bound silently.
    const captureFloor = layout.captureStart - CAPTURE_FLOOR_BELOW_START;
    const poolBase = layout.sdk - SDK_HEAP_BELOW_SDK;
    const sdkHeapEnd = layout.sdk + SDK_HEAP_ABOVE_SDK;
    check(captureFloor % SDK_HEAP_ALIGNMENT === 0 &&
        poolBase % SDK_HEAP_ALIGNMENT === 0 &&
        captureFloor - poolBase === POOL_BASE_BELOW_CAPTURE_FLOOR &&
        layout.sdk - captureFloor === SDK_ABOVE_CAPTURE_FLOOR &&
        sdkHeapEnd - layout.sdk === SDK_HEAP_ABOVE_SDK &&
        poolBase >= WINDOW_START && sdkHeapEnd <= WINDOW_END &&
        layout.sdkPageStart >= poolBase && layout.sdkPageEnd <= sdkHeapEnd &&
        layout.captureStart >= poolBase && layout.captureEnd <= sdkHeapEnd,
          "the FS SDK heap geometry does not contain the verified SDK page and capture window");
    layout.sdkHeapStart = poolBase;
    layout.sdkHeapEnd = sdkHeapEnd;
    layout.sdkHeapVerified = true;
    layout.captureWindowVerified = true;

    context.layout = layout;
    return layout;
}

// ----- Loader root -----

// Locate the Loader's fsp-srv root entry: the unique table entry whose
// metadata matches the filesystem-root vtable family and whose owning domain
// is a live domain-session object on the verified manager.
//
// The table-first path reads one 0x4000 table page, checks each candidate's
// live owner (only when it lies inside the verified capture window — an
// out-of-window pointer can be a stale freed entry into unmapped memory, and
// such a wild read faults the FS server, boots 15/17), re-reads the table to
// confirm it did not mutate while checked, and accepts exactly one live root.
// Anything else falls back to the capture-window scan, which builds the same
// live-object sets by reading the whole window in chunks.
export async function findLoaderRoot(context) {
    const layout = context.layout;

    check(layout && layout.captureWindowVerified === true,
          "the layout is not verified; run deriveLayout first");

    const tableFirst = await findLoaderRootFromTable(context);
    let result;

    if (!tableFirst.inconclusive && tableFirst.accepted.length === 1) {
        result = tableFirst;
    } else {
        result = await findLoaderRootByCapture(context);
    }

    check(result.candidates.length > 0,
          "the first domain-table page has no filesystem-root entry");
    check(result.accepted.length === 1,
          "the Loader root is not unique: " + result.accepted.length +
        " live candidate(s) among " + result.candidates.length +
        " filesystem-root entries");

    const target = result.accepted[0];

    context.loaderRoot = target;
    return target;
}

async function findLoaderRootFromTable(context) {
    const layout = context.layout;

    check(isCaptureRange(layout, layout.table, TABLE_SCAN_BYTES),
          "the domain-table page is outside the verified capture window");

    const candidates = await readLoaderRootCandidates(context);
    const accepted = [];
    const domainVtableA = BigInt(layout.rootVptr + DOMAIN_WRAPPER_VTABLE_A);
    const domainVtableB = BigInt(layout.rootVptr + DOMAIN_WRAPPER_VTABLE_B);
    const rootVtable = BigInt(layout.rootVptr + LOADER_ROOT_VTABLE);
    const managerWanted = BigInt(layout.manager);

    for (const candidate of candidates) {
        if (!isUsableFsPointer(candidate.owner) ||
            !isCaptureScanRangeBigInt(layout, candidate.owner, DOMAIN_WRAPPER_BYTES)) {
            continue;
        }

        const ownerBytes = await readFs(context, Number(candidate.owner), DOMAIN_WRAPPER_BYTES);
        const liveOwner = readU64LE(ownerBytes, 0) === domainVtableA &&
            readU64LE(ownerBytes, 8) === domainVtableB &&
            readU64LE(ownerBytes, DOMAIN_MANAGER_SELF_OFFSET) === managerWanted;

        if (!liveOwner || !isUsableFsPointer(candidate.object)) {
            continue;
        }

        const inWindow = isCaptureAddress(layout, candidate.object);

        if (inWindow) {
            if (!isCaptureScanRangeBigInt(layout, candidate.object, DOMAIN_WRAPPER_BYTES)) {
                continue;
            }

            const objectBytes = await readFs(context, Number(candidate.object), DOMAIN_WRAPPER_BYTES);

            if (readU64LE(objectBytes, 0) !== rootVtable) {
                continue;
            }
        }

        accepted.push(toLoaderRoot(candidate, inWindow));
    }

    const confirmedTable = await readFs(context, layout.table, TABLE_SCAN_BYTES);
    const confirmedCandidates = readLoaderRootCandidatesFromBytes(layout, confirmedTable);

    if (!sameLoaderRootCandidates(candidates, confirmedCandidates)) {
        return {candidates, accepted: [], inconclusive: true};
    }

    return {candidates, accepted, inconclusive: false};
}

async function findLoaderRootByCapture(context) {
    const layout = context.layout;
    const domainObjects = new Set();
    const rootObjects = new Set();
    const domainVtableA = BigInt(layout.rootVptr + DOMAIN_WRAPPER_VTABLE_A);
    const domainVtableB = BigInt(layout.rootVptr + DOMAIN_WRAPPER_VTABLE_B);
    const rootVtable = BigInt(layout.rootVptr + LOADER_ROOT_VTABLE);
    const managerWanted = BigInt(layout.manager);

    for (let at = layout.captureStart; at < layout.captureEnd; at += WINDOW_CHUNK) {
        const length = Math.min(WINDOW_CHUNK, layout.captureEnd - at);
        const bytes = await readFs(context, at, length);

        for (let i = 0; i + DOMAIN_WRAPPER_BYTES <= length; i += 8) {
            const first = readU64LE(bytes, i);

            if (first === domainVtableA &&
                readU64LE(bytes, i + 8) === domainVtableB &&
                readU64LE(bytes, i + DOMAIN_MANAGER_SELF_OFFSET) === managerWanted) {
                domainObjects.add(at + i);
            } else if (first === rootVtable) {
                rootObjects.add(at + i);
            }
        }
    }

    const candidates = await readLoaderRootCandidates(context);
    const accepted = [];

    for (const candidate of candidates) {
        if (!isUsableFsPointer(candidate.owner) ||
            !domainObjects.has(Number(candidate.owner)) ||
            !isUsableFsPointer(candidate.object)) {
            continue;
        }

        const inWindow = isCaptureAddress(layout, candidate.object);

        if (inWindow && (!isCaptureRangeBigInt(layout, candidate.object, DOMAIN_WRAPPER_BYTES) ||
                !rootObjects.has(Number(candidate.object)))) {
            continue;
        }

        accepted.push(toLoaderRoot(candidate, inWindow));
    }

    return {candidates, accepted};
}

async function readLoaderRootCandidates(context) {
    const layout = context.layout;

    check(isCaptureRange(layout, layout.table, TABLE_SCAN_BYTES),
          "the domain-table page is outside the verified capture window");

    const tableBytes = await readFs(context, layout.table, TABLE_SCAN_BYTES);

    layout.tablePageVerified = true;
    return readLoaderRootCandidatesFromBytes(layout, tableBytes);
}

function readLoaderRootCandidatesFromBytes(layout, tableBytes) {
    const candidates = [];
    const metadataWanted = BigInt(layout.rootVptr + LOADER_ROOT_METADATA);

    for (let i = 0; i + DOMAIN_ENTRY_BYTES <= TABLE_SCAN_BYTES; i += DOMAIN_ENTRY_BYTES) {
        const owner = readU64LE(tableBytes, i + DOMAIN_ENTRY_OWNER_OFFSET);
        const object = readU64LE(tableBytes, i + DOMAIN_ENTRY_OBJECT_OFFSET);
        const metadata = readU64LE(tableBytes, i + DOMAIN_ENTRY_METADATA_OFFSET);

        if (owner !== 0n && object !== 0n && metadata === metadataWanted) {
            candidates.push({
                id: i / DOMAIN_ENTRY_BYTES + 1,
                entry: layout.table + i,
                owner,
                object
            });
        }
    }

    return candidates;
}

function toLoaderRoot(candidate, inWindow) {
    return {
        id: candidate.id,
        entry: candidate.entry,
        owner: Number(candidate.owner),
        object: Number(candidate.object),
        domain: Number(candidate.owner),
        inWindow
    };
}

function sameLoaderRootCandidates(left, right) {
    if (left.length !== right.length) {
        return false;
    }

    for (let index = 0; index < left.length; index++) {
        const a = left[index];
        const b = right[index];

        if (a.id !== b.id || a.entry !== b.entry ||
            a.owner !== b.owner || a.object !== b.object) {
            return false;
        }
    }

    return true;
}

function isUsableFsPointer(address) {
    return typeof address === "bigint" && address >= BigInt(WINDOW_START) &&
        address < BigInt(WINDOW_END) &&
        address <= BigInt(Number.MAX_SAFE_INTEGER) && address % 8n === 0n;
}

function isCaptureAddress(layout, address) {
    return address >= BigInt(layout.captureStart) &&
        address < BigInt(layout.captureEnd);
}

function isCaptureRangeBigInt(layout, address, length) {
    return isUsableFsPointer(address) &&
        address + BigInt(length) <= BigInt(layout.captureEnd) &&
        address >= BigInt(layout.captureStart);
}

function isCaptureScanRangeBigInt(layout, address, length) {
    if (!isCaptureRangeBigInt(layout, address, length)) {
        return false;
    }

    const chunkOffset = Number(address - BigInt(layout.captureStart)) % WINDOW_CHUNK;

    return chunkOffset + length <= WINDOW_CHUNK;
}

function isCaptureRange(layout, address, length) {
    return Number.isSafeInteger(address) &&
        Number.isSafeInteger(length) && length >= 0 &&
        address >= layout.captureStart && address + length <= layout.captureEnd;
}

// ----- Thread ring -----

// Walk the FS thread ring starting at the sdk+0x830 sentinel. Every node and
// successor is checked against the verified SDK page, SDK heap or capture
// window before it is dereferenced: a stale ring pointer would otherwise fault
// the FS server on read.
export async function readThreadRing(context) {
    const layout = context.layout;

    check(layout && layout.captureWindowVerified === true &&
        layout.sdkPageVerified === true && layout.sdkHeapVerified === true,
          "the layout is not verified; run deriveLayout first");

    const sentinel = layout.sdk + SDK_RING_HEADER_OFFSET;

    check(isMappedRingNode(layout, sentinel),
          "thread ring sentinel is outside the verified read regions");

    const nodes = [];
    const seen = new Set();
    let at = await fsPointer(context, sentinel);

    while (at !== sentinel) {
        check(Number.isSafeInteger(at) && at > 0 && !seen.has(at) &&
            nodes.length < RING_MAX_NODES,
              "thread ring did not terminate");
        check(isMappedRingNode(layout, at),
              "thread ring node " + hex(at) + " is outside the verified read regions");

        seen.add(at);
        const b = await readFs(context, at, RING_NODE_BYTES);
        const next = readU64LE(b, 0);

        nodes.push({
            address: at, next, state: b[0x40], aliased: b[0x41],
            originalStack: readU64LE(b, 0x48), stack: readU64LE(b, 0x50),
            size: readU64LE(b, 0x58), argument: readU64LE(b, 0x60),
            entry: readU64LE(b, 0x68), handle: readU32LE(b, 0x1b0),
            id: readU64LE(b, 0x1b8)
        });

        check(next !== 0n,
              "thread ring has a node with no successor (" + hex(at) + ")");
        check(next === BigInt(sentinel) ||
            (next <= BigInt(Number.MAX_SAFE_INTEGER) &&
                isMappedRingNode(layout, Number(next))),
              "thread ring successor " + hex(next) + " is outside the verified read regions");
        at = Number(next);
    }

    context.threadRing = nodes;
    return nodes;
}

function isMappedRingNode(layout, address) {
    if (!Number.isSafeInteger(address) || address % 8 !== 0) {
        return false;
    }

    const end = address + RING_NODE_BYTES;
    const inCapture = layout.captureWindowVerified === true &&
        address >= layout.captureStart && end <= layout.captureEnd;
    const inSdkPage = layout.sdkPageVerified === true &&
        address >= layout.sdkPageStart && end <= layout.sdkPageEnd;
    const inSdkHeap = layout.sdkHeapVerified === true &&
        address >= layout.sdkHeapStart && end <= layout.sdkHeapEnd;

    return inCapture || inSdkPage || inSdkHeap;
}
