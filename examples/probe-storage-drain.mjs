/*
 * Storage drain probe v2: how many class-51 chunks does one content-storage open really
 * consume, measured against an emptied cache.
 *
 * The T128 firmware read left an open contradiction: the static path of cmd 200 allocates
 * no class-51 chunk server-side, yet the console measures -0x1B20 per open, which is
 * exactly 4 x 0x600 + 0x320, the signature of four class-51 chunks. This probe settles it
 * with the spike pattern, in one boot:
 *
 *   D  the light drain. Open cmd-2 lights on an arena domain until the first fresh-span
 *      charge (the crossing): the class-51 cache is now empty and the crossing's fresh
 *      slab leaves seven cursor chunks in it. The lights and the boundary stay held.
 *
 *   S  ten cmd-200 opens, each with its free delta. Whatever class-51 chunks a storage
 *      takes now come from the crossing slab's seven chunks, and each time a storage's
 *      need cannot fit what remains, the slab extension charges 0x3000 and the delta
 *      spikes. The pattern reads K directly:
 *
 *        no spike at all        K = 0 (the static reading; the 0x1B20 lives elsewhere)
 *        first spike at 8       K = 1 (seven chunks, then the eighth storage extends)
 *        spikes at 2,4,6,8,10   K = 4 (two storages per slab of eight chunks)
 *
 *   V  one cmd-110 open with the corrected wire (nine words, id 0, the only id exempt from
 *      the owner range check from a game process): its result code and its delta say
 *      whether the S2 OpenContentStorage behaves like cmd 200 and whether the session
 *      survives. The T128 wire, never guessed again.
 *
 * Usage: npm run send -- --entry examples/probe-storage-drain.mjs <console-ip>
 *
 * Every buffer address a read uses comes from a validated reply. The loader's read64 kills
 * the process on an unmapped address and V8 cannot catch it, so a single unchecked
 * `packet + reply.data` is enough to lose the game.
 */

import coreRuntime from "../src/core/runtime.mjs";

const {
    allocPage,
    beginAllocationTracking,
    closeDomainObjectNow,
    closeHandle,
    cmifReply,
    endAllocationTracking,
    freeTrackedAllocations,
    log,
    openContentStorage,
    openFspSession,
    prepPacket,
    read32,
    read64,
    sendIPC,
    waitMs,
    write16
} = coreRuntime;

const PACKET_BYTES = 0x2000;
const CMIF_MAGIC = 0x49434653;
const SFCO_MAGIC = 0x4F434653;
const MEMORY_REPORT_CMD = 1009;
const COUNTER_COUNT = 16;
const FREE_COUNTER_INDEX = 5;
const DOMAIN_HEADER = 0x10;
const DOMAIN_BOX = 0x20;
const DOMAIN_RESULT = 0x28;
const DOMAIN_OBJECT = 0x30;
const LIGHT_CMD = 2;
const LIGHT_BYTES_ESTIMATE = 0x1C48;
const STORAGE_GET_SIZE_CMD = 4;
const OPEN_CONTENT_STORAGE_CMD = 110;
const STORAGE_ID = 0;
const FRESH_SLAB_CHARGE = 0x3000;
const LIGHT_DRAIN_FLOOR = 0x80000;
const LIGHT_DRAIN_MAX = 480;
const SPIKE_STORAGES = 10;
const SETTLE_MS = 10;

export async function run() {
    note("==============================");
    note("Storage drain probe v2: the spike pattern against an emptied cache");
    note("==============================");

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

        const baseline = sampleFree(readerSession, packet);
        note("baseline free=" + freeText(baseline));

        /*
         * The full report, all sixteen counters: the depth hunt. The free counter was
         * constant across boots whose cache depths tripled, so it cannot predict the
         * drain's cost, but no other counter of the report has ever been read on this
         * build. Any counter that moves with the depth becomes the predictor the timing
         * experiment is looking for.
         */
        if (baseline.ok) {
            note("baseline counters: " +
                baseline.counters.map((value, index) =>
                    index + "=" + hex(value)).join(" "));
        }

        const arena = createArena(packet);

        if (!arena) {
            note("FATAL: could not open the arena domain for the light drain.");
            return;
        }

        /*
         * Run D. The lights are held for the whole probe: the class-51 cache stays empty
         * through run S, which is the state the spike pattern needs.
         */
        const drain = await drainLightsToBoundary(arena, readerSession, packet);

        if (!drain.boundary) {
            note("PIPELINE: no boundary inside the budget, the spike pattern is unreadable " +
                "on this boot; the cache was not emptied. lights=" + drain.entries.length);
        }

        /*
         * Run S. Ten cmd-200 opens, no stop at a spike: the whole pattern is the verdict.
         */
        const spikes = await runSpikeStorages(readerSession, packet);

        /*
         * Run V. One cmd-110 open on the corrected wire, then its GetSize, then closed.
         */
        await validateCmd110(readerSession, packet);

        note("summary: drain lights=" + drain.entries.length +
            " boundary=" + (drain.boundary ? "yes" : "none") +
            " | spikes=" + spikes.map(position => String(position)).join(","));
        note(spikeVerdict(spikes));

        const recovered = await closeEverything(arena, drain, readerSession, packet);
        note("cleanup: free=" + freeText(recovered) +
            " baseline=" + freeText(baseline) +
            " drift=" + (recovered.ok && baseline.ok ? signedHex(recovered.free - baseline.free) : "?"));
    } finally {
        if (readerSession) {
            closeHandle(readerSession);
        }

        freeTrackedAllocations(tracker);
        endAllocationTracking(tracker);
        await log("Cleanup complete.");
    }
}

// ----- Run D: the light drain -----

/*
 * Open cmd-2 lights on the arena domain until one of them charges a fresh span: the
 * class-51 cache served every light before it, so the cache is empty from the boundary on
 * and the boundary's own fresh slab leaves its remaining chunks as the only inventory.
 * The entries and the boundary all stay held; the caller closes them at the end.
 */
async function drainLightsToBoundary(arena, readerSession, packet) {
    const entries = [];
    let boundary = null;

    while (!boundary && entries.length < LIGHT_DRAIN_MAX) {
        const before = sampleFree(readerSession, packet);

        if (before.ok && before.free - LIGHT_BYTES_ESTIMATE < LIGHT_DRAIN_FLOOR) {
            note("D " + entries.length + ": free floor reached, free=" + hex(before.free));
            break;
        }

        const opened = openDomainCommand(arena.session, arena.root, LIGHT_CMD, packet);

        if (!opened.ok) {
            note("D " + entries.length + ": light open failed result=" + hex(opened.result) +
                " transport=" + hex(opened.transport));
            break;
        }

        const after = sampleFree(readerSession, packet);
        const delta = before.ok && after.ok ? before.free - after.free : null;
        const cost = classifyLightCost(delta);
        const light = {session: arena.session, object: opened.object};

        if (cost === "front") {
            boundary = light;
            note("D " + entries.length + " BOUNDARY: delta=" + signedHex(delta) +
                " -- the cache emptied, this light's slab is the fresh inventory");
            break;
        }

        entries.push(light);

        if (entries.length % 50 === 0) {
            note("D " + entries.length + ": cached so far, delta=" + signedHex(delta));
        }
    }

    return {entries, boundary};
}

// ----- Run S: the spike pattern -----

/*
 * Ten cmd-200 opens with the cache empty. Each storage's class-51 needs come from the
 * boundary slab's remaining chunks, and every time a storage cannot fit its need in what
 * remains the extension charges three pages and the open delta spikes. The positions of
 * the spikes, read against the eight chunks a slab serves, give the chunks-per-storage.
 */
async function runSpikeStorages(readerSession, packet) {
    const spikes = [];

    for (let count = 0; count < SPIKE_STORAGES; count++) {
        const before = sampleFree(readerSession, packet);
        const handle = openContentStorage(readerSession);

        if (!handle) {
            note("S " + count + ": open failed, the pattern stops here");
            break;
        }

        const after = sampleFree(readerSession, packet);
        const delta = before.ok && after.ok ? after.free - before.free : null;
        const isSpike = delta !== null && delta >= FRESH_SLAB_CHARGE;

        if (isSpike) {
            spikes.push(count);
        }

        note("S " + count + " open: delta=" + signedHex(delta) +
            (isSpike ? " SPIKE: the slab extension charged three fresh pages" : ""));

        /*
         * The storage handle stays open until the cleanup: closed handles would return
         * their chunks to the cache and bend the pattern's remaining positions.
         */
        const size = storageGetSize(handle, packet);
        note("S " + count + " access: size=" + (size.ok ? hex(size.size) : "error " +
            hex(size.result)));

        closeHandle(handle);
    }

    return spikes;
}

// ----- Run V: the corrected cmd 110 -----

/*
 * The T128 wire, read from the client FS itself: nine words (the u16 at +2 declares 0x14
 * bytes of input), the id u32 inside the declared region, and the id 0, the only one a
 * game process may use without the owner range check. The result code and the session's
 * survival are both logged, then the handle is closed.
 */
async function validateCmd110(readerSession, packet) {
    const before = sampleFree(readerSession, packet);
    const opened = openStorageCmd110(readerSession, packet);

    if (!opened.handle) {
        note("V: cmd 110 failed result=" + hex(opened.result) +
            " transport=" + hex(opened.transport));
        return;
    }

    const after = sampleFree(readerSession, packet);
    note("V: cmd 110 open ok delta=" +
        (before.ok && after.ok ? signedHex(after.free - before.free) : "?"));

    const size = storageGetSize(opened.handle, packet);
    note("V: cmd 110 access: size=" + (size.ok ? hex(size.size) : "error " + hex(size.result)));
    closeHandle(opened.handle);

    const survived = sampleFree(readerSession, packet);
    note("V: session after cmd 110: " + (survived.ok ? "alive, free=" + hex(survived.free) :
        "DEAD, the handler cost the session"));
}

// ----- The verdict -----

/*
 * The spike positions against the eight chunks a fresh slab serves. The boundary light's
 * own slab leaves seven chunks before the first storage, which places the first spike of
 * each K: seven chunks hold seven K=1 opens, or one K=4 open and three chunks of the
 * second. The patterns below are the only three the T128 contradiction allows.
 */
function spikeVerdict(spikes) {
    if (spikes.length === 0) {
        return "verdict: no spike, K = 0 -- the 0x1B20 lives outside class 51, the static path wins";
    }

    if (spikes.length === 1 && spikes[0] >= 7) {
        return "verdict: first spike at " + spikes[0] + ", K = 1 -- one chunk per storage";
    }

    if (spikes.length >= 4 && spikes[0] <= 3) {
        return "verdict: first spike at " + spikes[0] + " with " + spikes.length +
            " spikes, K = 4 -- the 0x1B20 = 4 x 0x600 + 0x320 signature is real, the drain is four times cheaper than believed";
    }

    return "verdict: unexpected pattern, read the positions against eight chunks per slab";
}

// ----- The cleanup -----

/*
 * The lights and the boundary are domain objects on the arena's table, the arena is a
 * session: everything goes back in reverse order of importance, then the free is sampled
 * against the baseline to prove the boot is reusable.
 */
async function closeEverything(arena, drain, readerSession, packet) {
    for (const light of drain.entries) {
        closeDomainObjectNow(light.session, light.object, packet);
    }

    if (drain.boundary) {
        closeDomainObjectNow(drain.boundary.session, drain.boundary.object, packet);
    }

    closeHandle(arena.session);
    await waitMs(SETTLE_MS);

    return sampleFree(readerSession, packet);
}

// ----- Domain wire -----

/*
 * ConvertToDomain is a control request, so its reply boxes SFCO at the domain header
 * offset, and the root id follows the result word at the offset the reply names.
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

    if (!Number.isInteger(start) || start < DOMAIN_HEADER || start + 4 > PACKET_BYTES) {
        return failure("bounds", "root id at " + hex(start) + " outside the packet");
    }

    const root = Number(read32(packet + BigInt(start))) >>> 0;

    return root ? {ok: true, root} : failure("empty", "root id is zero");
}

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
 * One domain command on a converted root, the two-level wire: the domain header at +0x10,
 * the inner SFCI magic at +0x20 and the command at +0x28, all inside the declared region.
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
        return {ok: false, transport, result: 0xFFFFFFFF, object: 0};
    }

    const result = Number(read32(packet + BigInt(DOMAIN_RESULT))) >>> 0;
    const objectCount = Number(read32(packet + BigInt(DOMAIN_HEADER))) >>> 0;
    const objectId = Number(read32(packet + BigInt(DOMAIN_OBJECT))) >>> 0;

    return {ok: result === 0 && objectCount === 1 && objectId !== 0,
        transport, result, object: objectId};
}

// ----- Storage wire -----

/*
 * Cmd 110, the corrected wire: nine words declared, so the id u32 at +0x20 sits inside the
 * transmitted region, and the id 0, the one a game process may always use.
 */
function openStorageCmd110(readerSession, packet) {
    prepPacket(packet, 4, 9, [[16, CMIF_MAGIC], [24, OPEN_CONTENT_STORAGE_CMD],
        [32, STORAGE_ID]]);

    const transport = Number(sendIPC(readerSession, packet)) >>> 0;

    if (transport !== 0) {
        return {handle: 0, transport, result: 0};
    }

    const reply = cmifReply(packet);

    if (reply.result !== 0 || reply.moves.length !== 1) {
        for (const handle of reply.moves) {
            closeHandle(handle);
        }

        for (const handle of reply.copies) {
            closeHandle(handle);
        }

        return {handle: 0, transport, result: reply.result};
    }

    return {handle: Number(reply.moves[0]) >>> 0, transport, result: reply.result};
}

/*
 * IStorage::GetSize, cmd 4 on the storage session. Only the result and the size matter
 * here; the caller samples the free around the call.
 */
function storageGetSize(storageHandle, packet) {
    prepPacket(packet, 4, 8, [[16, CMIF_MAGIC], [24, STORAGE_GET_SIZE_CMD]]);

    const transport = Number(sendIPC(storageHandle, packet)) >>> 0;

    if (transport !== 0) {
        return {ok: false, result: transport};
    }

    const reply = cmifReply(packet);

    if (reply.result !== 0) {
        return {ok: false, result: reply.result};
    }

    const start = Number(reply.data);

    if (!Number.isInteger(start) || start < DOMAIN_HEADER || start + 8 > PACKET_BYTES) {
        return {ok: false, result: 0xDEAD0001};
    }

    const lo = Number(read32(packet + BigInt(start))) >>> 0;
    const hi = Number(read32(packet + BigInt(start + 4))) >>> 0;
    return {ok: true, size: lo + hi * 0x100000000};
}

// ----- Counter wire -----

function sampleFree(session, packet) {
    prepPacket(packet, 4, 8, [[16, CMIF_MAGIC], [24, MEMORY_REPORT_CMD]]);

    const transport = Number(sendIPC(session, packet)) >>> 0;

    if (transport !== 0) {
        return failure("transport", "transport=" + hex(transport));
    }

    return parseCounterReply(packet);
}

function parseCounterReply(packet) {
    const reply = cmifReply(packet);

    if (reply.result !== 0) {
        return failure("result", "result=" + hex(reply.result));
    }

    const start = Number(reply.data);

    if (!Number.isInteger(start) || start < DOMAIN_HEADER ||
        start + COUNTER_COUNT * 8 > PACKET_BYTES) {
        return failure("bounds", "result range " + hex(start) + " outside the packet");
    }

    const counters = [];

    for (let index = 0; index < COUNTER_COUNT; index++) {
        counters.push(Number(read64(packet + BigInt(start + index * 8))));
    }

    return {ok: true, counters, start, free: counters[FREE_COUNTER_INDEX]};
}

// ----- Small helpers -----

/*
 * The light's verdict: a cached light costs its estimate, a light that charges a fresh
 * span costs the estimate plus the span, and only that one says the cache emptied.
 */
function classifyLightCost(delta) {
    if (delta === null) {
        return "?";
    }

    if (delta >= LIGHT_BYTES_ESTIMATE + 0x800) {
        return "front";
    }

    if (delta <= LIGHT_BYTES_ESTIMATE + 0x200) {
        return "cached";
    }

    return "between";
}

function freeText(sample) {
    return sample.ok ? hex(sample.free) : "read-error(" + sample.stage + ")";
}

function hex(value) {
    return "0x" + Number(value).toString(16);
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

function failure(stage, detail) {
    return {ok: false, stage, detail};
}

function note(text) {
    const pending = log(text);

    if (pending && typeof pending.catch === "function") {
        pending.catch(() => {});
    }
}
