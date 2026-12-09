/*
 * The ROM object probe: is fsp-srv's ROM file system a shared object or a fresh build per
 * call? (F81's reserve, resolved by the SDK's own structure.)
 *
 * Static chain (SDK module, 2026-12-09): MountRom -> detail impl 0xde410 -> the ROM
 * acquisition 0xde150 -> the branch "no name, attr 0" -> proxy vtable +0x1F0 -> stub 0xbfb04
 * -> cmd 0xC8 (200), NO arguments, out = the ROM IFileSystem as a moved handle. The mount
 * NAME is purely client-side (fsa::Register): the server only ever sees the nameless ROM
 * object. So F81's "keyed by name or by content" reduces to one question: does cmd 0xC8
 * return the SAME server object every call (shared, refcounted -- the boot's held "rom"
 * mount keeps it warm and the coherent reader's per-read coh cycles are cheap), or does
 * every call construct a FRESH object with its own IVFC stack (cold per call -- every coh
 * cycle rebuilds 4x0x5A0 and the icon churn is real)?
 *
 * Two calls decide it:
 *
 *   first call cold, second call cold too -> fresh objects per call: the churn is real, and
 *         the pin becomes a lever -- hold one cmd-0xC8 handle from the loader's start and
 *         the server object never dies, the game's coh cycles stay warm for the session.
 *   first call cold, second call warm    -> shared: the reserve dies, the icons were always
 *         cheap, and the arrival lottery looks elsewhere.
 *
 * The first call is also the permission test: our IPC carries the game's PID, and the game
 * mounts its own ROM at boot, so the call is expected to succeed -- the result word says.
 *
 * Usage: npm run example:rom-object:logs -- <console-ip>
 *
 * Read-only: two cmd-0xC8 opens and the cmd-1009 counters on a session of our own, the ROM
 * handles closed again, no freeze, no path written, no wave. The IVFC build's signature in
 * the counters is ~4x0x5A0 of class-51 outstanding plus the object's own pages.
 */
import coreRuntime from "../src/core/runtime.mjs";
const {
    allocPage,
    beginAllocationTracking,
    closeHandle,
    cmifReply,
    endAllocationTracking,
    freeTrackedAllocations,
    log,
    openFspSession,
    prepPacket,
    sendIPC,
    waitMs
} = coreRuntime;

const CMIF_MAGIC = 0x49434653;
const PACKET_BYTES = 0x2000;
const ROM_OPEN_CMD = 0xC8;
/* One second between the calls' bracket windows: the deferred returns need time to land. */
const SETTLE_MS = 1000;

const note = async (text) => {
    await log(text);
};

function hex(value) {
    return "0x" + Number(value).toString(16);
}

/*
 * The class counters: a cached chunk's move never touches the page counter, so the IVFC
 * build (4x0x5A0 of class-51 outstanding) reads in the per-class family, not in the free.
 */
function sampleCounters(session, packet) {
    const counters = readAllocationCounters(session, packet);

    if (counters === null) {
        return {ok: false};
    }

    return {ok: true, counters};
}

function describeMovers(previous, current) {
    const parts = [];

    for (let index = 0; index < Math.min(previous.length, current.length); index++) {
        const moved = current[index] - previous[index];

        if (moved !== 0) {
            parts.push("c" + index + (moved > 0 ? "+" : "") + moved.toString(16));
        }
    }

    return parts.join(",");
}

/*
 * One ROM open: cmd 0xC8, no arguments, the reply moves the ROM IFileSystem handle back.
 */
function openRom(session, packet) {
    prepPacket(packet, 4, 8, [[16, CMIF_MAGIC], [24, ROM_OPEN_CMD]]);

    const transport = Number(sendIPC(session, packet)) >>> 0;

    if (transport !== 0) {
        return {ok: false, error: "transport=" + hex(transport)};
    }

    const reply = cmifReply(packet);

    if (reply.result !== 0) {
        return {ok: false, error: "sfco=" + hex(reply.result)};
    }

    if (!reply.moves.length) {
        return {ok: false, error: "no moved handle in the reply"};
    }

    return {ok: true, handle: reply.moves[0]};
}

export async function run() {
    const tracker = beginAllocationTracking();
    let session = 0;

    try {
        session = openFspSession();

        if (!session) {
            note("FATAL: could not open an fsp-srv session.");
            return;
        }

        const packet = allocPage(PACKET_BYTES);

        if (!packet) {
            note("FATAL: could not allocate the packet buffer.");
            return;
        }

        const baseline = await sampleCounters(session, packet);

        if (!baseline.ok) {
            note("FATAL: the class counters are unavailable.");
            return;
        }

        note("baseline classes=" + baseline.counters.map(value => value.toString(16)).join(","));

        /* ---- Call one: the permission test and the first cost reading. ---- */
        const first = openRom(session, packet);

        if (!first.ok) {
            note("VERDICT BLOCKED: the ROM open refused (" + first.error +
                ") -- the permission test answered no.");
            return;
        }

        note("call 1: ROM handle=0x" + first.handle.toString(16) + " -- the permission holds.");

        await waitMs(SETTLE_MS);

        const afterFirst = await sampleCounters(session, packet);
        let firstMovers = "";

        if (afterFirst.ok) {
            firstMovers = describeMovers(baseline.counters, afterFirst.counters);
        }

        note("call 1 classes=" + (firstMovers || "flat"));

        /* ---- The close: does the server object die when its last handle drops? ---- */
        closeHandle(first.handle);

        await waitMs(SETTLE_MS);

        const afterClose = await sampleCounters(session, packet);
        let closeMovers = "";

        if (afterClose.ok) {
            closeMovers = describeMovers(afterFirst.counters, afterClose.counters);
        }

        note("after close 1 classes=" + (closeMovers || "flat") +
            "  (the deferred returns need a second to land; a drop here is the object dying)");

        /* ---- Call two: the discriminator. ---- */
        const second = openRom(session, packet);

        if (!second.ok) {
            note("call 2 refused (" + second.error + ") -- one open then closed is all we get; the verdict stays open.");
            return;
        }

        note("call 2: ROM handle=0x" + second.handle.toString(16));

        await waitMs(SETTLE_MS);

        const afterSecond = await sampleCounters(session, packet);
        let secondMovers = "";

        if (afterSecond.ok) {
            secondMovers = describeMovers(afterClose.counters, afterSecond.counters);
        }

        note("call 2 classes=" + (secondMovers || "flat"));

        closeHandle(second.handle);

        /* ---- The verdict, from the two calls' shapes. ---- */
        note("verdict: " + (firstMovers ? "call 1 moved [" + firstMovers + "]" : "call 1 flat") +
            " / " + (secondMovers ? "call 2 moved [" + secondMovers + "]" : "call 2 flat"));
        note("reading: both cold (class-51 build twice) -> fresh objects per call, the coh churn" +
            " is real, the pin is a lever (hold one handle from the loader);");
        note("         call 2 warm -> shared object, F81's reserve dies, the icons were cheap.");
        note("Probe complete.");
    } finally {
        if (session) {
            closeHandle(session);
        }

        freeTrackedAllocations(tracker);
        endAllocationTracking(tracker);
    }
}

