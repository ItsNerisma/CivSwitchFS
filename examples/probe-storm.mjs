/*
 * The storm probe: who eats the heap when the game wakes up, and can the burst be summoned?
 *
 * Three measured facts frame it. The frozen menu is class-silent (ALLOC-45: the pipeline-time
 * deposit is our own deferred echo, the unpausable thread innocent at rest). The old story
 * "the storm is an unwound save load" is dead (ALLOC-44: no cancel in this regime). And the
 * post-resume eating burst -- the only incinerator, the thing the deep retry gambles on --
 * has never been attributed or summoned on purpose. Three phases, one run, no pipeline:
 *
 *   A  names    Read the nn::os thread list and scan each ThreadType node for printable
 *               text: the handle that refuses the pause (historically p59 c5, rc 0xfa01)
 *               gets a name. Read-only, no pause attempt of our own.
 *   B  fasting  Freeze N seconds (2, 10, 30, 60), close nothing, resume, then read the 16
 *               counters at 10 Hz for ten seconds. A drop that grows with N convicts the
 *               paused set's backlog; silence through the whole sweep acquits the
 *               unpausable thread of eating the standing lake it had to itself.
 *   C  fed      Open the deep retry's own food (up to 440 lights), close all of it in
 *               batches while frozen, resume, sample the same way. The counter's return is
 *               logged batch by batch, so the food is proven to have landed before any
 *               storm verdict is read; the 30 s pair with phase B names the difference
 *               fresh food makes.
 *
 * The three answers decide the retry's future: a storm that eats with no food of ours is
 * summonable (starve, release, freeze, drain once); food-dependence keeps the current
 * cycle; total silence kills the storm model on this boot.
 *
 * Usage: npm run example:storm:logs -- <console-ip>
 *
 * Nothing writes a path or fires a wave: the only state IPC is one domain session holding
 * the fed lights, opened then closed, plus the counter session's cmd 1009 reads. The freeze is
 * the same call the solver makes, with the same hang gamble (four occurrences, cause
 * unknown); a dead run costs a reboot.
 */

import coreRuntime from "../src/core/runtime.mjs";

const {
    allocPage,
    beginAllocationTracking,
    call_rop,
    closeDomainObjectNow,
    closeHandle,
    cmifReply,
    endAllocationTracking,
    freeTrackedAllocations,
    getCurrentThreadId,
    listGameThreads,
    log,
    openFspSession,
    pauseGameThreads,
    prepPacket,
    read32,
    read64,
    readAllocationCounters,
    resumeGameThreads,
    sendIPC,
    SVC_GetThreadId,
    THREAD_MANAGER_PTR,
    waitMs,
    write16,
    write64
} = coreRuntime;

const PACKET_BYTES = 0x2000;
const CMIF_MAGIC = 0x49434653;
const SFCO_MAGIC = 0x4F434653;
const FREE_COUNTER_INDEX = 5;
const DOMAIN_HEADER = 0x10;
const DOMAIN_BOX = 0x20;
const DOMAIN_RESULT = 0x28;
const DOMAIN_OBJECT = 0x30;
const LIGHT_CMD = 2;
/*
 * Phase C's food: the deep retry's own scale. A close hands its chunk back to the slab, which
 * the heap free counter does not see; only a slab whose used count reaches zero returns its
 * three pages (+0x3000). Forty lights never empty a slab that live chunks share, so the fed
 * window opens the retry's 440 and closes them in batches, watching for that page -- the
 * landing the retry polls for, and the precondition of any food-triggered storm.
 *
 * The floor stops the opens where the solver's drain stops: below it the service freezes.
 */
const FED_MAX_LIGHTS = 440;
const FED_BATCH_LIGHTS = 8;
const FED_FLOOR_BYTES = 0x94000;
const FED_OPEN_PROBE_EVERY = 40;
/* The fasting sweep: four windows, 102 s frozen in total. */
const FASTING_WINDOWS_MS = [2000, 10000, 30000, 60000];
const FED_WINDOW_MS = 30000;
/* The post-resume watch: 10 Hz for ten seconds, the storm's measured life is ~2.5 s. */
const POST_RESUME_SAMPLE_MS = 100;
const POST_RESUME_SAMPLES = 100;
/* The unfrozen rest between windows: the game's own returns land, and each window logs its
 * baseline so the comparison stays measurable whatever the settle leaves behind. */
const SETTLE_MS = 30000;
/* One class-51 chunk: the smallest drop this probe calls an eat. The counter jitters 0x50. */
const CHUNK_BYTES = 0x600;
const JITTER_BYTES = 0x50;
/*
 * The ThreadType nodes are game memory the existing walks already read (next at +0x00, handle
 * at +0x1B0), so the text scan stays inside proven-mapped bytes. The name buffer's offset is
 * unknown; printable runs of four characters or more locate it without one, and a miss is a
 * result too -- the static pass can then supply the offset.
 */
const NODE_SCAN_BYTES = 0x1B0;
const NODE_HANDLE_OFFSET = 0x1B0;

export async function run() {
    note("==============================");
    note("Storm probe: names, the fasting sweep, one fed window");
    note("==============================");

    const tracker = beginAllocationTracking();

    if (!tracker) {
        note("FATAL: could not initialize allocation tracking.");
        return;
    }

    let counterSession = 0;

    try {
        counterSession = openFspSession();

        if (!counterSession) {
            note("FATAL: could not open the counter session.");
            return;
        }

        const packet = allocPage(PACKET_BYTES);

        if (!packet) {
            note("FATAL: could not allocate the packet buffer.");
            return;
        }

        /* Phase A: the names, before anything freezes. */
        nameGameThreads();

        const baseline = sampleCounters(counterSession, packet);

        if (!baseline.ok) {
            note("FATAL: baseline cmd 1009 " + baseline.stage + " (" + baseline.detail + ")");
            return;
        }

        note("baseline: free=" + hex(baseline.free));

        /* Phase B: the fasting sweep. Each window closes nothing; the only food on the table
         * is whatever the boot left standing. */
        const fastingDrops = [];

        for (const windowMs of FASTING_WINDOWS_MS) {
            const summary = await freezeWindow(counterSession, packet, windowMs, null);

            fastingDrops.push({windowMs, summary});
            await waitMs(SETTLE_MS);
        }

        note("fasting sweep: " + fastingDrops.map(entry =>
            (entry.windowMs / 1000) + "s=" + signedHex(entry.summary.maxDrop)).join(" "));

        /* Phase C: the fed window, a controlled pair against the 30 s fasting window. */
        const fed = await runFedWindow(counterSession, packet);

        describeVerdicts(fastingDrops, fed);

        note("Probe complete.");
    } finally {
        if (counterSession) {
            closeHandle(counterSession);
        }

        freeTrackedAllocations(tracker);
        endAllocationTracking(tracker);
        await log("Cleanup complete.");
    }
}

// ----- Counter sampling -----

function note(text) {
    const pending = log(text);

    if (pending && typeof pending.catch === "function") {
        pending.catch(() => {});
    }
}

function failure(stage, detail) {
    return {ok: false, stage, detail};
}

function hex(value) {
    return "0x" + Number(value).toString(16);
}

function signedHex(value) {
    if (value < 0) {
        return "-0x" + (-value).toString(16);
    }

    return hex(value);
}

/*
 * The sixteen counters through the core's double-read: fresh values, free at index 5. The
 * bare call follows both frozen-bench precedents -- hundreds of runs validate the reply's
 * shape on this build.
 */
function sampleCounters(session, packet) {
    const counters = readAllocationCounters(session, packet);

    if (counters === null) {
        return failure("counters", "the cmd 1009 read failed");
    }

    return {ok: true, counters, free: counters[FREE_COUNTER_INDEX]};
}

/* One line per sample: every class counter that moved since the previous sample, in hex. */
function describeCounterMovers(previous, current) {
    const parts = [];

    for (let index = 0; index < Math.min(previous.length, current.length); index++) {
        const moved = current[index] - previous[index];

        if (moved !== 0) {
            parts.push("c" + index + (moved > 0 ? "+" : "") + moved.toString(16));
        }
    }

    return parts.join(",");
}

// ----- Phase A: the thread names -----

/*
 * Scan one ThreadType node for printable runs. The walk reads +0x1B0 already, so every byte
 * under NODE_SCAN_BYTES is proven-mapped memory of the same object; four printable characters
 * is the shortest run worth reporting, long enough to skip pointer fragments.
 */
function scanNodeText(node) {
    const runs = [];
    let text = "";
    let textStart = 0;

    for (let offset = 0; offset < NODE_SCAN_BYTES; offset += 8) {
        const word = read64(node + BigInt(offset));

        for (let byteIndex = 0; byteIndex < 8; byteIndex++) {
            const byte = Number((word >> BigInt(byteIndex * 8)) & 0xFFn);

            if (byte >= 0x20 && byte < 0x7F) {
                if (text.length === 0) {
                    textStart = offset + byteIndex;
                }

                text += String.fromCharCode(byte);
            } else {
                if (text.length >= 4) {
                    runs.push({start: textStart, text});
                }

                text = "";
            }
        }
    }

    if (text.length >= 4) {
        runs.push({start: textStart, text});
    }

    return runs;
}

/* The manager walk the core already runs (sentinel and first node at +0xF8), keeping node
 * addresses this time: the name scan needs the node itself, not just its handle. */
function listThreadNodes() {
    const manager = read64(THREAD_MANAGER_PTR);

    if (!manager || manager === 0n) {
        return null;
    }

    const sentinel = manager + 0xF8n;
    let node = read64(manager + 0xF8n);
    const seen = {};
    const nodes = [];

    for (let index = 0; index < 64 && node !== sentinel && node !== 0n; index++) {
        const key = node.toString();

        if (seen[key]) {
            break;
        }

        seen[key] = true;

        nodes.push({node, handle: Number(read32(node + BigInt(NODE_HANDLE_OFFSET))) >>> 0});
        node = read64(node);
    }

    return nodes.length > 0 ? nodes : null;
}

/*
 * One line per nn::os thread: handle, scheduling, self marker, and every printable run the
 * node carries. The freeze windows' pause-fail lines carry the refusing handle; this phase
 * gives that handle its name. svcGetThreadId maps handles to ids so our own thread is marked.
 */
function nameGameThreads() {
    const threads = listGameThreads();
    const nodes = listThreadNodes();
    const selfTid = getCurrentThreadId();

    note("threads: nn-os=" + (threads ? threads.length : "?") +
        " nodes=" + (nodes ? nodes.length : "?") +
        " self=0x" + selfTid.toString(16));

    if (!nodes) {
        note("the thread nodes are unavailable: the name scan is skipped, the windows still run");
        return;
    }

    const byHandle = {};

    for (const thread of threads || []) {
        byHandle[thread.handle] = thread;
    }

    const idBuf = allocPage(0x10);

    if (!idBuf) {
        note("could not allocate the tid buffer: the names print without the self marker");
    }

    for (let index = 0; index < nodes.length; index++) {
        const node = nodes[index];
        const thread = byHandle[node.handle];
        const runs = scanNodeText(node.node);
        const runsText = runs.slice(0, 4)
            .map(run => "0x" + run.start.toString(16) + ":\"" + run.text + "\"")
            .join(" | ");

        let selfMark = "?";

        if (idBuf) {
            write64(idBuf, 0n);
            const rc = call_rop(SVC_GetThreadId, idBuf, BigInt(node.handle));

            if (rc === 0n) {
                const tid = Number(read64(idBuf));
                selfMark = tid === selfTid ? "SELF" : "0x" + tid.toString(16);
            }
        }

        note("thread " + index + ": handle=0x" + node.handle.toString(16) +
            (thread ? " p" + thread.priority + " c" + thread.core : "") +
            " tid=" + selfMark +
            " text=" + (runsText || "none"));
    }
}

// ----- The freeze window -----

/* A window that never ran: the same shape as a real summary, so the verdicts read skips too. */
function emptySummary() {
    return {ran: false, frozenDelta: 0, maxDrop: 0, maxDropTick: -1, ate: false};
}

function summarizeWindow(pre, frozen, watch) {
    const frozenFree = frozen && frozen.ok ? frozen.free : pre.free;
    const first = watch.curve.length > 0 ? watch.curve[0] : frozenFree;
    const maxDrop = watch.min !== null ? first - watch.min : 0;

    return {
        ran: true,
        frozenDelta: frozenFree - pre.free,
        maxDrop,
        maxDropTick: watch.minTick,
        ate: maxDrop >= CHUNK_BYTES
    };
}

/*
 * One freeze window: pause, hold windowMs, optionally run setupWhileFrozen (phase C closes
 * its lights there), one frozen read at the end, resume, then the 10 Hz watch. The window is
 * self-guarding: whatever happens between the pause and the resume, the finally hands the
 * game back.
 */
async function freezeWindow(session, packet, windowMs, setupWhileFrozen) {
    const label = (setupWhileFrozen ? "fed" : "fasting") + " " + (windowMs / 1000) + "s";
    const pre = sampleCounters(session, packet);

    if (!pre.ok) {
        note(label + ": the pre-freeze read failed (" + pre.stage + "), the window is skipped");
        return emptySummary();
    }

    const threads = listGameThreads();
    const selfTid = getCurrentThreadId();

    if (!threads) {
        note(label + ": the thread list is unavailable, the window is skipped");
        return emptySummary();
    }

    const paused = pauseGameThreads(threads, selfTid);

    note(label + ": frozen threads=" + paused.paused.length + " refused=" + paused.failures.length);

    for (const refusal of paused.failures) {
        note(label + ": pause-fail handle=0x" + refusal.handle.toString(16) +
            " stage=" + refusal.stage + " rc=0x" + refusal.rc.toString(16) +
            " prio=" + refusal.priority + " core=" + refusal.core);
    }

    if (paused.paused.length === 0) {
        note(label + ": nothing was frozen, the window is skipped");
        return emptySummary();
    }

    let frozen = null;

    try {
        if (setupWhileFrozen) {
            await setupWhileFrozen();
        }

        await waitMs(windowMs);

        frozen = sampleCounters(session, packet);

        if (frozen.ok) {
            note(label + ": frozen read free=" + hex(frozen.free) +
                " delta-from-pre=" + signedHex(frozen.free - pre.free));
        } else {
            note(label + ": the frozen read failed (" + frozen.stage + ")");
        }
    } finally {
        const resumed = resumeGameThreads(paused);

        note(label + ": resumed failures=" + resumed.failures.length);
    }

    const watch = await watchAfterResume(session, packet, label, frozen);

    return summarizeWindow(pre, frozen, watch);
}

/*
 * The post-resume watch: 10 Hz for ten seconds. A tick is logged when any counter moved or
 * every tenth tick otherwise, so a live storm reads tick by tick and a silent window still
 * proves the sampler was alive.
 */
async function watchAfterResume(session, packet, label, frozen) {
    const frozenFree = frozen && frozen.ok ? frozen.free : null;
    let previous = frozen && frozen.ok ? frozen.counters : null;
    const curve = [];
    let min = null;
    let minTick = -1;

    for (let tick = 0; tick < POST_RESUME_SAMPLES; tick++) {
        await waitMs(POST_RESUME_SAMPLE_MS);

        const sample = sampleCounters(session, packet);

        if (!sample.ok) {
            note(label + ": tick " + tick + " failed (" + sample.stage + "), the watch stops");
            break;
        }

        curve.push(sample.free);

        if (min === null || sample.free < min) {
            min = sample.free;
            minTick = tick;
        }

        const movers = previous !== null ? describeCounterMovers(previous, sample.counters) : "";

        if (movers !== "" || tick % 10 === 0) {
            const delta = frozenFree !== null ? " delta-from-resume=" + signedHex(sample.free - frozenFree) : "";

            note(label + ": tick " + tick + " free=" + hex(sample.free) + delta +
                (movers !== "" ? " movers=" + movers : " quiet"));
        }

        previous = sample.counters;
    }

    return {curve, min, minTick};
}

// ----- Phase C: the fed window -----

/*
 * ConvertToDomain is a control request: the reply boxes SFCO at the domain header offset, the
 * root id follows the result word at a reply-named, bounds-checked offset.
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

/*
 * One domain open on a converted root, the two-level wire the solver's lights use: the outer
 * domain header carries the root object, the inner CMIF carries the command. The reply's
 * object id sits at +0x30 and its result at +0x28, fixed offsets inside the packet we own.
 */
function openDomainObject(session, root, command, packet) {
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

    return {
        ok: result === 0 && objectCount === 1 && objectId !== 0,
        transport,
        result,
        object: objectId
    };
}

/*
 * The fed window: one arena session, the retry's 440 lights opened before the freeze and closed
 * in batches inside it. The closes run while the game sleeps; the counter read after each
 * batch brackets the page return, so the landing is proven rather than assumed. The arena
 * session closes in this function's finally whatever happens: a leftover light rides its
 * owner's release.
 */
async function runFedWindow(counterSession, packet) {
    const arenaSession = openFspSession();

    if (!arenaSession) {
        note("fed: could not open the arena session, the fed window is skipped");
        return null;
    }

    try {
        const root = openDomainRoot(arenaSession, packet);

        if (!root.ok) {
            note("fed: the domain root failed (" + root.stage + ": " + root.detail + "), the window is skipped");
            return null;
        }

        const lights = [];
        let stoppedAtFloor = false;

        while (lights.length < FED_MAX_LIGHTS) {
            const light = openDomainObject(arenaSession, root.root, LIGHT_CMD, packet);

            if (!light.ok) {
                break;
            }

            lights.push(light.object);

            if (lights.length % FED_OPEN_PROBE_EVERY === 0) {
                const probe = sampleCounters(counterSession, packet);

                if (probe.ok && probe.free < FED_FLOOR_BYTES) {
                    stoppedAtFloor = true;
                    break;
                }
            }
        }

        if (lights.length < FED_BATCH_LIGHTS) {
            note("fed: only " + lights.length + "/" + FED_MAX_LIGHTS +
                " lights opened, the window is skipped");
            return null;
        }

        const fed = sampleCounters(counterSession, packet);

        if (!fed.ok) {
            note("fed: the post-open read failed (" + fed.stage + "), the window is skipped");
            return null;
        }

        note("fed: " + lights.length + "/" + FED_MAX_LIGHTS + " lights open" +
            (stoppedAtFloor ? " (stopped at the floor)" : "") +
            " free=" + hex(fed.free) + ", the freeze closes them under the game's sleep");

        let landed = null;

        const closeLights = () => {
            let closed = 0;
            let last = fed.free;

            for (let index = 0; index < lights.length; index += FED_BATCH_LIGHTS) {
                const batch = lights.slice(index, index + FED_BATCH_LIGHTS);

                for (const objectId of batch) {
                    closeDomainObjectNow(arenaSession, objectId, packet);
                }

                closed += batch.length;

                const after = sampleCounters(counterSession, packet);

                if (!after.ok) {
                    continue;
                }

                last = after.free;

                if (!landed && last - fed.free >= CHUNK_BYTES) {
                    landed = {closed, returned: last - fed.free};
                }
            }

            note("fed: " + closed + " closes, the counter came back by " + signedHex(last - fed.free) +
                (landed ? " (first chunk after " + landed.closed + ")" : " (nothing came back)"));
        };

        const summary = await freezeWindow(counterSession, packet, FED_WINDOW_MS, closeLights);

        if (!summary) {
            return null;
        }

        return Object.assign(summary, {landed: landed !== null, closed: landed ? landed.closed : lights.length});
    } finally {
        closeHandle(arenaSession);
    }
}

// ----- The verdicts -----

/*
 * The sweep's verdict in words. Three outcomes, one each for the storm's future:
 *
 *   ate fasting   -> the storm is summonable without food of ours; growth with N says whether
 *                   the backlog model holds.
 *   ate fed only -> the eater needs freshly landed food; the standing lake survived the
 *                   sweep, and the unpausable thread had it to itself the whole time.
 *   ate nowhere  -> this boot drew the storm's zero-size ticket; rerun while the menu has
 *                   work in flight, or accept the reading.
 */
function describeVerdicts(fastingDrops, fed) {
    const fastingAte = fastingDrops.filter(entry => entry.summary.ate);
    const grewWithN = fastingDrops.length >= 2 &&
        fastingDrops[fastingDrops.length - 1].summary.maxDrop >
        fastingDrops[0].summary.maxDrop + JITTER_BYTES;

    if (fed) {
        note("fed window: " + fed.closed + " closes, " +
            (fed.landed ? "a page landed" : "no landing") +
            ", the resumed watch ate=" + (fed.ate ? "yes" : "no"));
    }

    if (fastingAte.length > 0) {
        note("verdict: the resumed game ATE with no food of ours (" +
            fastingAte.map(entry => (entry.windowMs / 1000) + "s").join(",") + ")" +
            (grewWithN ?
                " and the drop grows with the freeze: the backlog model holds, the storm is summonable" :
                " but the drop does not follow N: the backlog model is wrong or this boot had no backlog"));
        return;
    }

    if (fed && fed.ate) {
        const pair = fastingDrops.find(entry => entry.windowMs === FED_WINDOW_MS);
        let fedText = "verdict: the eater needs freshly landed food -- fed " +
            (FED_WINDOW_MS / 1000) + "s=" + signedHex(fed.maxDrop);

        if (pair) {
            fedText += " against fasting " + (FED_WINDOW_MS / 1000) + "s=" + signedHex(pair.summary.maxDrop);
        }

        note(fedText);
        note("the standing lake survived the sweep, and the unpausable thread had it to itself the whole time without eating");
        return;
    }

    if (fed && fed.landed) {
        note("verdict: food landed and the resumed game still ate nothing -- no storm, neither" +
            " summonable nor food-triggered on this boot, whatever the menu had in flight");
        return;
    }

    note("verdict: no storm on this boot -- every fasting window stayed flat, the eater never showed" +
        (fed ? ", and the fed window never landed a page, so food-dependence stays untested" : "") +
        " (rerun while the menu has work in flight, or accept the zero-size ticket)");
}
