/*
 * The frozen-window refill probe: freeze the game, run nothing, watch the counter.
 *
 * STATE-33 left a question open: the frozen pipeline still found 73 cached chunks at the late
 * mix, so something refills the class-51 arena while fourteen threads sleep. Three suspects:
 * the one thread that refuses the pause every time, our own pipeline's closes, or the FS
 * server itself (another process, never frozen). This probe separates them: it pauses the
 * game exactly like the solver does, then samples the FS free counter every 500 ms for ten
 * seconds WITHOUT running any pipeline step, and resumes.
 *
 * Two readings, one decision:
 *
 *   flat  (deltas within the counter's 0x50 jitter) -> the refill is ours: the pipeline's own
 *         closes and deferred returns put the chunks back. The fix lives inside the pipeline
 *         (ordering the closes, or re-draining right before the victim), not outside it.
 *   rises (any step >= 0x600, one chunk)            -> the refill survives the freeze: the
 *         refractory thread or the server is the source. The rate is printed per sample, and
 *         the pause's failure detail says which thread refused the pause this boot.
 *
 * Usage: npm run example:freeze-idle:logs -- <console-ip>
 *
 * Nothing here writes a path, opens a storage or fires a wave: the only IPC is one cmd 1009
 * per sample on a session of our own, and the freeze is the same call the solver makes.
 */

import coreRuntime from "../src/core/runtime.mjs";

const {
    allocPage,
    beginAllocationTracking,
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
    read64,
    resumeGameThreads,
    sendIPC,
    waitMs
} = coreRuntime;

const MEMORY_REPORT_CMD = 1009;
const CMIF_MAGIC = 0x49434653;
const COUNTER_COUNT = 16;
const FREE_COUNTER_INDEX = 5;
const PACKET_BYTES = 0x2000;
const SAMPLE_MS = 500;
const SAMPLE_COUNT = 20;
/* One cached class-51 chunk, the smallest refill step this probe can see. */
const CHUNK_BYTES = 0x600;
/* The counter's own jitter, measured across the solver's runs. */
const JITTER_BYTES = 0x50;

function note(text) {
    const pending = log(text);

    if (pending && typeof pending.catch === "function") {
        pending.catch(() => {});
    }
}

function failure(stage, detail) {
    return {ok: false, stage, detail};
}

/*
 * One cmd 1009 request. The reply's counters are read from a bounds-checked offset, the same
 * guard the solver applies: a reply that names an offset outside the packet is refused, not
 * dereferenced.
 */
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

function sampleFree(session, packet) {
    prepPacket(packet, 4, 8, [[16, CMIF_MAGIC], [24, MEMORY_REPORT_CMD]]);

    const transport = Number(sendIPC(session, packet)) >>> 0;

    if (transport !== 0) {
        return failure("transport", "transport=" + transport.toString(16));
    }

    const reply = cmifReply(packet);

    if (reply.result !== 0) {
        return failure("result", "result=" + reply.result.toString(16));
    }

    const start = Number(reply.data);

    if (!Number.isInteger(start) || start < 0x10 || start + COUNTER_COUNT * 8 > PACKET_BYTES) {
        return failure("bounds", "range " + start.toString(16) + ".." +
            (start + COUNTER_COUNT * 8).toString(16) + " outside the packet");
    }

    const free = Number(read64(packet + BigInt(start + FREE_COUNTER_INDEX * 8)));

    return {ok: true, free};
}

export async function run() {
    note("==============================");
    note("Freeze-idle probe: the frozen window's refill, without any pipeline");
    note("==============================");

    const tracker = beginAllocationTracking();

    if (!tracker) {
        note("FATAL: could not initialize allocation tracking.");
        return;
    }

    let session = 0;

    try {
        session = openFspSession();

        if (!session) {
            note("FATAL: could not open the counter session.");
            return;
        }

        const packet = allocPage(PACKET_BYTES);

        if (!packet) {
            note("FATAL: could not allocate the packet buffer.");
            return;
        }

        const baseline = sampleFree(session, packet);

        if (!baseline.ok) {
            note("FATAL: baseline cmd 1009 " + baseline.stage + " (" + baseline.detail + ")");
            return;
        }

        note("baseline free=" + baseline.free.toString(16));

        /*
         * The class counters, the deposit's real instrument: a cached chunk's move never
         * touches the page-native free counter, so a frozen window can read FLAT while the
         * class-51 cache fills. Every class counter that moves under immobility names the
         * actor's allocation family live (F79's table: the list query churns 3/4/20, the
         * header reader fills the buddy, a log writer's span-class transients return through
         * the deferred queue and land as cached 51s).
         */
        const baselineCounters = readAllocationCounters(session, packet);
        let lastCounters = baselineCounters;
        let prevCounters = baselineCounters;

        if (baselineCounters === null) {
            note("class counters unavailable: the idle window reads the free counter only");
        } else {
            note("baseline classes=" + baselineCounters.map(value => value.toString(16)).join(","));
        }

        const threads = listGameThreads();
        const selfTid = getCurrentThreadId();

        if (!threads) {
            note("the thread list is unavailable, nothing is frozen; the run stops here");
            return;
        }

        const pausedGame = pauseGameThreads(threads, selfTid);

        note("pause: threads=" + threads.length +
            " paused=" + pausedGame.paused.length +
            " failures=" + pausedGame.failures.length +
            " self=0x" + selfTid.toString(16));

        for (const failure of pausedGame.failures) {
            note("pause-fail: handle=0x" + failure.handle.toString(16) +
                " stage=" + failure.stage +
                " rc=0x" + failure.rc.toString(16) +
                " prio=" + failure.priority +
                " core=" + failure.core);
        }

        if (pausedGame.paused.length === 0) {
            note("nothing was frozen; the run stops before sampling");
            return;
        }

        /*
         * The idle window. One sample every 500 ms, no grooming, no opens: whatever the counter
         * does during these ten seconds happens with the game asleep.
         */
        const curve = [];

        for (let index = 0; index < SAMPLE_COUNT; index++) {
            await waitMs(SAMPLE_MS);

            const sample = sampleFree(session, packet);

            if (!sample.ok) {
                note("sample " + index + " failed (" + sample.stage + ": " + sample.detail + ")");
                break;
            }

            curve.push(sample.free);

            let movers = "";

            if (baselineCounters !== null) {
                const counters = readAllocationCounters(session, packet);

                if (counters === null) {
                    movers = "read-failed";
                } else {
                    movers = describeCounterMovers(prevCounters, counters);
                    prevCounters = counters;
                    lastCounters = counters;
                }
            }

            note("idle " + index + ": free=" + sample.free.toString(16) +
                " delta=" + (sample.free - baseline.free).toString(16) +
                (movers ? " classes=" + movers : ""));
        }

        const resumed = resumeGameThreads(pausedGame);

        note("resume: threads=" + pausedGame.paused.length +
            " failures=" + resumed.failures.length);

        if (curve.length < 2) {
            note("curve too short to judge; the freeze is off, reboot before the next run");
        } else {
            const first = curve[0];
            const deltas = curve.map(value => value - first);
            const peak = deltas.reduce((left, right) => (right > left ? right : left), 0);

            if (peak <= JITTER_BYTES) {
                note("verdict: FLAT (peak=" + peak.toString(16) +
                    ") -- the refill is the pipeline's own frees, not a frozen-window source");
            } else {
                const chunks = Math.floor(peak / CHUNK_BYTES);
                const seconds = curve.length * SAMPLE_MS / 1000;
                const rate = Math.round(chunks / seconds);

                note("verdict: RISES (peak=" + peak.toString(16) +
                    " ~" + chunks + " chunks over " + seconds.toFixed(1) + " s, ~" + rate +
                    "/s) -- a source the freeze does not cover: the refractory thread or the server");
            }

            note("curve: " + curve.map(value => value.toString(16)).join(","));
        }

        if (baselineCounters !== null && lastCounters !== null) {
            const seconds = curve.length * SAMPLE_MS / 1000;
            const lines = [];

            for (let index = 0; index < Math.min(baselineCounters.length, lastCounters.length); index++) {
                const moved = lastCounters[index] - baselineCounters[index];

                if (moved !== 0) {
                    lines.push("c" + index + "=" + (moved > 0 ? "+" : "") +
                        moved.toString(16) +
                        (seconds > 0 ? " ~" + Math.round(Math.abs(moved) / seconds) + "/s" : ""));
                }
            }

            note("class verdict: " + (lines.length > 0 ? lines.join("  ") :
                "no class counter moved -- the frozen window is class-silent, the deposit is not fed live"));
        }

        /*
         * The thaw sample, one second later: the game's own traffic resumes, and the contrast
         * with the frozen window is the probe's control.
         */
        await waitMs(1000);
        const thaw = sampleFree(session, packet);

        if (thaw.ok) {
            note("thaw free=" + thaw.free.toString(16) +
                " delta-from-baseline=" + (thaw.free - baseline.free).toString(16));

            if (baselineCounters !== null) {
                const thawCounters = readAllocationCounters(session, packet);

                if (thawCounters !== null) {
                    note("thaw classes=" + thawCounters.map(value => value.toString(16)).join(","));
                }
            }
        }

        note("Probe complete.");
    } finally {
        if (session) {
            closeHandle(session);
        }

        freeTrackedAllocations(tracker);
        endAllocationTracking(tracker);
        await log("Cleanup complete.");
    }
}
