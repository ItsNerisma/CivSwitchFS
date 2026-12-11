/*
 * Slab carve detection v2: measure per-open timing via domain sessions.
 *
 * The plain-route probe (openContentStorage → kernel handle) caps at ~33 concurrent storages
 * before a hard freeze (kernel handle table full). The domain route (openDomainObject → domain
 * object ID) bypasses the kernel table: each object is an index in the session's domain table,
 * which holds ~16K entries. This lets us open hundreds of storages to find carve boundaries.
 *
 * Trade-off: domain objects cannot be read with ipcStorageRead (that needs a plain handle).
 * But the reads all return the same NCA game data, so there is no carve signal in the content.
 * The only signal is timing: a slab carve (buddy split + slab init) is heavier than a chunk
 * recycle. performance.now() (sub-ms, confirmed available) wraps each openDomainObject call.
 *
 * Safety: read-only, no write, no commit. 450 storages × 0x1b30 ≈ 3.1 MiB, floor at 0x7E000.
 * Budget auto-computed from starting c5. Cleanup in reverse order. Drift verified.
 *
 * Usage: npm run send -- --entry examples/probe-slab-carve-detect.mjs <console-ip> --save-logs
 */

import coreRuntime from "../src/core/runtime.mjs";
import {log} from "../src/core/logger.mjs";

const {
    allocPage,
    closeHandle,
    closeDomainObjectNow,
    cmifReply,
    openFspSessionDiagnostic,
    prepPacket,
    read32,
    read64,
    sendIPC,
    write16,
} = coreRuntime;

// ----- Constants -----

const PACKET_BYTES = 0x2000;
const CMIF_MAGIC = 0x49434653;
const SFCO_MAGIC = 0x4F434653;
const DOMAIN_HEADER = 0x10;
const DOMAIN_BOX = 0x20;
const DOMAIN_RESULT = 0x28;
const DOMAIN_OBJECT = 0x30;
const COUNTER_COUNT = 16;
const FREE_COUNTER_INDEX = 5;
const C6_INDEX = 6;
const MEMORY_REPORT_CMD = 1009;
const STORAGE_CMD = 200;

const MAX_STORAGES = 450;
const STORAGES_PER_ARENA = 10;        // cmd 200 caps at 10 per session (cmif 0x328e02 on the 11th)
const CHECKPOINT_EVERY = 50;          // c5/c6 checkpoint cadence
const PROBE_FLOOR_BYTES = 0x7E000;    // safety floor
const STORAGE_C5_COST = 0x1b30;       // measured per-open c5 delta

// ----- Timer -----

const timer = typeof performance !== "undefined" && typeof performance.now === "function"
    ? () => performance.now()
    : () => Date.now();

const TIMER_LABEL = typeof performance !== "undefined" && typeof performance.now === "function"
    ? "performance.now"
    : "Date.now";

// ----- Helpers -----

function hex(value) {
    return "0x" + Number(value).toString(16);
}

function signedHex(value) {
    if (value < 0) {
        return "-0x" + Number(-value).toString(16);
    }

    return "0x" + Number(value).toString(16);
}

async function note(message) {
    await log(message);
}

// ----- Domain plumbing -----

function openDomainRoot(session, packet) {
    prepPacket(packet, 5, 8, [[16, CMIF_MAGIC], [24, 0], [32, 0]]);

    const transport = Number(sendIPC(session, packet)) >>> 0;

    if (transport !== 0) {
        return {ok: false, stage: "transport", transport};
    }

    const magic = Number(read32(packet + BigInt(DOMAIN_HEADER))) >>> 0;

    if (magic !== SFCO_MAGIC) {
        return {ok: false, stage: "magic"};
    }

    const reply = cmifReply(packet);

    if (reply.result !== 0) {
        return {ok: false, stage: "result", result: reply.result};
    }

    const start = Number(reply.data);

    if (!Number.isInteger(start) || start < DOMAIN_HEADER || start + 4 > PACKET_BYTES) {
        return {ok: false, stage: "bounds"};
    }

    const root = Number(read32(packet + BigInt(start))) >>> 0;

    if (root === 0) {
        return {ok: false, stage: "empty"};
    }

    return {ok: true, root};
}

function openDomainObject(session, root, cmd, packet) {
    prepPacket(packet, 4, 12, [[16, 1], [18, 0x10], [20, root], [32, CMIF_MAGIC], [40, cmd]]);
    write16(packet + 0x12n, 16n);

    const transport = Number(sendIPC(session, packet)) >>> 0;

    if (transport !== 0) {
        return {ok: false, transport, result: 0, object: 0};
    }

    const magic = Number(read32(packet + BigInt(DOMAIN_BOX))) >>> 0;

    if (magic !== SFCO_MAGIC) {
        return {ok: false, transport, result: 0xFFFFFFFF, object: 0};
    }

    const result = Number(read32(packet + BigInt(DOMAIN_RESULT))) >>> 0;
    const count = Number(read32(packet + BigInt(DOMAIN_HEADER))) >>> 0;
    const object = Number(read32(packet + BigInt(DOMAIN_OBJECT))) >>> 0;

    return {ok: result === 0 && count === 1 && object !== 0, transport, result, object};
}

function createArena(packet) {
    const session = openFspSessionDiagnostic(packet);

    if (session.handle === 0) {
        return {ok: false, stage: "session-" + session.step};
    }

    const root = openDomainRoot(session.handle, packet);

    if (!root.ok) {
        closeHandle(session.handle);
        return {ok: false, stage: "domain-" + root.stage};
    }

    return {ok: true, session: session.handle, root: root.root, objects: []};
}

// ----- Counters -----

function sampleCounters(session, packet) {
    let last = null;

    for (let pass = 0; pass < 2; pass++) {
        prepPacket(packet, 4, 8, [[16, CMIF_MAGIC], [24, MEMORY_REPORT_CMD]]);

        const transport = Number(sendIPC(session, packet)) >>> 0;

        if (transport !== 0) {
            return {ok: false, stage: "transport"};
        }

        const reply = cmifReply(packet);

        if (reply.result !== 0) {
            return {ok: false, stage: "result"};
        }

        const start = Number(reply.data);

        if (!Number.isInteger(start) || start + COUNTER_COUNT * 8 > PACKET_BYTES) {
            return {ok: false, stage: "bounds"};
        }

        const counters = [];

        for (let index = 0; index < COUNTER_COUNT; index++) {
            counters.push(Number(read64(packet + BigInt(start + index * 8))));
        }

        last = {ok: true, counters};
    }

    return last;
}

// ----- Main -----

export async function run() {
    await note("CARVE4 start — domain-route slab carve detection");
    await note("CARVE4 timer=" + TIMER_LABEL);

    const packet = allocPage(PACKET_BYTES);
    const counterPacket = allocPage(PACKET_BYTES);

    if (!packet || !counterPacket) {
        await note("CARVE4 could not allocate buffers");
        return;
    }

    // ----- Reader session for counters -----

    const reader = openFspSessionDiagnostic(packet);

    if (reader.handle === 0) {
        await note("CARVE4 reader session refused at " + reader.step);
        return;
    }

    const startCounters = sampleCounters(reader.handle, counterPacket);

    if (!startCounters.ok) {
        await note("CARVE4 start counter read failed (" + startCounters.stage + ")");
        closeHandle(reader.handle);
        return;
    }

    const startC5 = startCounters.counters[FREE_COUNTER_INDEX];
    const startC6 = startCounters.counters[C6_INDEX];

    await note("CARVE4 start c5=" + hex(startC5) + " c6=" + hex(startC6));

    // Budget: how many storages before the floor?
    const budget = startC5 - PROBE_FLOOR_BYTES;
    const maxSafe = Math.floor(budget / STORAGE_C5_COST);
    const storageTarget = Math.min(MAX_STORAGES, maxSafe);

    if (storageTarget < 50) {
        await note("CARVE4 not enough budget: maxSafe=" + maxSafe + " aborting");
        closeHandle(reader.handle);
        return;
    }

    await note("CARVE4 plan: storages=" + storageTarget + " maxSafe=" + maxSafe);

    // ----- First arena -----

    const arenas = [];
    let arena = createArena(packet);

    if (!arena.ok) {
        await note("CARVE4 first arena refused: " + arena.stage);
        closeHandle(reader.handle);
        return;
    }

    arenas.push(arena);

    await note("CARVE4 arena 1 ready");

    // ----- Measurement loop -----

    const openTimes = [];
    const checkpoints = [];
    let totalOpened = 0;
    let stopReason = "complete";

    for (let i = 0; i < storageTarget; i++) {

        // ----- Arena rotation -----

        if (arena.objects.length >= STORAGES_PER_ARENA) {
            arena = createArena(packet);

            if (!arena.ok) {
                stopReason = "arena-refused";
                await note("CARVE4 arena refused at i=" + i + " stage=" + arena.stage);
                break;
            }

            arenas.push(arena);
            await note("CARVE4 arena " + arenas.length + " at i=" + i);
        }

        // ----- c5 checkpoint (outside the timing window) -----

        let cpText = "";

        if (i % CHECKPOINT_EVERY === 0) {
            const sample = sampleCounters(reader.handle, counterPacket);

            if (sample.ok) {
                checkpoints.push({
                    index: i,
                    c5: sample.counters[FREE_COUNTER_INDEX],
                    c6: sample.counters[C6_INDEX],
                });
                cpText = " c5=" + hex(sample.counters[FREE_COUNTER_INDEX]) +
                    " c6=" + hex(sample.counters[C6_INDEX]);
            }
        }

        // ----- Timed open -----

        const t0 = timer();
        const obj = openDomainObject(arena.session, arena.root, STORAGE_CMD, packet);
        const t1 = timer();

        if (!obj.ok) {
            stopReason = "open-refused";
            await note("CARVE4 s" + i + " open-refused result=" + hex(obj.result) +
                " transport=" + hex(obj.transport) + cpText);
            break;
        }

        arena.objects.push(obj.object);
        openTimes.push(t1 - t0);
        totalOpened++;

        // ----- Per-iteration log -----

        await note("CARVE4 s" + i + " " + (t1 - t0).toFixed(2) + "ms" + cpText);
    }

    // Final checkpoint
    const finalSample = sampleCounters(reader.handle, counterPacket);

    if (finalSample.ok) {
        checkpoints.push({
            index: totalOpened,
            c5: finalSample.counters[FREE_COUNTER_INDEX],
            c6: finalSample.counters[C6_INDEX],
        });
    }

    // ----- Analysis -----

    await note("CARVE4 measurement done: opened=" + totalOpened + " stop=" + stopReason +
        " arenas=" + arenas.length);

    if (totalOpened > 10) {
        const sorted = openTimes.slice().sort((a, b) => a - b);
        const mean = openTimes.reduce((sum, t) => sum + t, 0) / openTimes.length;
        const median = sorted[Math.floor(sorted.length / 2)];
        const max = sorted[sorted.length - 1];
        const min = sorted[0];
        const variance = openTimes.reduce((sum, t) => sum + (t - mean) * (t - mean), 0) / openTimes.length;
        const stddev = Math.sqrt(variance);
        const spikeThreshold = mean + 2 * stddev;

        await note("CARVE4 timing: mean=" + mean.toFixed(2) + "ms median=" + median.toFixed(2) +
            "ms min=" + min.toFixed(2) + "ms max=" + max.toFixed(2) +
            "ms stddev=" + stddev.toFixed(2) + "ms spike-threshold=" + spikeThreshold.toFixed(2) + "ms");

        // Identify spikes
        const spikeIndices = [];

        for (let i = 0; i < openTimes.length; i++) {
            if (openTimes[i] > spikeThreshold) {
                spikeIndices.push(i);
            }
        }

        await note("CARVE4 spikes: count=" + spikeIndices.length +
            " indices=[" + spikeIndices.join(",") + "]");

        // Top 10 slowest opens
        const indexed = openTimes.map((t, i) => ({i, t}));
        indexed.sort((a, b) => b.t - a.t);
        const top10 = indexed.slice(0, 10).map(e => "s" + e.i + "=" + e.t.toFixed(2)).join(" ");
        await note("CARVE4 top10: " + top10);

        if (spikeIndices.length >= 2) {
            const intervals = [];

            for (let j = 1; j < spikeIndices.length; j++) {
                intervals.push(spikeIndices[j] - spikeIndices[j - 1]);
            }

            await note("CARVE4 spike-intervals: [" + intervals.join(",") + "]");

            // Mode of intervals = candidate P
            const freq = {};

            for (const gap of intervals) {
                if (freq[gap] === undefined) {
                    freq[gap] = 0;
                }

                freq[gap]++;
            }

            let modeGap = 0;
            let modeCount = 0;

            for (const [gap, count] of Object.entries(freq)) {
                if (count > modeCount) {
                    modeCount = count;
                    modeGap = Number(gap);
                }
            }

            if (modeCount >= 2) {
                await note("CARVE4 candidate P=" + modeGap +
                    " (interval mode, seen " + modeCount + " times)");
                await note("CARVE4 candidate F=" + spikeIndices[0] +
                    " (index of first spike = initial free chunks)");
            } else {
                await note("CARVE4 no consistent interval — spikes may be noise");
            }
        }
    }

    // Checkpoints
    for (const cp of checkpoints) {
        await note("CARVE4 checkpoint i=" + cp.index + " c5=" + hex(cp.c5) + " c6=" + hex(cp.c6));
    }

    // ----- Cleanup -----

    await note("CARVE4 cleanup: arenas=" + arenas.length + " storages=" + totalOpened);

    for (let ai = arenas.length - 1; ai >= 0; ai--) {
        const a = arenas[ai];
        let failures = 0;

        for (let oi = a.objects.length - 1; oi >= 0; oi--) {
            if (Number(closeDomainObjectNow(a.session, a.objects[oi], packet)) >>> 0 !== 0) {
                failures++;
            }
        }

        closeHandle(a.session);
        await note("CARVE4 arena " + (ai + 1) + " closed: objects=" + a.objects.length +
            " failures=" + failures);
    }

    // ----- Drift -----

    const endCounters = sampleCounters(reader.handle, counterPacket);

    if (endCounters.ok) {
        const endC5 = endCounters.counters[FREE_COUNTER_INDEX];
        const endC6 = endCounters.counters[C6_INDEX];

        await note("CARVE4 drift c5: start=" + hex(startC5) + " end=" + hex(endC5) +
            " delta=" + signedHex(endC5 - startC5));
        await note("CARVE4 drift c6: start=" + hex(startC6) + " end=" + hex(endC6) +
            " delta=" + signedHex(endC6 - startC6));
    } else {
        await note("CARVE4 drift: end counter read failed");
    }

    closeHandle(reader.handle);
    await note("CARVE4 done");
}
