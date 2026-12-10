/*
 * A1 probe v2: does fsp-srv serve cmd-2 lights from SEVERAL sessions in parallel?
 * v1 answered "no" three times (795-811 ms for 2 x 32 lights against 412-420 ms for
 * 1 x 32: ratio 1.91-1.94, i.e. ~96-97% of the serial time). v1 could not tell WHY:
 * the two frames were pinned to the same core, so the serialization could be the client
 * scheduler or the server. v2 settles it in ONE boot with four arms:
 *
 *   A   32 lights on session 0, one frame                              -> tA
 *   B   32 on session 1 AND 32 on session 2, SAME core, launched
 *       together, both joined                                          -> tB
 *   C   32 on session 3 AND 32 on session 4, SPLIT cores (core-1),
 *       each lane pinned with an explicit single-core MASK
 *       (pinWorkerToCore, svc #0x0F) before start, launched together,
 *       both joined                                                    -> tC
 *   A'  32 lights on session 5, one frame (drift control)              -> tA2
 *
 * ratioX = tX / ((tA + tA2) / 2), where tX carries TWO batches: 1.0 = overlapped,
 * 2.0 = back to back. Speedup shown as 2/ratio.
 *
 *   ratioC >= 1.7          the SERVER serializes (same core or not) -> mechanism
 *                          is the shared internal file_io session; A1 is dead, A3 only.
 *   ratioC <= 1.3 and
 *   ratioB >= 1.7          the CLIENT scheduler / core contention serializes: cross-core
 *                          sharding would work, A1 could be revived with N cores.
 *   both <= 1.3            both overlap (contradicts v1: treat as ambiguous, rerun).
 *
 * The c5 delta is printed per arm: it must stay ~0x1C41 per opened light (v1 measured
 * 0x1C41 on all three runs, stable across heap states). A delta near 0 means the lights
 * were served hot and the arm measured nothing; above ~0x1C48 a page carve entered the
 * timing.
 *
 * Usage: npm run send -- --entry examples/probe-a1-parallel-lights.mjs <console-ip> --save-logs
 * Status: v1 executed 3x on 2026-12-10 (serial); v2 written 2026-12-10, NOT executed.
 */

import coreRuntime from "../src/core/runtime.mjs";
import {log} from "../src/core/logger.mjs";

const {
    allocPage,
    beginAllocationTracking,
    borrowThreadScheduling,
    buildRawFrame,
    call_rop,
    closeDomainObjectNow,
    closeHandle,
    closeRawThread,
    cmifReply,
    createRawWorker,
    endAllocationTracking,
    findSvcSetCoreMask,
    frameArgSlot,
    freeTrackedAllocations,
    GADGET_MEMCPY,
    IPC_SEND_DISPATCHER,
    openFspSession,
    pinWorkerToCore,
    prepPacket,
    RAW_THREAD_STACK_SIZE,
    read32,
    read64,
    sendIPC,
    startRawWorker,
    waitRawThread,
    write16,
    write64
} = coreRuntime;

const PACKET_BYTES = 0x2000;
const CMIF_MAGIC = 0x49434653;
const SFCO_MAGIC = 0x4F434653;
const MEMORY_REPORT_CMD = 1009;
const COUNTER_COUNT = 16;
const FREE_COUNTER_INDEX = 5;

const DOMAIN_HEADER = 0x10;
const DOMAIN_OBJECT = 0x30;
const DOMAIN_RESULT = 0x28;

const LIGHT_CMD = 2;
const TEMPLATE_STRIDE = 0x80;
const BATCH_LIGHTS = 32;
const WAIT_TIMEOUT_NS = 5000000000n;

/* One session per arm lane, plus the counter session. Seven sessions, under the ~10 cap. */
const SESSION_COUNT = 6;

export async function run() {
    note("==============================");
    note("A1 probe v2: same-core vs split-core parallel cmd-2 lights");
    note("==============================");

    const tracker = beginAllocationTracking();

    if (!tracker) {
        note("FATAL: could not initialize allocation tracking.");
        return;
    }

    const packet = allocPage(PACKET_BYTES);

    if (!packet) {
        note("FATAL: could not allocate the packet buffer.");
        return;
    }

    const scheduling = borrowThreadScheduling();

    if (!scheduling) {
        note("FATAL: could not borrow raw-thread scheduling.");
        return;
    }

    note("scheduling: priority=" + scheduling.priority + " core=" + scheduling.core);
    note("pin svc: " + hex(findSvcSetCoreMask()));

    const reader = openFspSession();
    const sessions = [];

    if (!reader) {
        note("FATAL: could not open the counter session.");
        return;
    }

    try {
        for (let index = 0; index < SESSION_COUNT; index++) {
            const session = openFspSession();

            if (!session) {
                note("FATAL: could not open session " + index);
                return;
            }

            const root = openDomainRoot(session, packet);

            if (!root.ok) {
                note("FATAL: session " + index + " root: " + root.stage + " " + root.detail);
                return;
            }

            sessions.push({session, root: root.root});
            note("session " + index + ": handle=" + hex(session) + " root=" + hex(root.root));
        }

        note("baseline free=" + freeText(sampleFree(reader, packet)));

        const a = runArm([sessions[0]], [scheduling.core], packet, scheduling,
                         0, "A", reader);
        noteArm("A", a);

        const b = runArm([sessions[1], sessions[2]],
                         [scheduling.core, scheduling.core], packet, scheduling,
                         1, "B (same core)", reader);
        noteArm("B", b);

        const c = runArm([sessions[3], sessions[4]],
                         [scheduling.core, scheduling.core - 1], packet, scheduling,
                         2, "C (split core)", reader);
        noteArm("C", c);

        const a2 = runArm([sessions[5]], [scheduling.core], packet, scheduling,
                          3, "A'", reader);
        noteArm("A'", a2);

        if (!a || !b || !c || !a2) {
            note("RESULT: incomplete, no ratio.");
            return;
        }

        const single = (a.ms + a2.ms) / 2;
        const ratioB = single > 0 ? b.ms / single : 0;
        const ratioC = single > 0 ? c.ms / single : 0;

        note("---- VERDICT ----");
        note("single=" + a.ms + "ms (A " + a.ms + " / A' " + a2.ms + ")");
        note("B same core: " + b.ms + "ms for 2 x " + BATCH_LIGHTS +
             " -> ratio " + ratioB.toFixed(2) + " (speedup ~" + (2 / ratioB).toFixed(2) + "x)");
        note("C split core: " + c.ms + "ms for 2 x " + BATCH_LIGHTS +
             " -> ratio " + ratioC.toFixed(2) + " (speedup ~" + (2 / ratioC).toFixed(2) + "x)");
        note("per-light: A=" + signedHex(a.perLight) + " B=" + signedHex(b.perLight) +
             " C=" + signedHex(c.perLight) + " A'=" + signedHex(a2.perLight));

        if (!c.splitOk) {
            note("VERDICT: SPLIT UNAVAILABLE — svcCreateThread refused core " +
                 (scheduling.core - 1) + "; can't separate scheduler from server.");
        } else if (ratioC >= 1.7) {
            note("VERDICT: SERVER-SERIALIZED even across cores — the shared internal " +
                 "file_io session is the wall; A1 is dead, A3 only.");
        } else if (ratioB >= 1.7 && ratioC <= 1.3) {
            note("VERDICT: CLIENT-SCHEDULED — same-core serializes, cross-core overlaps; " +
                 "A1 could be revived by sharding across cores.");
        } else if (ratioB <= 1.3 && ratioC <= 1.3) {
            note("VERDICT: BOTH OVERLAP (" + ratioB.toFixed(2) + "/" + ratioC.toFixed(2) +
                 ") — contradicts v1, rerun before trusting it.");
        } else {
            note("VERDICT: AMBIGUOUS (B " + ratioB.toFixed(2) + " / C " + ratioC.toFixed(2) +
                 ") — rerun, or raise BATCH_LIGHTS to 64.");
        }
    } finally {
        for (const entry of sessions) {
            closeDomainObjectNow(entry.session, entry.root, packet);
            closeHandle(entry.session);
        }

        closeHandle(reader);
        freeTrackedAllocations(tracker);
        endAllocationTracking(tracker);
    }
}

/*
 * One arm: `lanes` sessions, one native batch frame per lane, `BATCH_LIGHTS` lights each,
 * lane i pinned to `cores[i]`. With one lane the frame is launched and joined like the
 * coarse drain; with two lanes the frames are launched back to back and joined together,
 * which is the whole point. `splitOk` is false when the second lane's svcCreateThread
 * refused its core, so the verdict does not read that arm as a result.
 */
function runArm(lanes, cores, packet, scheduling, laneIndex, label, reader) {
    const workers = [];

    for (let lane = 0; lane < lanes.length; lane++) {
        const templates = allocPage(BATCH_LIGHTS * TEMPLATE_STRIDE);
        const working = allocPage(PACKET_BYTES);
        const results = allocPage(BATCH_LIGHTS * 16);
        const waitBuf = allocPage(0x100);

        if (!templates || !working || !results || !waitBuf) {
            note(label + ": could not allocate the frame buffers");
            return null;
        }

        buildTemplates(templates, lanes[lane].root);

        const worker = makeBatchOpenWorker(working, templates, results, scheduling,
                                           cores[lane], laneIndex + lane);

        if (!worker) {
            note(label + ": could not build lane " + lane + " frame");
            return null;
        }

        workers.push({worker, session: lanes[lane].session, results, waitBuf});
    }

    const before = sampleFree(reader, packet);
    const startedAt = Date.now();

    const launched = workers.map(entry => launchWaveWorker(entry.worker, entry.session));

    let joinOk = true;
    let splitOk = true;
    const pins = launched.map(entry => (entry && entry.pinRc !== undefined ? entry.pinRc : null));

    for (let index = 0; index < launched.length; index++) {
        if (!launched[index] || !launched[index].handle || launched[index].rc) {
            note(label + ": lane " + index + " create failed, rc=" +
                 hex(launched[index] ? launched[index].rc : 0xFFFFFFFF));

            joinOk = false;

            if (index > 0) {
                splitOk = false;
            }

            continue;
        }

        const joined = Number(waitRawThread(launched[index].handle, WAIT_TIMEOUT_NS,
                                            workers[index].waitBuf)) >>> 0;

        if (joined !== 0) {
            note(label + ": lane " + index + " did not join, rc=" + hex(joined));
            joinOk = false;
        }

        closeRawThread(launched[index].handle);
    }

    const ms = Date.now() - startedAt;
    const after = sampleFree(reader, packet);

    let opened = 0;
    let failed = 0;

    for (const entry of workers) {
        for (let index = 0; index < BATCH_LIGHTS; index++) {
            const reply = parseLightResult(entry.results, index);

            if (reply.ok) {
                opened++;
            } else {
                failed++;
            }
        }
    }

    const delta = before.ok && after.ok ? before.free - after.free : null;

    return {
        ms,
        opened,
        failed,
        joinOk,
        splitOk,
        pins,
        delta,
        perLight: delta !== null && opened > 0 ? Math.round(delta / opened) : null
    };
}

function noteArm(label, arm) {
    if (!arm) {
        note(label + ": no result");
        return;
    }

    note(label + ": " + arm.ms + "ms, opened=" + arm.opened + "/" +
        (arm.opened + arm.failed) + ", delta=" + signedHex(arm.delta) +
        ", per-light=" + signedHex(arm.perLight) +
        (arm.joinOk ? "" : " (JOIN FAILED)") +
        (arm.splitOk ? "" : " (SPLIT UNAVAILABLE)") +
        " pins=" + (arm.pins || []).map(rc => (rc === null ? "?" : hex(rc))).join(","));
}

// ----- the light frame, copied from examples/probe-solver.mjs (same wire, same law) -----

function buildDomainOpenTemplate(slot, root) {
    prepPacket(slot, 4, 12, [
        [16, 1], [18, 0x10], [20, root],
        [32, CMIF_MAGIC], [40, LIGHT_CMD]
    ]);
    write16(slot + 0x12n, 16n);
}

function buildTemplates(base, root) {
    for (let index = 0; index < BATCH_LIGHTS; index++) {
        buildDomainOpenTemplate(base + BigInt(index * TEMPLATE_STRIDE), root);
    }
}

function waveSend(packet) {
    return {fn: IPC_SEND_DISPATCHER, args: [0n, packet, 0x1000n, 0n]};
}

function makeBatchOpenWorker(working, templates, results, scheduling, core, _index) {
    const steps = [];

    for (let slot = 0; slot < BATCH_LIGHTS; slot++) {
        const template = templates + BigInt(slot * TEMPLATE_STRIDE);
        const idSlot = results + BigInt(slot * 16);
        const resultSlot = results + BigInt(slot * 16 + 8);

        steps.push({fn: GADGET_MEMCPY,
            args: [working, template, BigInt(TEMPLATE_STRIDE), 0n]});
        steps.push(waveSend(working));
        steps.push({fn: GADGET_MEMCPY,
            args: [idSlot, working + BigInt(DOMAIN_OBJECT), 8n, 0n]});
        steps.push({fn: GADGET_MEMCPY,
            args: [resultSlot, working + BigInt(DOMAIN_RESULT), 8n, 0n]});
    }

    const sends = steps
        .map((step, at) => (step.fn === IPC_SEND_DISPATCHER ? at : -1))
        .filter(at => at >= 0);

    /* Same priority for every lane: the wave's proven configuration (WAVE_PRIORITY_STEP=0
     * when WAVE_ORDERED_PRIORITIES is off). svcCreateThread gets the BASE core (a safe
     * ideal_core); the lane's real core is forced afterwards with a single-core mask, so a
     * refused ideal_core cannot lose the lane before the pin. */
    return makeWaveWorker(steps, sends, {
        priority: scheduling.priority,
        core: scheduling.core,
        targetCore: core
    });
}

function makeWaveWorker(steps, sendIndexes, scheduling) {
    const built = buildRawFrame(steps);

    const worker = {
        frame: built.frame,
        size: built.size,
        count: built.count,
        scheduling,
        targetCore: scheduling.targetCore === undefined ? scheduling.core : scheduling.targetCore,
        backup: allocPage(built.size),
        stack: allocPage(RAW_THREAD_STACK_SIZE),
        handleBuf: allocPage(0x10),
        handleSlots: sendIndexes.map(at =>
            frameArgSlot(built.frame, built.count, at, 0))
    };

    if (!worker.frame || !worker.backup || !worker.stack || !worker.handleBuf) {
        note("FATAL: could not allocate a worker frame");
        return null;
    }

    call_rop(GADGET_MEMCPY, worker.backup, worker.frame, BigInt(built.size));

    return worker;
}

function launchWaveWorker(worker, handle) {
    call_rop(GADGET_MEMCPY, worker.frame, worker.backup, BigInt(worker.size));

    worker.handleSlots.forEach((slot) => {
        write64(slot, BigInt(handle));
    });

    const raw = createRawWorker(worker.frame, worker.scheduling,
                                {stack: worker.stack, handleBuf: worker.handleBuf});

    /*
     * Force the lane onto its core with svcSetThreadCoreMask (mask = 1 << core), not just
     * the ideal_core hint passed to svcCreateThread. The wave's setup already proves the
     * #0x0F wrapper scan works on this build; a failed pin is reported, not hidden.
     */
    if (raw && raw.handle) {
        raw.pinRc = pinWorkerToCore(raw.handle, worker.targetCore);
    }

    startRawWorker(raw);

    return raw;
}

function parseLightResult(results, index) {
    const objectId = Number(read64(results + BigInt(index * 16))) >>> 0;
    const result = Number(read64(results + BigInt(index * 16 + 8))) >>> 0;

    return {ok: result === 0 && objectId !== 0, object: objectId, result};
}

// ----- wire helpers -----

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

function sampleFree(session, packet) {
    prepPacket(packet, 4, 8, [[16, CMIF_MAGIC], [24, MEMORY_REPORT_CMD]]);

    const transport = Number(sendIPC(session, packet)) >>> 0;

    if (transport !== 0) {
        return failure("transport", "transport=" + hex(transport));
    }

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
        counters.push(Number(read64(packet + BigInt(start + index * 8))) >>> 0);
    }

    return {ok: true, free: counters[FREE_COUNTER_INDEX], counters};
}

// ----- small helpers -----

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
