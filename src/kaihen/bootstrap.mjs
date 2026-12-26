// kaiHEN port — the bootstrap NRO: 432-byte argument block (start-hen.cjs
// layout), the image build (bootstrap.bin + Civ7 trywait adapter), launch on
// a raw thread through the RO frontend, and the startup-record readback.

import runtime from "../core/runtime.mjs";
import {check, khLog, hex, readU64LE, readU32LE, readNative,
    writeNative, writeU64LE, arenaAlloc,
    HEN_TITLE, RO_TITLE}
    from "./state.mjs";
import {buildNroImage, tryWaitAdapterBytes, runNroOnRawThread} from "./ro.mjs";
import {readFs, armEndpoint} from "./endpoint.mjs";
import {copyLoaderRoot, exportHandle} from "./objects.mjs";
import {openCodeFileSystem} from "./codefs.mjs";

// thread-code.json (game SDK).
export const PTHREAD = {
    create: 0x142180, join: 0x142480, tryWait: 0x137110,
    handleForm: "tagged", tagMask: 7
};

const ARG_BYTES = 432;

// The disposable health probe copies the loader root again and opens a CodeFS
// on the copy before the NRO starts (about half a second plus log lines). Keep
// it opt-in for diagnostics; the bootstrap record below is the real verdict.
const BOOTSTRAP_HEALTH_PROBE = globalThis.__KH_HEALTH_PROBE === true;
const BOOTSTRAP_TRACE = globalThis.__KH_BOOT_TRACE !== false;
const BOOTSTRAP_OPERATION_NAMES = {
    1: "begin", 2: "park", 3: "launch", 4: "mount", 5: "exchange",
    6: "restore", 7: "join", 8: "start", 9: "connect", 10: "complete",
    11: "package", 12: "game-config", 13: "handles0", 14: "handles1",
    15: "game-start", 16: "policy", 17: "write-pkg", 18: "plugin-scan",
    19: "plugin-pkg", 20: "plugin-lookup", 21: "plugin-handoff",
    22: "plugin-ready"
};

function formatBootstrapTrace(trace, totalMs) {
    const parts = [];

    for (let index = 0; index < trace.length; index++) {
        const nextMs = index + 1 < trace.length ? trace[index + 1].ms : totalMs;
        const name = BOOTSTRAP_OPERATION_NAMES[trace[index].operation] ||
            "op" + trace[index].operation;
        parts.push(name + "=" + (nextMs - trace[index].ms) + "ms");
    }

    return parts.join(" ");
}

function hexToBytes(text) {
    const out = [];
    for (let i = 0; i + 1 < text.length; i += 2) {
        out.push(parseInt(text.substr(i, 2), 16));
    }
    return out;
}

export async function runBootstrap(context, options = {}) {
    // bootstrap.bin was read from the SD card before prepareDonor converted
    // that session to a domain; no SD path command can run on it here.
    // The required /kaihen/bin/hen/main path was checked by checkSdFiles
    // before any stage ran.
    const bootstrapFile = context.bootstrapFile;
    check(bootstrapFile && Array.isArray(bootstrapFile.bytes) &&
        bootstrapFile.bytes.length > 0,
          "bootstrap.bin was not preloaded before the SD donor conversion");

    // The bootstrap's first fs op (SdReader/SdWriter::begin) is cmd 18
    // (OpenSdCardFileSystem) on the fs_root session (arg 296). The plain root
    // already answered cmd 18 for the SD session opened earlier in this run,
    // so reuse it directly instead of cloning and probing a second root.
    check(context.fsRootPlain && context.fsRootPlainProven,
          "the plain fs root has not been proven for OpenSdCardFileSystem");
    context.bootstrapFsRoot = context.fsRootPlain;
    let text = bootstrapFile.bytes;
    check(text.length <= 0xff80,
          "bootstrap.bin exceeds the NRO text segment: " + text.length);

    // Append the Civ7 trywait adapter after the unmodified text.
    const adapterOffset = (text.length + 15) & ~15;
    const adapter = tryWaitAdapterBytes(Number(sdk_base) + PTHREAD.tryWait);
    const padded = text.concat(new Array(adapterOffset - text.length).fill(0));
    text = padded.concat(adapter);
    context.tryWaitAdapter = {offset: adapterOffset,
        target: Number(sdk_base) + PTHREAD.tryWait};

    const image = buildNroImage(text);
    check(image.length === 0x12000, "NRO image size differs");

    const args = await buildBootstrapArgs(context, options);
    const argsAddress = arenaAlloc(context, ARG_BYTES + 0x40, "bootstrap-args");
    context.bootstrapArgsAddress = Number(argsAddress);

    if (!(context.ep && context.ep.armed)) {
        await armEndpoint(context);
    }

    // The PP negotiation (SetCurrentProcess + copy-session probe/code-open)
    // moved to the loader-copy stage: fresh state, and the late-bootstrap
    // variant hit a heap-state flip where context.ep read armed and unarmed
    // with no intervening await (runs 119-127).

    // SessionClosed discipline (second opinion, runs 160+): 0xF601 is
    // kernel SessionClosed (module 1, description 123 — NOT Busy; Busy is
    // 0xF401, and 0xE401 = InvalidHandle confirmed the encoding). fs
    // closes a session when a request errors before its handler (sf_hipc
    // server manager R_CATCH_ALL -> CloseSessionImpl), so any malformed
    // send on the copy closes it for the NRO too — the SDK dispatcher's
    // 0x25A0B on those sends is the closed-session rejection. The author's
    // flow sends NOTHING on the copy between creation and the NRO's op-16,
    // and run139 (docked, pre-play-free) matched it. Our pre-play gate
    // (runs 142-159) closed the session ourselves. The original copy is
    // now never probed: read-only health checks only, and ONE disposable
    // minted copy absorbs the probe (the CC-open shape, result=0 on every
    // boot since run 74).
    if (BOOTSTRAP_HEALTH_PROBE) {
        const lrow = context.bound.rows.find(r => r.domain === context.loaderRoot.domain);
        const rowState = lrow ? Number(readU32LE(await readFs(context, lrow.address + 0x40, 4), 0)) : -1;
        const donor = context.donorRow;
        const donorRefs = donor ? Number(readU32LE(await readFs(context, donor.object + 0x38, 4), 0)) : -1;
        const donorVptrOk = donor ? Number(readU64LE(await readFs(context, donor.object, 8), 0)) === donor.vptr
            : false;
        await khLog("BS-health row state=" + rowState +
            " donorRefs=" + donorRefs + " donorVptrOk=" + donorVptrOk +
            " original copy=" + hex(context.loaderCopy.handle));
        const original = context.loaderCopy;
        const savedCodefs = context.codefs;
        try {
            const disposable = await copyLoaderRoot(context, {mint: true});
            await khLog("BS-disposable copy " + hex(disposable));
            const probe = openCodeFileSystem(context, disposable, RO_TITLE);
            runtime.closeHandle(probe.handle);
            await khLog("BS-disposable probe OK (CC shape, result=0) — " + "session class alive; the NRO runs on the untouched " +
                "original");
        } catch (probeError) {
            await khLog("BS-disposable probe failed: " +
                (probeError && probeError.message ? probeError.message :
                    probeError) + " — running the NRO on the untouched " + "original regardless (its verdict is the truth)");
        } finally {
            context.loaderCopy = original;
            context.codefs = savedCodefs;
        }
    }

    const traceStartedAt = Date.now();
    const trace = [];
    let lastOperation = 0;
    let result;
    let nroError = null;

    try {
        result = await runNroOnRawThread(context, image, argsAddress,
                                         args.bytes, {
                                             waitMs: options.waitMs || 90000,
                                             patchArgs: async (address, destination) => {
                                                 // The ldr:ro session handle joins late; the adapter lives at
                                                 // entry + adapterOffset inside the mapped image.
                                                 args.u32(292, context.ro.handle);
                                                 args.u64(272, Number(destination) + 0x80 +
                    context.tryWaitAdapter.offset);
                                                 writeNative(address, args.bytes);
                                             },
                                             onPoll: () => {
                                                 if (!BOOTSTRAP_TRACE) {
                                                     return;
                                                 }

                                                 let operation = 0;

                                                 try {
                                                     const bytes = readNative(argsAddress + 408n, 4);

                                                     if (bytes.length >= 4) {
                                                         operation = readU32LE(bytes, 0);
                                                     }
                                                 } catch {
                                                     // Trace sampling must never abort the bootstrap.
                                                 }

                                                 if (operation !== 0 && operation !== lastOperation) {
                                                     lastOperation = operation;
                                                     trace.push({ms: Date.now() - traceStartedAt, operation});
                                                     const name = BOOTSTRAP_OPERATION_NAMES[operation] ||
                                                         "op" + operation;
                                                     return khLog("bootstrap: " + name);
                                                 }
                                             }
                                         });
    } catch (error) {
        nroError = error;
    }

    const nroElapsedMs = Date.now() - traceStartedAt;

    if (BOOTSTRAP_TRACE && trace.length) {
        await khLog("BOOT-TRACE (" + nroElapsedMs + "ms): " +
            formatBootstrapTrace(trace, nroElapsedMs));
    }

    if (nroError) {
        throw nroError;
    }

    // The bootstrap published its record at args+408 — read it BEFORE any
    // return-value check so a failure names the failing operation.
    const recordBytes = readNative(argsAddress + 408n, 24);
    const record = {
        operation: readU32LE(recordBytes, 0),
        result: readU32LE(recordBytes, 4),
        pid: readU64LE(recordBytes, 8).toString(),
        gateRestoreResult: readU32LE(recordBytes, 16),
        channelRestoreResult: readU32LE(recordBytes, 20)
    };

    // Author parity (start-hen.cjs:176): the bootstrap's readiness export
    // closes only after the NRO completes.
    if (context.bootstrapReadiness) {
        try {
            runtime.closeHandle(context.bootstrapReadiness.handle);
        } catch { /* already gone */ }
        context.bootstrapReadiness = null;
    }

    check(result.returned === 0,
          "bootstrap returned error " + result.returned);
    check(record.operation === 10,
          "startup operation " + record.operation + " did not reach Complete");
    check(record.result === 0,
          "startup operation " + record.operation + " failed: 0x" +
        record.result.toString(16));
    const gatePending = record.gateRestoreResult === 0xea01;
    check(record.gateRestoreResult === 0 || gatePending,
          "gate restore failed: " + hex(record.gateRestoreResult));
    check(record.channelRestoreResult === 0,
          "channel restore failed: " + hex(record.channelRestoreResult));
    record.gateRestorePending = gatePending;
    context.henStartup = record;
    await khLog("HEN startup record: operation=" + record.operation +
        " result=" + record.result + " pid=" + record.pid +
        " returned=" + result.returned +
        " gateRestore=" + hex(record.gateRestoreResult) +
        " channelRestore=" + hex(record.channelRestoreResult) +
        (gatePending ? " (receipt transferred to HEN)" : ""));
    return record;
}

export async function buildBootstrapArgs(context, _options = {}) {
    const loaderDomain = context.loaderRoot.domain;
    const row = context.bound.rows.find(r => r.domain === loaderDomain);
    const donor = context.donorRow;
    const layout = context.layout;
    const event = context.gateEvent;
    // The bootstrap's gate needs its OWN readiness export: the author's
    // start-hen exports a fresh one ('Native launch Loader readiness',
    // start-hen.cjs:66) after launch.cjs closed the launch's, and closes
    // it only after the NRO completes (:176). Our launch now closes its
    // export at the author's point (run151's "bootstrap args need ..."
    // was this null), so make up a fresh one here.
    let exported = context.loaderServerExport;

    if (!exported) {
        exported = await exportHandle(context, row.receive,
                                      "bootstrap gate readiness");
        context.bootstrapReadiness = exported;
    }

    check(row && donor && event && exported && exported.handle,
          "bootstrap args need the launch session, donor, event, and export");
    check(context.apiWorkers && context.apiWorkers.length === 7,
          "bootstrap args need the seven API workers");

    const bytes = new Array(ARG_BYTES).fill(0);
    const u32 = (offset, value) => {
        bytes[offset] = value & 0xff; bytes[offset + 1] = value >> 8 & 0xff;
        bytes[offset + 2] = value >> 16 & 0xff;
        bytes[offset + 3] = value >>> 24;
    };
    const u64 = (offset, value) => writeU64LE(bytes, offset, BigInt(value));
    const rowVptr = readU64LE(hexToBytes(row.raw), 0);

    u32(0, context.candidateHandle);
    u64(8, context.state.endpoint.dataOffset);              // channel data
    u64(16, context.state.endpoint.dataEntryOffset + 0x20); // pointer field
    // gate: row address, vptr, domain, metadata, request, then 7 waiters.
    u64(24, row.address);
    u64(32, rowVptr);
    u64(40, row.domain);
    u64(48, row.metadata);
    u64(56, row.request);
    layout.waiters.forEach((address, index) => u64(64 + index * 8, address));
    context.apiWorkers.forEach((worker, index) => u32(120 + index * 4, worker.handle));
    [row.receive, row.wait, event.sourceHandle, exported.handle,
        event.read, event.write].forEach((value, index) => u32(148 + index * 4, value));
    // mount: table, loader domain, loader entry index, donor row, title.
    u64(176, layout.table);
    u64(184, loaderDomain);
    u64(192, (context.loaderRoot.entry - layout.table) / 0x30 + 1);
    u64(200, donor.entry);
    u64(208, donor.object);
    u64(216, donor.metadata);
    u64(224, donor.vptr);
    u64(232, HEN_TITLE);
    u32(240, context.pm.shell);
    u64(248, HEN_TITLE);
    u32(256, 0x14);
    bytes[260] = 3;
    u32(244, context.pm.monitor);
    u64(264, Number(sdk_base) + PTHREAD.create);
    u64(272, Number(sdk_base) + PTHREAD.tryWait); // replaced by the adapter
    u64(280, Number(sdk_base) + PTHREAD.join);
    u32(288, context.pm.sm);
    // fsRoot: the session that can actually open the SD (BS-cmd18 probe);
    // the bootstrap issues plain fsp-srv commands (cmd 10/18/51) on it.
    u32(296, context.bootstrapFsRoot || context.fsRootPlain);
    const packagePath = "@Sdcard:/kaihen/bin/hen/exefs.nsp";
    for (let i = 0; i < packagePath.length; i++) {
        bytes[300 + i] = packagePath.charCodeAt(i);
    }
    u32(396, context.fsProcess.handle);
    u32(400, context.notifier.handle);
    u32(404, context.loaderCopy.handle);

    return {bytes, u32, u64};
}
