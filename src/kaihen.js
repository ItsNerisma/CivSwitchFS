// kaiHEN payload — start kaiHEN through CivSwitchFS's promoted session.
//
// Requires: the main CivSwitchFS payload succeeded on this boot
// (globalThis.fsKaihen) and the kaiHEN files are staged on the SD card
// (tools/kaihen.mjs does both). Runs the full chain:
// endpoint → layout → notifier → pm → loader copy → api workers → donor →
// gate test → RO-frontend launch → activate → handoff → ldr:ro → bootstrap.

import coreRuntime from "./core/runtime.mjs";
import {createContext, khLog, hex, check, stageDone,
    stageRecord, arenaSlots, ensureArena, SD_MANIFEST, sdItemPaths}
    from "./kaihen/state.mjs";
import {armEndpoint, readFs, writeFs} from "./kaihen/endpoint.mjs";
import {deriveLayout, findLoaderRoot, readThreadRing} from "./kaihen/layout.mjs";
import {dumpChainState} from "./kaihen/diff.mjs";
import {threadSendProbe} from "./kaihen/threadsend.mjs";
import {spinReadProbe} from "./kaihen/spinread.mjs";
import {sessionBlockProbe} from "./kaihen/sessionblock.mjs";
import {instantSendProbe} from "./kaihen/instant-send.mjs";
import {openNotifier, exportHandle, openInspectionDomain, copyLoaderRoot}
    from "./kaihen/objects.mjs";
import {verifyNativeStubs, openPmSessions} from "./kaihen/pm.mjs";
import {verifyEventCode, prepareApiWorkers}
    from "./kaihen/workers.mjs";
import {prepareDonor, cleanupDonor} from "./kaihen/donor.mjs";
import {openCodeFileSystem, openCodeFileSystemViaDomain, adoptCodeFileSystem,
    captureCodeFile,
    codeDomain, donorDomainRow,
    verifyAdapterTypes, bindSessions} from "./kaihen/codefs.mjs";
import {Gate, prepareGateEvent} from "./kaihen/gate.mjs";
import {launchRoFrontend} from "./kaihen/launch.mjs";
import {activateRoProcess, verifyHandoff} from "./kaihen/activate.mjs";
import {connectRoFrontend} from "./kaihen/ro.mjs";
import {runBootstrap} from "./kaihen/bootstrap.mjs";
import {openSdCard, sdGetEntryType, sdReadFile, sdOpenFile,
    sdFileSize, ensureSdDirectories, removeSdFile, createSdFile,
    sdWriteFileChunk, sdCommit}
    from "./kaihen/sdcard.mjs";
import {readCachedRoNpdm}
    from "./kaihen/npdm-cache.mjs";
import {RO_TITLE, readU64LE, track}
    from "./kaihen/state.mjs";
import {buildCmif, bareSendTransport, cmifSend} from "./kaihen/wire.mjs";
import {retireEndpoint} from "./kaihen/retire.mjs";
import {requestCleanApplicationExit} from "./kaihen/applet.mjs";

const {closeHandle, log} = coreRuntime;

// The state-diff proof dump copies the root again and logs dozens of lines;
// keep it opt-in for differential diagnostics.
const PROOF_DUMP_ENABLED = globalThis.__KH_PROOF_DUMP === true;

// Close the game cleanly once the HEN startup record is verified. The
// retained endpoint stays live for HEN (its FS-memory channel), so it is not
// retired on the success path. Set globalThis.__KH_NO_CLOSE = true to leave
// the game open.
const CLOSE_GAME_AFTER_HEN = globalThis.__KH_NO_CLOSE !== true;

// Materialize staged sink data (from chunk payloads) onto the SD card.
// Files stream from the sink allocation to the SD card in 64 KiB chunks —
// big files never pass through a full-size JS array (heap safety).
function materializeSinkFiles(context) {
    const sink = globalThis.__KH_SINK;
    const manifest = globalThis.__KH_SINK_MANIFEST;

    if (!sink || !manifest || !sink.complete) {
        return false;
    }

    const sd = openSdCard(context);
    for (const file of manifest.files) {
        const base = Number(sink.base) + file.offset;
        const present = sdGetEntryType(context, sd, file.path);

        if (present.transport === 0 && present.result === 0) {
            const existing = sdOpenFile(context, sd, file.path, 1);
            let size = 0n;
            try {
                size = sdFileSize(context, existing);
            } finally {
                closeHandle(existing);
            }

            if (size === BigInt(file.size)) {
                continue;
            }
        }

        ensureSdDirectories(context, sd, file.path);
        removeSdFile(context, sd, file.path);
        createSdFile(context, sd, file.path, file.size);
        const handle = sdOpenFile(context, sd, file.path, 3);
        let wrote = 0;
        try {
            for (let at = 0; at < file.size; at += 0x10000) {
                const size = Math.min(0x10000, file.size - at);
                const chunk = coreRuntime.read_bytes(BigInt(base + at), size);
                sdWriteFileChunk(context, handle, at, chunk);
                wrote += size;
            }
        } finally {
            closeHandle(handle);
        }
        sdCommit(context, sd);
        check(wrote === file.size,
              "staged " + file.path + " wrote " + wrote + " of " + file.size);
    }
    return true;
}

/*
 * SD layout checks. Run mode uses the official layout in SD_MANIFEST and
 * only checks presence; status mode also compares the file sizes sent by
 * tools/kaihen.mjs so the launcher knows what to stage.
 */
async function sdFileStatus(context) {
    const sd = openSdCard(context);
    const manifest = globalThis.__KH_MANIFEST || SD_MANIFEST;
    const out = {};
    for (const [name, item] of Object.entries(manifest)) {
        let found = null;

        for (const candidate of sdItemPaths(item)) {
            const entry = sdGetEntryType(context, sd, candidate);

            if (entry.transport === 0 && entry.result === 0) {
                found = candidate;
                break;
            }
        }

        if (!found) {
            out[name] = {present: false};
            continue;
        }

        const handle = sdOpenFile(context, sd, found, 1);
        try {
            const size = sdFileSize(context, handle);
            out[name] = {present: true, size: size.toString(),
                expected: item.size,
                ok: item.size === undefined || size === BigInt(item.size),
                path: found, legacy: found !== item.path};
        } finally {
            closeHandle(handle);
        }
    }
    return out;
}

async function logSdFileStatus(status) {
    const parts = [];
    for (const [name, item] of Object.entries(status)) {
        if (!item.present) {
            parts.push("SD file " + name + " missing");
            continue;
        }

        if (item.ok) {
            parts.push("SD file " + name + " ok" +
                (item.legacy ? " (legacy " + item.path + ")" : ""));
            continue;
        }

        parts.push("SD file " + name + " size " + item.size +
            " != " + item.expected);
    }

    if (parts.length) {
        await khLog(parts.join("; "));
    }
}

async function checkSdFiles(context) {
    const sd = openSdCard(context);
    const missingRequired = [];
    const missingOptional = [];
    const paths = {};
    const usedLegacy = [];

    for (const [name, item] of Object.entries(SD_MANIFEST)) {
        let found = null;

        for (const candidate of sdItemPaths(item)) {
            const entry = sdGetEntryType(context, sd, candidate);

            if (entry.transport === 0 && entry.result === 0) {
                found = candidate;
                break;
            }
        }

        if (found) {
            paths[name] = found;

            if (found !== item.path) {
                usedLegacy.push({name, path: found, canonical: item.path});
            }

            continue;
        }

        if (item.optional) {
            missingOptional.push(item.path);
        } else {
            missingRequired.push(item.path);
        }
    }
    return {missingRequired, missingOptional, paths, usedLegacy};
}

export async function run() {
    await khLog("=== kaiHEN start for CivSwitchFS (ported by ave) ===");
    const mode = globalThis.__KH_MODE === "status" ? "status" : "run";
    globalThis.__KH_MODE = "run";

    if (mode === "status") {
        // Status mode only needs the promoted session for SD access.
        const state = globalThis.fsKaihen;

        if (!state || !state.domainSession) {
            await khLog("NO SESSION: run the main CivSwitchFS payload first");
            return;
        }

        const context = {state,
            fspSrv: {handle: state.domainSession.handle,
                rootObj: state.domainSession.rootObj},
            candidateHandle: state.candidateHandle, handles: []};
        ensureArena(context);
        arenaSlots(context);
        try {
            await logSdFileStatus(await sdFileStatus(context));
            const sink = globalThis.__KH_SINK;

            if (sink) {
                await khLog("sink " + (sink.complete ? "complete" :
                    sink.wrote + "/" + sink.total));
            }

            const materialized = materializeSinkFiles(context);

            if (materialized) {
                await logSdFileStatus(await sdFileStatus(context));
            }
        } catch (error) {
            await khLog("status failed: " +
                (error && error.message ? error.message : error));
        }
        return;
    }

    const context = createContext();

    // Reclaim handles leaked by earlier evals before opening this run's SD
    // session (status mode leaves its cached SD handle and plain root here).
    // Reclaiming first keeps the fresh SD handle open from the layout check
    // through donor and bootstrap instead of closing it mid-chain.
    ensureArena(context);
    arenaSlots(context);
    const leaked = globalThis.__KH_TRACKED;

    if (Array.isArray(leaked) && leaked.length) {
        let closed = 0;
        for (let i = leaked.length - 1; i >= 0; i--) {
            try {
                await closeHandle(leaked[i].handle); closed++;
            } catch { /* dead handles close with an error; fine */ }
        }
        await khLog("reclaimed " + closed + "/" + leaked.length +
            " leaked handles from a failed run");
    }

    if (globalThis.__KH) {
        globalThis.__KH.sd = null;
    }

    globalThis.__KH_TRACKED = null;

    // Check the official kaiHEN SD layout immediately after promotion. The
    // launch stage consumes the boot, so a missing required file must stop
    // here, before any stage mutates state, with the exact paths to add.
    const sdFiles = await checkSdFiles(context);
    context.sdPaths = sdFiles.paths;

    if (sdFiles.missingRequired.length) {
        await khLog("required kaiHEN files missing on the SD card: " +
            sdFiles.missingRequired.join(", "));
        await khLog("copy the official kaiHEN release's sdcard/ folder to the SD card root and its bootstrap.bin to /kaihen/bootstrap.bin (or /kaihen/bin/bootstrap.bin), then restart the game.");
        check(false, "missing required kaiHEN SD files: " +
            sdFiles.missingRequired.join(", "));
    }

    if (sdFiles.missingOptional.length) {
        await khLog("WARNING: optional kaiHEN files missing (R-held hbmenu, shared libraries, crash reports and bundled apps may not work): " +
            sdFiles.missingOptional.join(", "));
    }

    if (sdFiles.usedLegacy.length) {
        await khLog("using legacy kaiHEN SD path: " +
            sdFiles.usedLegacy.map(item => item.path + " (canonical " +
                item.canonical + ")").join(", "));
    }

    // Reuse the signed RO policy captured on an earlier boot: a valid cache
    // lets the donor stage skip the RO CodeFS open and capture.
    context.roNpdm = readCachedRoNpdm(context, openSdCard(context));

    // One launch per boot: the launch stage's RO-frontend swap consumes the
    // boot even when a later stage fails (mount swapped, original RO gone),
    // and any session wedged by that run stays wedged — a re-run gets fresh
    // handles pointing at the same dead shared objects (run142: busy 150/150
    // again on a boot whose previous run had wedged the loader session).
    // Refuse any second attempt after a launch; the fix is a power-cycle.
    if (stageRecord("launch") || stageRecord("complete")) {
        await khLog("this boot already ran a kaiHEN launch attempt — " + "power-cycle the console before running again");
        check(false, "one launch per boot: power-cycle first");
    }

    const stages = [];
    const stageTimings = [];
    const runStartedAt = Date.now();

    const stage = async (name, action) => {
        // Diagnostic skip hook: globalThis.__KH_SKIP (set by a prelude payload
        // from tools/kaihen.mjs --skip) lets a boot with a dead prerequisite
        // (e.g. pm:dmnt quota exhausted by earlier leaked lookups) exercise
        // the stages after it.
        if (Array.isArray(globalThis.__KH_SKIP) && globalThis.__KH_SKIP.includes(name)) {
            await khLog("--- stage: " + name + " SKIPPED");
            stageDone(name, {ok: true, skipped: true}, 0);
            return undefined;
        }

        await khLog("--- stage: " + name);
        stages.push(name);
        const startedAt = Date.now();
        const result = await action();
        const elapsedMs = Date.now() - startedAt;
        stageTimings.push(name + "=" + elapsedMs + "ms");
        stageDone(name, {ok: true}, elapsedMs);
        return result;
    };

    try {
        await stage("endpoint", () => armEndpoint(context));
        await stage("layout", async () => {
            await deriveLayout(context);
            await findLoaderRoot(context);
            await readThreadRing(context);
        });
        await stage("notifier", () => {
            verifyEventCode();
            verifyNativeStubs(context);
            return openNotifier(context);
        });
        await stage("pm", () => openPmSessions(context, RO_TITLE));
        await stage("loader-copy", async () => {
            await openInspectionDomain(context);
            await copyLoaderRoot(context);

            if (!context.roNpdm) {
                // On the first capture the instant-send probe runs FIRST: its
                // entire premise is that nothing sits between the copy and
                // the first send. A cached RO policy skips the CodeFS open.
                await instantSendProbe(context, RO_TITLE);
            }

            // State-diff dump in the author engine's proof schema, before any
            // other send on the copied handle (reference runs/switch2-5T5Brx).
            // Opt-in: set globalThis.__KH_PROOF_DUMP = true to enable it.
            if (PROOF_DUMP_ENABLED) {
                await dumpChainState(context);
            }

            // The TS/SR/SB diagnostics each copy the root and send a doomed
            // plain code-open (by design — they watch the death). The author's
            // flow NEVER sent a doomed request: copy -> code-open 4s later ->
            // launch -> bootstrap all lived. Both diagnostics stay off by
            // default; an explicit empty skip list opts back in.
            const skip = Array.isArray(globalThis.__KH_SKIP) ?
                globalThis.__KH_SKIP : ["dx", "probes"];

            if (!skip.includes("probes")) {
                await threadSendProbe(context, RO_TITLE);
                await spinReadProbe(context, RO_TITLE);
                await sessionBlockProbe(context, RO_TITLE);
            }

            if (!skip.includes("dx")) {
            // DX17: DX16 located the copied session's server-side
            // registration (a row containing {loaderObject, ?, 0x7d,
            // holderVptr}, with a session block ~0x60 before it carrying the
            // FS-side handle and refcount, linked into a manager queue).
            // Watch that block field-by-field across the copy, the first
            // send (death), and after — the flip that coincides with the
            // kernel peer close is the kill switch.
                const layout17 = context.layout;
                const loaderObject17 = context.loaderRoot.object;
                const findRegistryRow = async () => {
                    for (let at = layout17.captureStart;
                        at < layout17.captureEnd; at += 0x4000) {
                        const len = Math.min(0x4000, layout17.captureEnd - at);
                        const bytes = await readFs(context, at, len);
                        for (let k = 0; k + 0x20 <= len; k += 8) {
                            if (readU64LE(bytes, k) !== BigInt(loaderObject17)) {
                                continue;
                            }

                            if (readU64LE(bytes, k + 0x18) !==
                                BigInt(layout17.holderVptr)) {
                                continue;
                            }

                            return at + k;
                        }
                    }
                    return 0;
                };
                const dumpBlock = async (phase, row) => {
                    if (!row) {
                        return;
                    }

                    const block = await readFs(context, row - 0x60, 0x90);
                    let out = "";
                    for (let k = 0; k < 0x90; k += 8) {
                        out += (out ? " " : "") +
                        hex(row - 0x60 + k) + ":" +
                        hex(Number(readU64LE(block, k)));
                    }
                    await khLog("DX17 " + phase + " " + out);
                };
                const row17 = await findRegistryRow();
                await khLog("DX17 registry row " + hex(row17));
                await dumpBlock("before", row17);
                const entry17 = layout17.table +
                (context.inspectionDomain.root - 1) * 0x30;
                const oldPair17 = await readFs(context, entry17 + 0x20, 0x10);
                const borrow17 = await readFs(context,
                                              context.loaderRoot.entry + 0x20, 0x10);
                let handle17 = 0;
                // DX18: prebuild the probe so NOTHING (no log, no read) sits
                // between the copy reply and the first send — decides whether
                // the peer close is synchronous inside the copy command or a
                // race we can win.
                buildCmif(arenaSlots(context).pkt2, {cmd: 810});
                await writeFs(context, entry17 + 0x20, borrow17);
                try {
                    const reply17 = cmifSend(context.inspectionDomain.handle,
                                             {pkt: arenaSlots(context).pkt, control: true, cmd: 1,
                                                 input: [context.inspectionDomain.root & 0xff,
                                                     context.inspectionDomain.root >> 8 & 0xff,
                                                     context.inspectionDomain.root >> 16 & 0xff,
                                                     context.inspectionDomain.root >> 24 & 0xff],
                                                 rawWords: 9});

                    if (reply17.transport === 0 && reply17.moves &&
                        reply17.moves.length) {
                        handle17 = reply17.moves[0];
                        const rcInstant = bareSendTransport(handle17,
                                                            arenaSlots(context).pkt2);
                        track(context, handle17, "dx17-copy");
                        await khLog("DX18 instant 810 rc=" + hex(rcInstant) +
                        " handle=" + hex(handle17));
                        await dumpBlock("after-instant", row17);
                        await dumpBlock("after-copy", row17);
                        buildCmif(arenaSlots(context).pkt2, {cmd: 810});
                        const rc17 = bareSendTransport(handle17,
                                                       arenaSlots(context).pkt2);
                        await khLog("DX17 810 rc=" + hex(rc17) +
                        " handle=" + hex(handle17));
                        await dumpBlock("after-death", row17);
                        // second look: does the row itself move or clear?
                        const row17b = await findRegistryRow();
                        await khLog("DX17 registry row after death " + hex(row17b));
                    } else {
                        await khLog("DX17 copy transport=" + hex(reply17.transport));
                    }
                } finally {
                    await writeFs(context, entry17 + 0x20, oldPair17);
                }
                // DX19: every copy so far went through the FRESH inspection
                // domain. The promoted session (fspSrv) is the one whose own-
                // object copies provably work (fsRootPlain). Borrow the PROMOTED
                // session's entry for the copy and probe instantly.
                const promoted19 = context.fspSrv;
                const entry19 = layout17.table +
                (promoted19.rootObj - 1) * 0x30;
                const oldPair19 = await readFs(context, entry19 + 0x20, 0x10);
                let handle19 = 0;
                await writeFs(context, entry19 + 0x20, borrow17);
                try {
                    const reply19 = cmifSend(promoted19.handle,
                                             {pkt: arenaSlots(context).pkt, control: true, cmd: 1,
                                                 input: [promoted19.rootObj & 0xff,
                                                     promoted19.rootObj >> 8 & 0xff,
                                                     promoted19.rootObj >> 16 & 0xff,
                                                     promoted19.rootObj >> 24 & 0xff],
                                                 rawWords: 9});

                    if (reply19.transport === 0 && reply19.moves &&
                        reply19.moves.length) {
                        handle19 = reply19.moves[0];
                        buildCmif(arenaSlots(context).pkt2, {cmd: 810});
                        const rc19 = bareSendTransport(handle19,
                                                       arenaSlots(context).pkt2);
                        await khLog("DX19 promoted-copy instant 810 rc=" +
                        hex(rc19) + " handle=" + hex(handle19) +
                        " moves=" + reply19.moves.length);

                        if (rc19 === 0) {
                            track(context, handle19, "dx19-promoted-copy");
                            context.loaderCopy.handle = handle19;
                            await khLog("DX19 PROMOTED-SESSION COPY IS SENDABLE");
                        }
                    } else {
                        await khLog("DX19 promoted copy transport=" +
                        hex(reply19.transport) + " result=" +
                        hex(reply19.result === undefined ? -1 :
                            reply19.result));
                    }
                } finally {
                    await writeFs(context, entry19 + 0x20, oldPair19);
                }
            }  // end DX experiments (skip boundary)
        });
        await stage("api-workers", () => prepareApiWorkers(context));
        const sink = globalThis.__KH_SINK;

        if (sink && globalThis.__KH_SINK_MANIFEST && sink.complete) {
            await stage("sd-materialize", () => materializeSinkFiles(context));
        }

        // Donor: the RO image from the SD card, and the policy cached from a
        // previous capture (or captured now from the real RO title's CodeFS).
        await stage("donor", async () => {
            let codefs = null;
            let policy = context.roNpdm;

            if (!policy) {
                if (context.instantCodeFs) {
                    // The instant-send probe already opened the CodeFS through
                    // the domain-routed WithContext path (run69: transport 0,
                    // result 0, handle moved) — adopt it directly.
                    codefs = adoptCodeFileSystem(context, context.instantCodeFs,
                                                 context.instantCodeFsInfo, context.instantCodeFsAdded);
                } else {
                    try {
                        codefs = openCodeFileSystem(context, context.loaderCopy.handle,
                                                    RO_TITLE);
                    } catch {
                        const loaderObjectId = Math.floor((context.loaderRoot.entry - context.layout.table) / 0x30) + 1;
                        check(loaderObjectId > 0 && loaderObjectId <= 0x4000,
                              "loader object id out of table range");
                        codefs = await openCodeFileSystemViaDomain(context,
                                                                   context.inspectionDomain.handle, loaderObjectId, RO_TITLE);
                    }
                }

                check(codefs.added, "donor requires a domain-added CodeFS object");
                const npdm = await captureCodeFile(context, codefs.added,
                                                   "main.npdm");
                policy = {bytes: npdm.bytes, size: npdm.size};
                context.roNpdm = policy;
                await codeDomain(context, codefs.handle, codefs.added);
            }

            // Preload bootstrap.bin while the shared SD session is still a
            // plain filesystem: prepareDonor converts that same session into
            // the donor domain, after which path commands no longer work on it.
            const sd = openSdCard(context);
            const bootstrapPath = context.sdPaths && context.sdPaths.bootstrap ?
                context.sdPaths.bootstrap : SD_MANIFEST.bootstrap.path;
            context.bootstrapFile = sdReadFile(context, sd, bootstrapPath,
                                               0x100000);
            const roMain = sdReadFile(context, sd,
                                      SD_MANIFEST.ro.path, 0x100000);
            await prepareDonor(context,
                               {"main": roMain.bytes,
                                   "main.npdm": policy.bytes});
            await donorDomainRow(context);

            if (codefs) {
                verifyAdapterTypes(context);
            }
        });
        // prepareDonor sets context.saveCommitted only after its bare save
        // commit is confirmed. The donor pair itself lives on the SD card;
        // the failure cleanup still requires that confirmed commit before it
        // invalidates the candidate entry, while the success path leaves the
        // endpoint live for HEN.
        await stage("bind-sessions", () => bindSessions(context));
        await stage("gate-test", async () => {
            await prepareGateEvent(context);
            // Park the LOADER's server session row — the row the launch
            // gates (the author's launch.cjs parks root.targetDomain = the
            // loader's domain; their test-gate parked ownDomain only because
            // their daemon's memory access didn't traverse it — OUR endpoint
            // storage lives in our own domain session, so parking ownDomain
            // wedges our only memory primitive, runs 90-95).
            const row = context.bound.rows.find(r =>
                r.domain === context.loaderRoot.domain);
            check(row, "the loader's bound server session is missing");
            const copy = await exportHandle(context, row.receive,
                                            "loader server readiness");
            const gate = new Gate(context, row, copy.handle, context.gateEvent);
            try {
                await gate.parkSession();
                await gate.restore();
                context.gateTest = {verified: true};
            } finally {
                await gate.restore();
            }
            await closeHandle(copy.handle);
        });
        await stage("launch", async () => {
            // Stash the rich launch proof on the ledger so a failed run's
            // postmortem can read the full request-by-request record.
            globalThis.__KH.launchProof = await launchRoFrontend(context);
        });
        await stage("activate", async () => {
            await activateRoProcess(context, RO_TITLE);
            await verifyHandoff(context);
            await cleanupDonor(context);
        });
        await stage("ro-frontend", async () => {
            connectRoFrontend(context);
            check(context.fsRootPlain,
                  "the plain fsRoot clone is missing (created with the notifier)");
        });
        await stage("bootstrap", async () => {
            context.fsProcess = await exportHandle(context, 0xffff8001,
                                                   "FS process");
            return runBootstrap(context);
        });

        await khLog("STAGES: " + stageTimings.join(" ") +
            " total=" + (Date.now() - runStartedAt) + "ms");
        await khLog("=== HEN IS RUNNING ===");
        await khLog((CLOSE_GAME_AFTER_HEN ? "" : "Close Civilization VII normally; ") + "hold R while opening a Switch 1 or Switch 2 game twice.");
        stageDone("complete", {ok: true}, Date.now() - runStartedAt);
    } catch (error) {
        await khLog("FAILED at stage '" +
            (stages.length ? stages[stages.length - 1] : "?") + "': " +
            (error && error.message ? error.message : error));

        if (error && error.stack) {
            await log(String(error.stack).split("\n")
                .slice(0, 3).join(" | "));
        }

        // The boot may still be usable; report what completed.
        await khLog("STAGES so far: " +
            (stageTimings.length ? stageTimings.join(" ") : "none") +
            " elapsed=" + (Date.now() - runStartedAt) + "ms");
        await khLog("completed stages: " + stages.join(" > "));
        throw error;
    } finally {
        if (!context.henStartup) {
            // Failure before HEN startup: the endpoint is still ours, so try
            // the conditional retire (retire.mjs) to drop the cache alias and
            // neutralise stale heap pointers. Once HEN is running it owns that
            // channel for its lifetime; the success path must not retire it.
            try {
                await retireEndpoint(context);
            } catch (retireError) {
                try {
                    await khLog("RETIRE: best-effort failed: " +
                        String(retireError?.message || retireError));
                } catch { /* silent */ }
            }

            // Failed run: release every tracked handle (reverse order) so the
            // boot stays reusable — leaked sm/pm sessions otherwise exhaust
            // service quotas within a few attempts on the same boot.
            for (let i = context.handles.length - 1; i >= 0; i--) {
                try {
                    await closeHandle(context.handles[i].handle);
                } catch { /* closing a dead handle is harmless */ }
            }
            globalThis.__KH_TRACKED = null;

            // The closed set may include the SD session cached in
            // globalThis.__KH.sd — drop the cache so later evals reopen
            // instead of sending on a closed handle (run 26 showed every SD
            // file "missing" and create failing 0xE401 from exactly this).
            if (globalThis.__KH) {
                globalThis.__KH.sd = null;
            }
        }

        if (context.loaderServerExport && context.henStartup) {
            try {
                await closeHandle(context.loaderServerExport.handle);
            } catch {
                await khLog("export close failed");
            }
        }

        if (context.fsProcess && context.henStartup) {
            try {
                await closeHandle(context.fsProcess.handle);
            } catch {
                await khLog("fs process close failed");
            }
        }
    }

    // Clean exit: only after the HEN startup record was verified. The
    // retained endpoint is deliberately still live for HEN, so the close does
    // not wait for an endpoint retire.
    if (!CLOSE_GAME_AFTER_HEN) {
        return;
    }

    if (!context.henStartup) {
        await khLog("clean exit skipped: HEN startup was not verified; the game is left open.");
        return;
    }

    try {
        await khLog("Closing Civilization VII cleanly; hold R while opening a Switch 1 or Switch 2 game twice.");
        await requestCleanApplicationExit(context);
    } catch (exitError) {
        await khLog("clean exit failed: " +
            String(exitError?.message || exitError) +
            " — the game is still running; close it manually.");
    }
}
