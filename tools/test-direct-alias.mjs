/*
 * Host-side test for the direct alias lifecycle. The console is the only place the real
 * waves run, so this test fakes the runtime and checks the state machine: a qualified pin
 * is reused for every copy wave, an unqualified pin is closed before another qualification
 * wave, and the copy steps ride the native VM series with a spaced group retry.
 */

import assert from "node:assert/strict";

let pinCommands = [];
let closedHandles = [];
let analyzeCalls = [];
let pinScenario = [];
let crossBytes = [];
let reservationGroupOpens = 0;
let reservationSessionOpens = 0;
let closedGroupCalls = [];
let analyzerGroups = [];
let operationOrder = [];
let commitResults = [];
let dirtyWriteResults = [];
let waveVerdicts = [];
let configureCalls = 0;
let dirtyWriteCalls = 0;
let resetWaveCalls = 0;
let groupRetryPauses = [];
let storageOpenHandles = [];
let counterVectors = [];

const CROSS_BUF = 0x1000n;

/* The payload gets `log` from the loader; this test only needs it to resolve. */
globalThis.log = () => Promise.resolve();

function hexOfBytes(bytes) {
    return bytes.map(byte => ("0" + byte.toString(16)).slice(-2)).join("");
}

globalThis.__CIVSWITCH_CORE_API__ = {
    waitMs: ms => {
        if (ms > 0) {
            groupRetryPauses.push(ms);
        }

        return Promise.resolve();
    },
    GADGET_MEMSET: 1n,
    allocPage: () => 0x1000n,
    call_rop: () => {},
    closeHandle: handle => {
        closedHandles.push(handle);
        return 0;
    },
    closeReservationGroup: (group, outerStillOpen) => {
        closedGroupCalls.push({group, outerStillOpen});
    },
    executeWave: (frames, scheduling, resources, gates, sendIndices, roles) => {
        return {
            created: roles.length,
            pinned: roles.length,
            started: roles.length,
            joined: roles.length,
            done: roles.length,
            signalResult: 0,
            workerStateSafe: true
        };
    },
    frameArgSlot: () => 0n,
    ipcStorageRead: handle => {
        if (handle === 0x100n) {
            operationOrder.push("original-control-read");
        } else {
            operationOrder.push("candidate-prime-read");
        }

        return {error: 0};
    },
    read8: address => BigInt(crossBytes[Number(address - CROSS_BUF)] ?? 0xa5),
    read64: () => 0n,
    writeDomainRequestHeader: () => {},
    openContentStorage: () => {
        operationOrder.push("candidate-storage");

        if (storageOpenHandles.length) {
            return storageOpenHandles.shift();
        }

        return 0x200n;
    },
    openReservationGroup: () => {
        reservationGroupOpens++;
        return {
            ok: true,
            before: [0, 0, 0, 0, 0, 0x100000],
            held: [0, 0, 0, 0, 0, 0x100000],
            reserved: 59,
            failures: [],
            outer: 1
        };
    },
    openReservationSession: () => {
        reservationSessionOpens++;
        return {ok: true, session: 0x500, root: 0x20, rootCopy: 0x30, outer: 0};
    },
    prepareReleaseRequest: () => {},
    readAllocationCounters: () => {
        return counterVectors.length ? counterVectors.shift() : null;
    },
    resetWaveState: () => {
        resetWaveCalls++;
    },
    roleSendCode: () => 0,
    write32: (address, value) => {
        if (address === 0x18n) {
            pinCommands.push(Number(value));
        }
    },
    write64: () => {},
    writeDirtyData: () => {
        dirtyWriteCalls++;

        if (!dirtyWriteResults.length) {
            return true;
        }

        return dirtyWriteResults.shift();
    }
};

const {installCacheAlias, installDirectPin, openAliasAbsorber, prepareCandidateStorage, prepareDirectAliasState} =
    await import("../src/core/steps/alias.mjs");
const {inspectStorageAliasCrossRead, pickAliasSwapTarget, primeStorageOffsetZero} =
    await import("../src/core/helpers/cache.mjs");
const {rolesForWave} = await import("../src/core/helpers/wave.mjs");

const config = {
    CACHE_ALIAS_PREFIX: [0, 0, 0x40, 1, 0, 0, 0, 0, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 1, 0],
    DIRTY_FILE_SIZE: 0x700000,
    EXPECTED_COPY_TRIGGER: 0x2eec02,
    FIELD_MINIMUM_CACHE_HELD: 0x2810,
    MAX_ADDRESS_WAVES_PER_STEP: 5,
    MAX_COPY_WAVES_PER_STEP: 5,
    MAX_COPY_GROUP_ATTEMPTS: 5,
    /* Spacing retries is the production rule; the stub records it without waiting. */
    GROUP_RETRY_PAUSE_MS: 10,
    MAX_PIN_WAVES: 3,
    PIN_WORKER_ROLES: [0, 6, 9],
    WORKER_COUNT: 11,
    workerRoles: [0, 1, 2, 3, 4, 5, 6, 9, 10, 11, 12]
};

function createCopy() {
    const frames = Array.from({length: 13}, () => ({frame: 0n, count: 0}));

    return {
        REQ: Array.from({length: 13}, () => 0n),
        analysis: {pinHandle: 0, pinFirstWaveQualified: false},
        dirtyFilePath: "/hole/commit_data",
        dirtyWriteBuf: 0n,
        dirtyWritePkt: 0n,
        fragmentBufs: [0n, 0n, 0n, 0n],
        gates: {},
        pinPkt: 0n,
        pktBuf: 0n,
        rawScheduling: null,
        rootSession: 0n,
        savedHandle: 0n,
        sendIndices: Array.from({length: 13}, () => 0),
        triggerBuf: 0n,
        triggerHandle: 0n,
        waveData: {frames, backups: [], pktBackups: []},
        waveExtra: {},
        workerResources: null
    };
}

const helpers = {
    rolesForWave,
    primeStorageOffsetZero,
    readHexBytes: () => "",
    captureRenameInputState: () => null,
    configurePayload: () => {
        configureCalls++;
        return {configured: true};
    },
    nulWrites: () => Array.from({length: 7}, () => ({bytes: [1, 2, 3]})),
    analyzeWave: (wave, waveData, group, createPinThisWave, input) => {
        analyzeCalls.push({createPinThisWave, pinHandle: input.pinHandle});
        analyzerGroups.push({group});

        const commitResult = commitResults.length ? commitResults.shift() : 0;

        if (createPinThisWave) {
            operationOrder.push("pin-wave");

            const outcome = pinScenario.shift();

            if (!outcome) {
                throw new Error("unexpected pin creation wave");
            }

            return {
                commitResult,
                blockingPaths: [],
                canaryFlipped: false,
                changedPaths: [],
                marginUsRaw: 1000,
                pinFirstWaveQualified: outcome.qualified,
                pinHandle: outcome.handle,
                postCanaryHealth: {healthy: true},
                preReleaseUsed: 0x3000,
                rejections: outcome.qualified ? [] : ["pin-1st"],
                shapeMissing: [],
                triggerCanonical: config.EXPECTED_COPY_TRIGGER,
                window: outcome.qualified
            };
        }

        return {
            commitResult,
            blockingPaths: [],
            canaryFlipped: false,
            changedPaths: [],
            marginUsRaw: 1000,
            pinFirstWaveQualified: input.pinFirstWaveQualified,
            pinHandle: input.pinHandle,
            postCanaryHealth: {healthy: true},
            preReleaseUsed: 0x3000,
            rejections: [],
            shapeMissing: [],
            triggerCanonical: config.EXPECTED_COPY_TRIGGER,
            window: waveVerdicts.length ? waveVerdicts.shift() : true
        };
    }
};

function resetRun(scenario, options = {}) {
    pinCommands = [];
    closedHandles = [];
    analyzeCalls = [];
    pinScenario = scenario;
    crossBytes = [];
    operationOrder = [];
    commitResults = options.commitResults || [];
    dirtyWriteResults = options.dirtyWriteResults || [];
    reservationGroupOpens = 0;
    reservationSessionOpens = 0;
    closedGroupCalls = [];
    analyzerGroups = [];
    waveVerdicts = options.waveVerdicts || [];
    configureCalls = 0;
    dirtyWriteCalls = 0;
    resetWaveCalls = 0;
    groupRetryPauses = [];
    storageOpenHandles = options.storageOpenHandles || [];
    counterVectors = options.counterVectors || [];
}

const state = prepareDirectAliasState(config);
assert.equal(state.pinHandle, 0);
assert.equal(state.pinFirstWaveQualified, false);
assert.equal(state.wavesJoined, 0);

/* ----- The pin qualifies on the first wave and is handed to the caller ----- */

resetRun([{qualified: true, handle: 0x777n}]);
const registeredPinHandles = [];
const pinQualified = await installDirectPin({
    config,
    helpers,
    copy: createCopy(),
    dirtyWriteBuf: 0n,
    dirtyWritePkt: 0n,
    onPinHandle: pinHandle => registeredPinHandles.push(pinHandle)
});

assert.equal(pinQualified.ok, true);
assert.equal(pinQualified.pinHandle, 0x777n);
assert.equal(pinQualified.pinFirstWaveQualified, true);
assert.equal(pinQualified.pinWaves, 1);
assert.equal(pinQualified.waves, 1);
assert.equal(pinQualified.wavesJoined, 1);
assert.equal(pinQualified.failureReason, null);
assert.deepEqual(pinCommands, [200]);
assert.deepEqual(registeredPinHandles, [0x777n]);
assert.equal(dirtyWriteCalls, 1);
assert.equal(resetWaveCalls, 1);
assert.equal(configureCalls, 1);
assert.deepEqual(analyzeCalls.map(call => call.createPinThisWave), [true]);

/* ----- An unqualified pin is closed before the next wave creates a fresh one ----- */

resetRun([{qualified: false, handle: 0x888n}, {qualified: true, handle: 0x999n}]);
const pinRetried = await installDirectPin({
    config,
    helpers,
    copy: createCopy(),
    dirtyWriteBuf: 0n,
    dirtyWritePkt: 0n
});

assert.equal(pinRetried.ok, true);
assert.equal(pinRetried.pinHandle, 0x999n);
assert.equal(pinRetried.pinWaves, 2);
assert.equal(pinRetried.wavesJoined, 2);
assert.deepEqual(pinCommands, [200, 200]);
assert.deepEqual(closedHandles, [0x888n]);
assert.deepEqual(analyzeCalls.map(call => call.pinHandle), [0, 0]);

/* ----- A failed commit stops the pin phase without losing the qualified pin ----- */

resetRun([{qualified: true, handle: 0xa01n}], {commitResults: [1]});
const pinCommitFailed = await installDirectPin({
    config,
    helpers,
    copy: createCopy(),
    dirtyWriteBuf: 0n,
    dirtyWritePkt: 0n
});

assert.equal(pinCommitFailed.ok, false);
assert.equal(pinCommitFailed.pinFirstWaveQualified, true);
assert.equal(pinCommitFailed.pinHandle, 0xa01n);
assert.equal(pinCommitFailed.failureReason, "commit-not-confirmed");
assert.equal(analyzeCalls.length, 1);
assert.deepEqual(pinCommands, [200]);
assert.deepEqual(closedHandles, []);

/* ----- A failed dirty write stops before the wave and closes nothing ----- */

resetRun([{qualified: true, handle: 0xa02n}], {dirtyWriteResults: [false]});
const pinWriteFailed = await installDirectPin({
    config,
    helpers,
    copy: createCopy(),
    dirtyWriteBuf: 0n,
    dirtyWritePkt: 0n
});

assert.equal(pinWriteFailed.ok, false);
assert.equal(pinWriteFailed.pinHandle, 0);
assert.equal(pinWriteFailed.failureReason, "dirty-write-failed");
assert.equal(analyzeCalls.length, 0);
assert.deepEqual(pinCommands, []);
assert.deepEqual(closedHandles, []);

/* ----- An exhausted pin budget fails the phase ----- */

resetRun([
    {qualified: false, handle: 0x881n},
    {qualified: false, handle: 0x882n},
    {qualified: false, handle: 0x883n}
]);
const pinExhausted = await installDirectPin({
    config,
    helpers,
    copy: createCopy(),
    dirtyWriteBuf: 0n,
    dirtyWritePkt: 0n
});

assert.equal(pinExhausted.ok, false);
assert.equal(pinExhausted.waves, config.MAX_PIN_WAVES);
assert.equal(pinExhausted.failureReason, "pin-not-qualified");
assert.deepEqual(closedHandles, [0x881n, 0x882n, 0x883n]);

/* ----- Candidate setup opens only the candidate; reservation groups belong to later waves ----- */

resetRun([]);
reservationGroupOpens = 0;
let baselineRead = 0;
const baselineHexes = ["00112233445566778899aabbccddeeff",
    "ffeeddccbbaa99887766554433221100", "00112233445566778899aabbccddeeff"];
const candidate = await prepareCandidateStorage({
    config: {...config, CONTROL_SIZE: 0x4000, ALIAS_OFFSET: 0x1400000},
    helpers: {
        readHexBytes: () => baselineHexes[baselineRead++],
        primeStorageOffsetZero: () => {
            operationOrder.push("storage-reprime");
            return {ok: true, hex: baselineHexes[0], error: 0};
        },
        captureReadbackBaselines: () => {
            operationOrder.push("readback-baseline-capture");
            return [];
        }
    },
    candidateReady: true,
    pktBuf: 0n,
    rootSession: 0n,
    storageHandle: 0x100n,
    workerStateSafe: true
});

assert.equal(candidate.candidateHandle, 0x200n);
assert.equal(candidate.failureReason, null);
assert.equal(candidate.storagePrimeHex, baselineHexes[0],
             "the offset-0 re-prime restores the block behind the storage's bucket-0 entry");
assert.equal(reservationGroupOpens, 0);
assert.deepEqual(operationOrder, [
    "original-control-read", "original-control-read", "storage-reprime", "candidate-storage",
    "candidate-prime-read", "readback-baseline-capture"
]);

/* A failed or mismatched storage re-prime only retires the witness, never the candidate. */
resetRun([]);
let mismatchRead = 0;
const mismatchCandidate = await prepareCandidateStorage({
    config: {...config, CONTROL_SIZE: 0x4000, ALIAS_OFFSET: 0x1400000},
    helpers: {
        readHexBytes: () => baselineHexes[mismatchRead++],
        primeStorageOffsetZero: () => ({ok: true, hex: "ffffffffffffffffffffffffffffffff", error: 0}),
        captureReadbackBaselines: () => []
    },
    candidateReady: true,
    pktBuf: 0n,
    rootSession: 0n,
    storageHandle: 0x100n,
    workerStateSafe: true
});

assert.equal(mismatchCandidate.storagePrimeHex, null);
assert.equal(mismatchCandidate.failureReason, null,
             "a mismatched storage prime leaves the candidate path qualified");
assert.equal(mismatchCandidate.candidateHandle, 0x200n);

/* ----- The native copy series runs every step through the resident VM ----- */

const seriesFrames = Array.from({length: 13}, (_, role) => ({
    frame: 0x100000n + BigInt(role) * 0x1000n, count: 0
}));

function createSeriesExecutor() {
    return {
        pool: {
            launched: true,
            generation: 0,
            workers: Array.from({length: 10}, (_, index) => ({role: index})),
            resultBanks: [0x5000n, 0x6000n],
            completionResultBanks: [0x7000n, 0x8000n],
            startGates: [0x9000n, 0xa000n],
            stopFlag: 0xb000n,
            resultOffsets: Array.from({length: 10}, () => 0),
            resultBytes: 1
        },
        layout: {roles: config.workerRoles, workerPlans: config.workerRoles.map(() => [null])},
        handleSlots: {release: 0xc000n, trigger: 0xc008n},
        waveData: null,
        releasePacket: 0n,
        roles: config.workerRoles
    };
}

function createSeriesCopy() {
    const copy = createCopy();

    copy.waveData = {frames: seriesFrames, backups: [], pktBackups: []};
    return copy;
}

function createSeriesRecorder() {
    const steps = [];
    const scratches = [];
    const prepares = [];
    const order = [];
    const executor = createSeriesExecutor();

    const vmSeries = {
        prepareSteps: inputSteps => {
            steps.push({count: inputSteps.length});
            return {ok: true};
        },
        prepareScratch: input => {
            scratches.push(input);
            order.push("scratch:" + input.stepIndex);
            return {ok: true};
        },
        prepareGroup: input => {
            prepares.push(input);
            order.push("group:" + (prepares.length - 1));
            const outer = 100 + prepares.length;

            return {
                ok: true,
                session: 0x700 + prepares.length,
                root: 0x41,
                rootCopy: 0,
                outer,
                reserved: 59,
                failures: [],
                before: [0, 0, 0, 0, 0, 0x100000],
                held: [0, 0, 0, 0, 0, 0x100000 - 0x2ff0],
                allocationDelta: 0x2ff0
            };
        }
    };

    return {executor, vmSeries, steps, scratches, prepares, order};
}

{
    resetRun([{qualified: true, handle: 0x777n}]);
    const copy = createSeriesCopy();
    const series = createSeriesRecorder();
    series.executor.waveData = copy.waveData;

    const result = await installCacheAlias({
        config,
        helpers,
        copy: {...copy, vmWave: series.executor, vmSeries: series.vmSeries},
        waveState: {wavesJoined: 0, wavesStarted: 0, workerStateSafe: true},
        candidateHandle: 0x200n,
        primeHex: "00112233445566778899aabbccddeeff"
    });

    assert.equal(result.aliasInstalled, true);
    assert.equal(result.copyStepsCompleted, 7);
    assert.equal(series.steps.length, 1);
    assert.equal(series.steps[0].count, 7);
    assert.equal(series.scratches.length, 7);
    assert.deepEqual(series.scratches.map(item => item.stepIndex), [0, 1, 2, 3, 4, 5, 6]);
    assert.equal(series.prepares.length, 7);
    assert.ok(series.prepares.every(item => item.factory.session === 0x500));
    assert.ok(series.prepares.every(item => item.rootSession === 0n));
    assert.deepEqual(series.order.slice(0, 4), ["scratch:0", "group:0", "scratch:1", "group:1"]);
    assert.equal(reservationGroupOpens, 0);
    assert.equal(reservationSessionOpens, 1, "one persistent factory session serves every step");
    assert.equal(closedGroupCalls.length, 8, "seven members then the factory");
    assert.deepEqual(closedGroupCalls.slice(0, 7).map(item => item.group.session),
                     [0x701, 0x702, 0x703, 0x704, 0x705, 0x706, 0x707]);
    assert.equal(closedGroupCalls[7].group.session, 0x500);
    assert.deepEqual(analyzerGroups.map(item => item.group.outer),
                     [101, 102, 103, 104, 105, 106, 107]);
    assert.deepEqual(groupRetryPauses, []);
}

/* ----- A failed native group build is retried on its own, with a short pause ----- */

{
    resetRun([{qualified: true, handle: 0x777n}]);
    const copy = createSeriesCopy();
    const order = [];
    let scratchCalls = 0;
    let groupCalls = 0;

    const vmSeries = {
        prepareSteps: () => ({ok: true}),
        prepareScratch: input => {
            scratchCalls++;
            order.push("scratch:" + input.stepIndex);
            return {ok: true};
        },
        prepareGroup: () => {
            groupCalls++;
            order.push("group:" + groupCalls);

            if (groupCalls === 1) {
                return {ok: false, failure: "reservation-failed",
                    error: "series group terminal=delta-failed · before=0x399580 · held=0x396500 · delta=0x80"};
            }

            return {
                ok: true,
                session: 0x900 + groupCalls,
                root: 0x41,
                rootCopy: 0,
                outer: 200 + groupCalls,
                reserved: 59,
                failures: [],
                before: [0, 0, 0, 0, 0, 0x100000],
                held: [0, 0, 0, 0, 0, 0x100000 - 0x2ff0],
                allocationDelta: 0x2ff0
            };
        }
    };

    const result = await installCacheAlias({
        config,
        helpers,
        copy: {...copy, vmWave: createSeriesExecutor(), vmSeries},
        waveState: {wavesJoined: 0, wavesStarted: 0, workerStateSafe: true},
        candidateHandle: 0x200n,
        primeHex: "00112233445566778899aabbccddeeff"
    });

    assert.equal(result.aliasInstalled, true);
    assert.equal(result.copyStepsCompleted, 7);
    assert.equal(groupCalls, 8);
    assert.equal(scratchCalls, 7, "a group retry never repeats the scratch phase");
    assert.deepEqual(order.slice(0, 4), ["scratch:0", "group:1", "group:2", "scratch:1"]);
    assert.deepEqual(groupRetryPauses, [10], "one pause between the failed and the rebuilt group");
    assert.equal(analyzerGroups.length, 7);
    assert.equal(reservationSessionOpens, 1);
}

/* ----- Exhausting the group budget fails the step without launching a wave ----- */

{
    resetRun([{qualified: true, handle: 0x777n}]);
    const copy = createSeriesCopy();
    let scratchCalls = 0;
    let groupCalls = 0;

    const vmSeries = {
        prepareSteps: () => ({ok: true}),
        prepareScratch: () => {
            scratchCalls++;
            return {ok: true};
        },
        prepareGroup: () => {
            groupCalls++;
            return {ok: false, failure: "reservation-failed",
                error: "series group terminal=delta-failed · before=0x399580 · held=0x396500 · delta=0x80"};
        }
    };

    const result = await installCacheAlias({
        config,
        helpers,
        copy: {...copy, vmWave: createSeriesExecutor(), vmSeries},
        waveState: {wavesJoined: 0, wavesStarted: 0, workerStateSafe: true},
        candidateHandle: 0x200n,
        primeHex: "00112233445566778899aabbccddeeff"
    });

    assert.equal(result.aliasInstalled, false);
    assert.equal(result.copyStepsCompleted, 0);
    assert.equal(result.copyWavesTotal, 0);
    assert.equal(result.copyFailureReason, "reservation-failed");
    assert.equal(result.copyFailureCounts["reservation-failed"], 1);
    assert.equal(groupCalls, config.MAX_COPY_GROUP_ATTEMPTS);
    assert.equal(scratchCalls, 1);
    assert.equal(result.copyStepFailures.length, 1);
    assert.equal(result.copyStepFailures[0].step, 1);
    assert.equal(result.copyStepFailures[0].attempts, 1);
    assert.equal(result.copyStepFailures[0].groupAttempts, config.MAX_COPY_GROUP_ATTEMPTS);
    assert.deepEqual(groupRetryPauses, [10, 10, 10, 10], "no pause after the last attempt");
    assert.equal(result.workerStateSafe, true);
    assert.equal(analyzerGroups.length, 0);
}

/* ----- A resident VM run that did not reach a terminal is not retried on the same VM ----- */

{
    resetRun([{qualified: true, handle: 0x777n}]);
    const copy = createSeriesCopy();
    let groupCalls = 0;

    const vmSeries = {
        prepareSteps: () => ({ok: true}),
        prepareScratch: () => ({ok: true}),
        prepareGroup: () => {
            groupCalls++;
            return {ok: false, failure: "vm-copy-series-failed", error: "resident VM returned 2"};
        }
    };

    const result = await installCacheAlias({
        config,
        helpers,
        copy: {...copy, vmWave: createSeriesExecutor(), vmSeries},
        waveState: {wavesJoined: 0, wavesStarted: 0, workerStateSafe: true},
        candidateHandle: 0x200n,
        primeHex: "00112233445566778899aabbccddeeff"
    });

    assert.equal(groupCalls, 1);
    assert.equal(result.aliasInstalled, false);
    assert.equal(result.workerStateSafe, false);
    assert.equal(result.copyFailureReason, "vm-copy-wave-timeout");
    assert.equal(result.copyStepFailures[0].groupAttempts, 1);
    assert.deepEqual(groupRetryPauses, []);
}

/* ----- A staging failure fails the alias before any scratch or wave ----- */

{
    resetRun([]);
    const copy = createSeriesCopy();
    let scratchCalls = 0;

    const vmSeries = {
        prepareSteps: () => ({ok: false, error: "staged payload does not fit"}),
        prepareScratch: () => {
            scratchCalls++;
            return {ok: true};
        },
        prepareGroup: () => {
            throw new Error("a failed staging must not reach the group build");
        }
    };

    const result = await installCacheAlias({
        config,
        helpers,
        copy: {...copy, vmWave: createSeriesExecutor(), vmSeries},
        waveState: {wavesJoined: 0, wavesStarted: 0, workerStateSafe: true},
        candidateHandle: 0x200n,
        primeHex: "00112233445566778899aabbccddeeff"
    });

    assert.equal(result.aliasInstalled, false);
    assert.equal(result.copyStepsCompleted, 0);
    assert.equal(result.copyFailureReason, "copy-series-staging-failed");
    assert.equal(scratchCalls, 0);
}

/* ----- The copy phase names a missing VM executor or series instead of running raw waves ----- */

{
    resetRun([]);
    const withoutExecutor = await installCacheAlias({
        config,
        helpers,
        copy: createSeriesCopy(),
        waveState: {wavesJoined: 0, wavesStarted: 0, workerStateSafe: true},
        candidateHandle: 0x200n,
        primeHex: "00112233445566778899aabbccddeeff"
    });

    assert.equal(withoutExecutor.aliasInstalled, false);
    assert.equal(withoutExecutor.copyFailureReason, "vm-copy-wave-unavailable");

    resetRun([]);
    const withoutSeries = await installCacheAlias({
        config,
        helpers,
        copy: {...createSeriesCopy(), vmWave: createSeriesExecutor()},
        waveState: {wavesJoined: 0, wavesStarted: 0, workerStateSafe: true},
        candidateHandle: 0x200n,
        primeHex: "00112233445566778899aabbccddeeff"
    });

    assert.equal(withoutSeries.aliasInstalled, false);
    assert.equal(withoutSeries.copyFailureReason, "vm-copy-series-unavailable");
}

assert.deepEqual(rolesForWave(config), config.workerRoles,
                 "the wave launches the shipped role list as is");

/*
 * The cross-read distinguishes a candidate entry changed by the copy waves from
 * an unchanged entry or an unavailable read. It is diagnostic, not an offset search.
 */
const crossConfig = {ALIAS_OFFSET: 0x1400000};
const offsetZeroBytes = Array.from({length: 16}, (_, index) => index + 1);
const baselineBytes = Array.from({length: 16}, () => 0x61);
const crossInput = {
    config: crossConfig,
    storageHandle: 0x200n,
    aliasControlHex: hexOfBytes(baselineBytes),
    primeHex: hexOfBytes(offsetZeroBytes)
};

crossBytes = offsetZeroBytes;
assert.equal(inspectStorageAliasCrossRead(crossInput).state, "aliased");

crossBytes = baselineBytes;
assert.equal(inspectStorageAliasCrossRead(crossInput).state, "unchanged");

crossBytes = Array.from({length: 16}, () => 0x2f);
assert.equal(inspectStorageAliasCrossRead(crossInput).state, "changed");

assert.equal(inspectStorageAliasCrossRead({...crossInput, storageHandle: 0}).state, "unavailable");

/*
 * Priming reads offset 0 through the handle and returns those bytes; with a block behind
 * bucket 0's entry, a header landing in that array turns the entry into an alias, which is
 * what makes the pin cross-read safe when the candidate arrived one chunk above the pin.
 */
crossBytes = offsetZeroBytes;
const primed = primeStorageOffsetZero({storageHandle: 0x200n});
assert.equal(primed.ok, true);
assert.equal(primed.hex, hexOfBytes(offsetZeroBytes));
assert.equal(primeStorageOffsetZero({storageHandle: 0}).ok, false);

/*
 * The absorber opens while the anchor holds its block and primes offset 0, so the chain can
 * swap to it when the header lands in its array. A failed open returns no handle; a failed
 * prime keeps the handle open (its class-51 chunk stays taken) and reports no prime bytes so
 * no cross-read ever follows an entry with no block behind it.
 */
resetRun([], {storageOpenHandles: [0x300n]});
crossBytes = offsetZeroBytes;
const absorber = await openAliasAbsorber({helpers, pktBuf: 0n, rootSession: 0n});
assert.equal(absorber.ok, true);
assert.equal(absorber.handle, 0x300n);
assert.equal(absorber.primeHex, hexOfBytes(offsetZeroBytes));
assert.equal(absorber.carved, false, "no counter bracket means no carve claim");

/*
 * The open's c3 bracket splits the carved absorber (chunk 0 of the slab it carved) from one
 * that took a stock chunk: only a dropped state says the open carved.
 */
const stateVector = value => [0x16ec000, 0, 0, value, 0, 0x3a15c0, 0x5afa10, 0, 0, 0x1f48000, 0, 0, 0, 0, 0, 0];
resetRun([], {storageOpenHandles: [0x310n],
    counterVectors: [stateVector(0x34000), stateVector(0x1c000)]});
const carvedAbsorber = await openAliasAbsorber({helpers, pktBuf: 0n, rootSession: 0n});
assert.equal(carvedAbsorber.carved, true);

resetRun([], {storageOpenHandles: [0x311n],
    counterVectors: [stateVector(0x34000), stateVector(0x34000)]});
const stockedAbsorber = await openAliasAbsorber({helpers, pktBuf: 0n, rootSession: 0n});
assert.equal(stockedAbsorber.carved, false);

resetRun([], {storageOpenHandles: [0n]});
const absorberNoHandle = await openAliasAbsorber({helpers, pktBuf: 0n, rootSession: 0n});
assert.equal(absorberNoHandle.ok, false);
assert.equal(absorberNoHandle.handle, 0);
assert.equal(absorberNoHandle.carved, false);
assert.equal(absorberNoHandle.error, "absorber-open-failed");
assert.deepEqual(closedHandles, []);

{
    const failedPrime = await openAliasAbsorber({
        helpers: {...helpers, primeStorageOffsetZero: () => ({ok: false, hex: null, detail: "prime read failed"})},
        pktBuf: 0n,
        rootSession: 0n
    });

    assert.equal(failedPrime.ok, false);
    assert.equal(failedPrime.handle, 0x200n);
    assert.equal(failedPrime.primeHex, null);
    assert.equal(failedPrime.error, "prime read failed");
    assert.deepEqual(closedHandles, [], "a failed prime keeps the handle open for cleanup");
}

/*
 * The swap picks the handle whose primed array took the header: the pin first, then any
 * absorber witness, then the primary storage. `unchanged` and `changed` never swap, and a
 * missing cross-read swaps nothing.
 */
assert.equal(pickAliasSwapTarget("aliased", "unchanged"), "pin");
assert.equal(pickAliasSwapTarget("unchanged", "aliased"), "absorber");
assert.equal(pickAliasSwapTarget("unchanged", "unchanged"), null);
assert.equal(pickAliasSwapTarget("changed", "aliased"), "absorber");
assert.equal(pickAliasSwapTarget("changed", "changed"), null);
assert.equal(pickAliasSwapTarget(undefined, undefined), null);
assert.equal(pickAliasSwapTarget("unchanged", ["unchanged", "aliased"], "unchanged"), "absorber",
             "a rescue attempt names one witness per absorber in order");
assert.equal(pickAliasSwapTarget("unchanged", ["unchanged", "unchanged"], "aliased"), "storage",
             "the primary storage is the last swap target");
assert.equal(pickAliasSwapTarget("aliased", ["unchanged", "aliased"], "aliased"), "pin",
             "the pin keeps its priority when several cross-reads claim the header");
assert.equal(pickAliasSwapTarget("unchanged", ["unchanged"], "unchanged"), null);

console.log("Direct alias pin, lifecycle, prime and cross-read tests passed.");
