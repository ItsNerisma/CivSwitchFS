/*
 * Host-side test for the content-storage close order. Production closes pin, aux-storage
 * then storage so the last-release path lands on storage; only the order of the three
 * content-storage handles is asserted.
 */

import assert from "node:assert/strict";

const closed = [];

globalThis.log = () => {};

globalThis.__CIVSWITCH_CORE_API__ = {
    waitMs: () => Promise.resolve(),
    allocPage: () => 0x1000n,
    call_rop: () => {},
    closeHandle: handle => {
        closed.push(handle);
        return 0;
    },
    GADGET_MEMSET: 1n,
    hex32: value => "0x" + (Number(value) >>> 0).toString(16).padStart(8, "0"),
    ipcCommitChecked: () => ({transport: 0, result: 0}),
    ipcDeleteDirectoryRecursivelyChecked: () => ({transport: 0, result: 0}),
    ipcStorageInvalidate: () => ({error: 0, transport: 0}),
    ipcStorageGetSize: () => ({error: 0, size: 0}),
    ipcStorageRead: () => ({error: 0}),
    openContentStorage: () => 0,
    readAllocationCounters: () => null,
    cmifReply: () => ({result: 0x202, data: 0}),
    prepPacket: () => {},
    read32: () => 0n,
    sendIPC: () => 0,
    write32: () => {},
    writeStr: () => {},
    writeXDesc: () => {}
};

const {cleanupScratchAndHandles} = await import("../src/core/steps/cleanup.mjs");

const HANDLES = {
    storage: 0x180,
    auxiliary: 0x181,
    pin: 0x182,
    save: 0x190,
    trigger: 0x191,
    extentTrigger: 0x192,
    rootSession: 0x1a0
};
const LABELS = new Map([
    [HANDLES.storage, "storage"],
    [HANDLES.auxiliary, "aux-storage"],
    [HANDLES.pin, "pin"],
    [HANDLES.save, "save-fs"],
    [HANDLES.trigger, "trigger"],
    [HANDLES.extentTrigger, "extent-trigger"],
    [HANDLES.rootSession, "fsp-session"]
]);
const CONTENT_LABELS = ["storage", "aux-storage", "pin"];

function cleanupInput() {
    return {
        SCRATCH_DIR: "/hole",
        auxiliaryStorageHandle: HANDLES.auxiliary,
        candidateCacheNeedsRetirement: false,
        candidateCacheRetired: false,
        retainedEndpointActive: false,
        domainSession: null,
        extentTriggerHandle: HANDLES.extentTrigger,
        extraStorages: [],
        pinHandle: HANDLES.pin,
        pktBuf: 0,
        rootClones: [],
        rootSession: HANDLES.rootSession,
        saveClones: [],
        savedHandle: HANDLES.save,
        storageHandle: HANDLES.storage,
        temporaryHandle: 0,
        triggerHandle: HANDLES.trigger,
        workerStateSafe: true
    };
}

function contentCloseOrder() {
    return closed.map(handle => LABELS.get(handle))
        .filter(label => CONTENT_LABELS.includes(label));
}

closed.length = 0;
const cleanup = await cleanupScratchAndHandles(cleanupInput());

assert.equal(cleanup.cleanupVerified, true);
assert.deepEqual(contentCloseOrder(), ["pin", "aux-storage", "storage"]);
assert.equal(LABELS.get(closed[closed.length - 1]), "fsp-session");

console.log("Pin close order tests passed (pin first, storage last).");
