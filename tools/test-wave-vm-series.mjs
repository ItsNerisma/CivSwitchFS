/*
 * Host tests for the resident VM copy-series preparation.
 *
 * The production geometry builds the seven payload steps, and the complete preparation
 * graph is compiled with a mock intrinsic table. This pins the state offsets, the branch
 * targets and the payload splitting without touching the console.
 */

import assert from "node:assert/strict";

const SDK = 0x10000000;

globalThis.__CIVSWITCH_CORE_API__ = new Proxy({}, {
    get(target, property) {
        if (property === "findIntrinsics") {
            return names => Object.fromEntries(names.map(name => [name, 0x80018000n]));
        }

        if (property === "GADGET_MEMCPY") {
            return 0x80017000n;
        }

        if (property === "GADGET_MEMSET") {
            return 0x80016000n;
        }

        if (property === "IPC_SEND_DISPATCHER") {
            return 0x80015000n;
        }

        return 0n;
    }
});

function makeCode() {
    let next = 0x1000;
    const alloc = () => {
        const offset = next;
        next += 0x100;
        return {offset};
    };

    return {
        memcpy: alloc(), identity64: alloc(), equal64: alloc(), and32: alloc(),
        normalizeStatus: alloc(), scaleBool8: alloc(),
        memoryNonzero64: alloc(), memoryZero64: alloc(),
        memoryNonzero32: alloc(), memoryZero32: alloc(),
        memoryEqual64: alloc(), memoryEqualValue64: alloc(),
        memoryLessThan64: alloc(), longjmp: alloc(),
        store64: alloc(), load64: alloc(), load32: alloc(), store32: alloc(),
        addMemory64: alloc(), incrementMemory64: alloc(),
        decrementMemory64: alloc(), decrement64: alloc(),
        loadTable: alloc(), call4: alloc(), saveResult64: alloc(),
        discardResult64: alloc(), exit: alloc(), callX19: alloc(),
        fillStride32Loop: alloc(), identityArgument2: alloc(),
        subtract8: alloc()
    };
}

const {buildVMProgram, lowerResidentProgram} = await import("../src/core/helpers/resident-vm.mjs");
const {createFspIdentityConfig} = await import("../src/core/config.mjs");
const {nulWrites} = await import("../src/core/helpers/wave.mjs");
const {
    VM_SERIES_STATE,
    buildVmCopySeriesPayloads,
    buildVmCopySeriesProgram
} = await import("../src/core/helpers/wave-vm-series.mjs");

const code = makeCode();
const functions = Object.freeze({
    send: {offset: 0x9000},
    close: {offset: 0x9100},
    memset: {offset: 0x9200}
});
const stateBase = 0x300000;
const built = buildVmCopySeriesProgram({
    sdk: SDK,
    code,
    functions,
    stateBase,
    dirty: {
        openTemplate: 0x400000,
        openWork: 0x401000,
        writeTemplate: 0x402000,
        writeWork: 0x403000
    },
    resets: [{packet: 0x500000, backup: 0x501000}],
    gatesBlock: 0x600000,
    triggerBuf: 0x700000,
    fragmentSources: [{buffer: 0x710000}],
    slotSize: 0x800,
    controlTemplate: 0x800000,
    controlWork: 0x801000,
    cloneTemplate: 0x802000,
    cloneWork: 0x803000,
    createTemplate: 0x804000,
    createWork: 0x805000,
    counterTemplate: 0x806000,
    counterWork: 0x807000,
    beforeVector: 0x808000,
    afterVector: 0x809000,
    releasePacket: 0x50a000,
    reservedCount: 59
});

assert.equal(built.stateBytes, 0xe0, "the series state keeps its declared size");
assert.equal(built.program.entry, "start");
assert.equal(built.program.state.length, built.stateBytes);
assert.ok(VM_SERIES_STATE.phase + 4 <= built.stateBytes,
          "the phase word fits the declared state");

const compiled = buildVMProgram({
    sdk: SDK,
    tableBase: 0x20000,
    stateBase,
    program: built.program
});
const lowered = lowerResidentProgram({
    compiled,
    sdk: SDK,
    code,
    base: 0x200000,
    limit: 0x300000,
    stateBase
});
assert.equal(lowered.state.length, built.stateBytes,
             "the lowered program keeps the declared state");
const terminals = new Set(compiled.proof.terminals);

for (const name of ["prepared", "scratch-ready", "dirty-failed", "clone-failed",
    "convert-failed", "wrap-failed", "delta-failed"]) {
    assert.ok(terminals.has(name), "missing terminal " + name);
}

assert.ok(compiled.proof.rows > 0);

{
    const config = createFspIdentityConfig();
    const steps = nulWrites(config.CACHE_ALIAS_PREFIX);
    const payloads = buildVmCopySeriesPayloads({steps, config});

    assert.equal(payloads.ok, true, "production payloads build");
    assert.equal(payloads.pieceCount, config.FRAGMENT_ROLES.length + 1,
                 "0x1000 ships one trigger piece and one fragment piece");
    assert.equal(payloads.piecesByStep.length, steps.length);
    assert.equal(payloads.pieceBytes, payloads.pieceCount * config.SLOT_SIZE);

    for (const pieces of payloads.piecesByStep) {
        assert.equal(pieces.length, payloads.pieceCount);
        assert.ok(pieces.every(piece => piece.length === config.SLOT_SIZE),
                  "every payload piece is a full slot");
    }
}

const refused = buildVmCopySeriesPayloads({
    steps: [{bytes: new Array(0x990).fill(0)}],
    config: {SLOT_SIZE: 0x800}
});
assert.equal(refused.ok, false, "a marker outside the payload is refused");
