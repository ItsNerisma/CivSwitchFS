/*
 * Host tests for the VM plan of the main copy wave.
 *
 * The production geometry is rebuilt with the real configuration and plan builders, then
 * converted for the persistent worker pool. The assertions pin the wave shape (four guards,
 * two payload pieces, 0x670) and the two semantics the raw executor implemented by patching
 * frames: the per-wave release/trigger handles and the trigger abort guards. Every converted
 * worker plan is also compiled into a VM frame program, so a bad call shape fails here.
 */

import assert from "node:assert/strict";

const SDK = 0x10000000;
const BLOCK = 0x500000n;
const REQ_BASE = 0x600000n;
const TRIGGER_BUF = 0x700000n;
const PIN_PKT = 0x710000n;
const CLEAR_PKT = 0x711000n;
const PRE_PKT = 0x712000n;
const ROOT_SESSION = 0x77n;

const VM_FRAME_FUNCTIONS = new Set([
    "GADGET_CALL4", "GADGET_LOAD_TABLE", "GADGET_SAVE_RESULT", "GADGET_LONGJMP",
    "SVC_ExitThread"
]);

const FN = Object.freeze({
    wait: 0x80011000n,
    signal: 0x80012000n,
    sleep: 0x80013000n,
    tick: 0x80014000n,
    send: 0x80015000n,
    memset: 0x80016000n,
    memcpy: 0x80017000n,
    equal64: 0x80018000n
});

function makeCode() {
    let next = 0x1000;
    const alloc = () => {
        const offset = next;
        next += 0x100;
        return {offset};
    };

    return {
        memcpy: alloc(), identity64: alloc(), equal64: alloc(),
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

function wait(address) {
    return {fn: FN.wait, args: [BigInt(address), 0n, 1n, 5000000000n]};
}

function signal(address) {
    return {fn: FN.signal, args: [BigInt(address), 1n, 0n, 0x7FFFFFFFn]};
}

function sleep(nanoseconds) {
    return {fn: FN.sleep, args: [BigInt(nanoseconds), 0n, 0n, 0n]};
}

function tick() {
    return {fn: FN.tick, args: [0n, 0n, 0n, 0n]};
}

function send(packet, handle) {
    return {fn: FN.send, args: [BigInt(handle), packet, 0x1000n, 0n]};
}

function setByte(destination, value) {
    return {fn: FN.memset, args: [destination, BigInt(value), 1n, 0n]};
}

function memcpy(destination, source, length) {
    return {fn: FN.memcpy, args: [destination, source, BigInt(length), 0n]};
}

globalThis.__CIVSWITCH_CORE_API__ = new Proxy({}, {
    get(target, property) {
        if (property === "findIntrinsics") {
            return names => Object.fromEntries(names.map(name => [name, FN.equal64]));
        }

        if (property === "GADGET_MEMCPY") {
            return FN.memcpy;
        }

        if (property === "GADGET_MEMSET") {
            return FN.memset;
        }

        if (property === "IPC_SEND_DISPATCHER") {
            return FN.send;
        }

        if (property === "F_WaitForAddress") {
            return FN.wait;
        }

        if (property === "F_SignalToAddress") {
            return FN.signal;
        }

        if (property === "F_Sleep") {
            return FN.sleep;
        }

        if (property === "F_Tick") {
            return FN.tick;
        }

        if (property === "WAIT") {
            return wait;
        }

        if (property === "SIGNAL") {
            return signal;
        }

        if (property === "SLEEP") {
            return sleep;
        }

        if (property === "TICK") {
            return tick;
        }

        if (property === "SEND") {
            return send;
        }

        if (property === "SETB") {
            return setByte;
        }

        if (property === "MCPY") {
            return memcpy;
        }

        if (property === "allocPage") {
            return () => 0x900000n;
        }

        if (property === "call_rop") {
            return () => 0n;
        }

        if (property === "FRAME_SENTINEL") {
            return 0xfedcba9876543210n;
        }

        if (VM_FRAME_FUNCTIONS.has(property)) {
            return 0x80019000n;
        }

        return 0n;
    }
});

const {buildPoolProgram} = await import("../src/core/helpers/worker-pool.mjs");
const {buildVMProgram, buildVMFrame} = await import("../src/core/helpers/resident-vm.mjs");
const {createFspIdentityConfig} = await import("../src/core/config.mjs");
const {buildPlans} = await import("../src/core/helpers/wave.mjs");
const {buildVmWavePlans} = await import("../src/core/helpers/wave-vm.mjs");

const gates = {
    block: BLOCK,
    masterGate: BLOCK,
    bottleneckDoneGate: BLOCK + 0x100n,
    groupReleasedGate: BLOCK + 0x200n,
    guardLaunchedGate: BLOCK + 0x300n,
    bottleneckFinished: BLOCK + 0x400n,
    completedFlag: BLOCK + 0x500n,
    earlyHole: BLOCK + 0x600n,
    sampledCompleted: BLOCK + 0x700n,
    sampledEarlyHole: BLOCK + 0x800n,
    zeroByte: BLOCK + 0x900n,
    spacingDecision: BLOCK + 0xA00n,
    roleDoneFlags: BLOCK + 0xB00n,
    heldReadyGate: BLOCK + 0xE00n
};
const REQ = Array.from({length: 13}, (_, index) => REQ_BASE + BigInt(index) * 0x1000n);
const roleHandles = Array.from({length: 13}, (_, index) => 0x100 + index);

const config = createFspIdentityConfig();

assert.equal(config.MARKER_OFFSET, 0x670, "the wave aims at 0x670");
assert.equal(config.PAYLOAD_BYTES, 0x1000, "two 0x800 pieces");
assert.equal(config.WORKER_COUNT, 10, "ten active roles for the 0x670 shot");
assert.deepEqual(config.workerRoles, [0, 1, 2, 6, 9, 7, 8, 10, 11, 12]);

const plans = buildPlans({
    config,
    REQ,
    clearPkt: CLEAR_PKT,
    gates: gates,
    pinPkt: PIN_PKT,
    prePkt: PRE_PKT,
    roleHandles,
    rootSession: ROOT_SESSION,
    triggerBuf: TRIGGER_BUF
});

/* Array.from: a sparse map would keep the empty slots as holes, both here and in the
 * production builders. The send index list must be dense. */
const originalSendIndices = Array.from(plans, plan => {
    let last = -1;

    if (!plan) {
        return last;
    }

    for (let index = 0; index < plan.length; index++) {
        if (plan[index].fn === FN.send) {
            last = index;
        }
    }

    return last;
});

assert.equal(Object.keys(originalSendIndices).length, 13,
             "the reference send index list is dense");
const handleSlots = {release: 0x810000, trigger: 0x810008};
const layout = buildVmWavePlans({plans, roles: config.workerRoles, handleSlots});

assert.equal(layout.workerPlans.length, 10, "one VM plan per active role");
assert.deepEqual(layout.roles, config.workerRoles, "worker order keeps the priority order");
assert.deepEqual(layout.sendIndices, originalSendIndices, "role send indices stay unchanged");
assert.equal(Object.keys(layout.sendIndices).length, 13,
             "the layout send index list is dense, holes included");

for (const emptyRole of [3, 4, 5]) {
    assert.equal(layout.sendIndices[emptyRole], -1,
                 "empty role " + emptyRole + " carries -1, not an undefined hole");
}

const resultBytes = layout.workerPlans.reduce((total, plan) =>
    total + (plan.length - 1) * 8, 0);

assert.ok(resultBytes <= 0x1000, "the worker results fit one pool result bank");

for (let workerIndex = 0; workerIndex < layout.roles.length; workerIndex++) {
    const role = layout.roles[workerIndex];
    const vmPlan = layout.workerPlans[workerIndex];

    assert.equal(layout.roleByWorker[workerIndex], role);
    assert.equal(vmPlan.role, role, "the plan carries its original role slot");
    assert.equal(vmPlan.length, plans[role].length, "the conversion preserves every call index");
    assert.equal(vmPlan[0].args[0], BLOCK, "the master wait keeps its gate address");
}

/* ----- W9 release and W12 trigger read their handles from per-wave slots ----- */

const releasePlan = layout.workerPlans[layout.roles.indexOf(9)];
const releaseSendIndex = originalSendIndices[9];
const releaseSend = releasePlan[releaseSendIndex];

assert.deepEqual(releaseSend.args[0], {u32: handleSlots.release},
                 "the release send reads the group session from the slot");
assert.equal(releaseSend.args[1], REQ[9], "the release send still targets REQ[9]");

for (const probePacket of [PIN_PKT, CLEAR_PKT, PRE_PKT]) {
    const probeIndex = releasePlan.findIndex(call =>
        call.function === Number(FN.send) && call.args[1] === probePacket);

    assert.ok(probeIndex >= 0, "the W9 probe send is still present");
    assert.equal(releasePlan[probeIndex].args[0], ROOT_SESSION,
                 "a W9 probe keeps its static root session");
}

const triggerPlan = layout.workerPlans[layout.roles.indexOf(12)];
const triggerSendIndex = originalSendIndices[12];
const triggerSend = triggerPlan[triggerSendIndex];

assert.deepEqual(triggerSend.args[0], {u32: handleSlots.trigger},
                 "the trigger send reads the trigger handle from the slot");
assert.equal(triggerSend.args[1], REQ[12], "the trigger send still targets REQ[12]");

for (const guardRole of config.GUARD_ROLES) {
    const guardPlan = layout.workerPlans[layout.roles.indexOf(guardRole)];
    const guardSend = guardPlan[originalSendIndices[guardRole]];

    assert.equal(guardSend.args[0], BigInt(roleHandles[guardRole]),
                 "guard " + guardRole + " keeps its static save-clone handle");
    assert.equal(guardSend.args[1], REQ[guardRole],
                 "guard " + guardRole + " still sends its own rename packet");
}

/* ----- Every held role raises its ready word before the trigger can fire ----- */

const heldRoles = [6].concat(config.GUARD_ROLES);

assert.deepEqual(heldRoles, [6, 7, 8, 10, 11], "canary and four guards hold the dose");

for (let heldIndex = 0; heldIndex < heldRoles.length; heldIndex++) {
    const role = heldRoles[heldIndex];
    const heldPlan = layout.workerPlans[layout.roles.indexOf(role)];
    const sendIndex = originalSendIndices[role];
    const readyAddress = gates.heldReadyGate + BigInt(heldIndex * 4);
    const readyIndex = heldPlan.findIndex(call =>
        call.function === Number(FN.signal) && call.args[0] === readyAddress);
    const waitIndex = triggerPlan.findIndex((call, index) =>
        index < triggerSendIndex && call.function === Number(FN.wait) &&
        call.args[0] === readyAddress);

    assert.ok(readyIndex >= 0, "held role " + role + " raises its ready word");
    assert.equal(heldPlan[readyIndex + 1].function, Number(FN.tick),
                 "the start tick stays adjacent to the send for the span readers");
    assert.equal(heldPlan[readyIndex + 2].function, Number(FN.send),
                 "the send follows immediately after the start tick");
    assert.ok(readyIndex < sendIndex,
              "held role " + role + " raises its ready word before its send");
    assert.ok(waitIndex >= 0, "the trigger waits for held role " + role + " ready");
    assert.ok(waitIndex < triggerSendIndex,
              "the trigger ready wait precedes its send");
}

/* ----- W12's abort guards become dynamic copy lengths ----- */

assert.equal(layout.abortGuards.length, 3, "three abort guards");
assert.deepEqual(layout.abortGuards.map(guard => guard.flagAddress),
                 [Number(gates.sampledCompleted), Number(gates.sampledEarlyHole),
                     Number(gates.spacingDecision)]);
assert.deepEqual(layout.abortGuards.map(guard => guard.triggerBuf),
                 [Number(TRIGGER_BUF), Number(TRIGGER_BUF), Number(TRIGGER_BUF)]);
assert.deepEqual(layout.abortGuards.map(guard => guard.zeroByte),
                 [Number(gates.zeroByte), Number(gates.zeroByte), Number(gates.zeroByte)]);

const abortPairs = [];

for (let index = 0; index < triggerPlan.length - 1; index++) {
    const call = triggerPlan[index];

    if (call.args?.[2] && typeof call.args[2] === "object" && call.args[2].u32 !== undefined) {
        abortPairs.push(index);
    }
}

function isAbortGuardHead(call) {
    return call.fn === FN.memcpy && call.args[0] === 0n && call.args[2] === 4n;
}

function isAbortGuardTail(call) {
    return call.fn === FN.memcpy && call.args[0] !== 0n && call.args[2] === 0n;
}

const expectedAbortPairs = [];

for (let index = 0; index + 1 < plans[12].length; index++) {
    if (isAbortGuardHead(plans[12][index]) && isAbortGuardTail(plans[12][index + 1])) {
        expectedAbortPairs.push(index);
    }
}

assert.equal(expectedAbortPairs.length, 3, "the raw trigger carries three abort guard pairs");
assert.deepEqual(abortPairs, expectedAbortPairs,
                 "the dynamic copies stay at the original guard steps");

for (const index of abortPairs) {
    assert.equal(triggerPlan[index].function, Number(FN.memcpy));
    assert.equal(triggerPlan[index].args[0], Number(TRIGGER_BUF));
    assert.equal(triggerPlan[index].args[1], Number(gates.zeroByte));
    assert.equal(triggerPlan[index + 1].args[2], 0, "the companion step is a zero-length copy");
}

/* ----- Every worker plan compiles as a persistent two-generation VM program ----- */

const code = makeCode();

for (let workerIndex = 0; workerIndex < layout.workerPlans.length; workerIndex++) {
    const plan = layout.workerPlans[workerIndex];
    const program = buildPoolProgram({
        plan,
        startGates: [0x900000, 0x900100],
        completionGate: 0x900200 + workerIndex * 0x100,
        stopFlag: 0x900800,
        resultBases: [0xA00000, 0xB00000],
        completionResultBases: [0xC00000, 0xD00000]
    });
    const compiled = buildVMProgram({
        sdk: SDK,
        tableBase: 0x1000000 + workerIndex * 0x10000,
        stateBase: 0x2000000 + workerIndex * 0x1000,
        program
    });

    assert.ok(compiled.proof.terminals.includes("stopped"),
              "worker " + plan.role + " compiles its stoppable loop");
    assert.ok(compiled.proof.rows > 0, "worker " + plan.role + " emits VM rows");

    if (workerIndex === 0) {
        const frame = buildVMFrame(0x50000000, SDK, compiled, code);

        assert.ok(frame.frame.length > 0, "the worker frame builds from its compiled program");
        assert.ok(frame.proof.terminals.includes("stopped"), "the frame keeps the stop terminal");
    }
}

console.log("wave VM plan checks passed");
