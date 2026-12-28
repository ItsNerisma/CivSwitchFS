/*
 * Host-side test for the guard dose: the shipped guard list, its delays, the plan validation
 * and the step order the wave planner builds around it. The console is the only place a wave
 * runs, so the runtime is faked here and the assertions stay on the plan itself.
 */

import assert from "node:assert/strict";

const WAIT_TAG = "WAIT";
const SIGNAL_TAG = "SIGNAL";
const SLEEP_TAG = "SLEEP";
const TICK_TAG = "TICK";
const SEND_TAG = "SEND";
const SETB_TAG = "SETB";
const MCPY_TAG = "MCPY";

globalThis.__CIVSWITCH_CORE_API__ = {
    waitMs: () => Promise.resolve(),
    WAIT: (address, timeoutNs) => ({fn: WAIT_TAG,
        args: timeoutNs === undefined ? [address] : [address, timeoutNs]}),
    SIGNAL: address => ({fn: SIGNAL_TAG, args: [address]}),
    SLEEP: ns => ({fn: SLEEP_TAG, args: [BigInt(ns)]}),
    TICK: () => ({fn: TICK_TAG, args: []}),
    SEND: (packet, handle) => ({fn: SEND_TAG, args: [packet, handle]}),
    SETB: (address, value) => ({fn: SETB_TAG, args: [address, BigInt(value)]}),
    MCPY: (to, from, length) => ({fn: MCPY_TAG, args: [to, from, BigInt(length)]})
};

const configModule = await import("../src/core/config.mjs");
const {buildPlans, rolesForWave} = await import("../src/core/helpers/wave.mjs");

const {createFspIdentityConfig} = configModule;

const config = createFspIdentityConfig();

/* ----- Shipped guard plan ----- */

assert.ok(Array.isArray(config.GUARD_ROLES) && config.GUARD_ROLES.length > 0,
          "the wave ships a guard list");
assert.equal(config.guardDelays.length, config.GUARD_ROLES.length,
             "every guard has one delay");
assert.equal(config.workerRoles.length, config.WORKER_COUNT,
             "WORKER_COUNT counts the launched roles");

for (let k = 0; k < config.GUARD_ROLES.length; k++) {
    const role = config.GUARD_ROLES[k];

    assert.ok(config.workerRoles.indexOf(role) >= 0,
              "guard " + role + " is launched");
    assert.ok(config.workerRoles.indexOf(role) < config.workerRoles.indexOf(12),
              "guard " + role + " outranks the trigger");
    assert.ok(config.roleLabels[role],
              "guard " + role + " has a label");
    assert.ok(config.heldRoles.indexOf(config.roleLabels[role]) >= 0,
              "guard " + role + " is a held role, so the window gate expects its span");

    if (k > 0) {
        assert.ok(config.guardDelays[k] > config.guardDelays[k - 1],
                  "guard delays ascend with the list");
    }
}

assert.equal(new Set(config.workerRoles).size, config.workerRoles.length,
             "no role is launched twice");
assert.deepEqual(rolesForWave(config), config.workerRoles,
                 "the wave launches the shipped role list as is");

/* ----- Step order ----- */

const gates = {
    masterGate: 0x1000n,
    groupReleasedGate: 0x1200n,
    guardLaunchedGate: 0x1300n,
    bottleneckFinished: 0x1400n,
    bottleneckDoneGate: 0x1100n,
    earlyHole: 0x1600n,
    completedFlag: 0x1500n,
    spacingDecision: 0x1a00n,
    roleDoneFlags: 0x1b00n,
    copyGateA: 0x1c00n,
    copyGateB: 0x1d00n,
    heldReadyGate: 0x1e00n
};
const REQ = [];
for (let i = 0; i < 13; i++) {
    REQ.push(0x2000n + BigInt(i));
}

const plans = buildPlans({
    config: config,
    REQ: REQ,
    clearPkt: 0x4001n,
    gates: gates,
    pinPkt: 0x4002n,
    prePkt: 0x4003n,
    roleHandles: Array.from({length: 13}, (unused, i) => 0x8000 + i),
    rootSession: 0x9000,
    triggerBuf: 0xa000n
});

function lastSendIndex(plan) {
    let last = -1;

    for (let k = 0; k < plan.length; k++) {
        if (plan[k].fn === SEND_TAG) {
            last = k;
        }
    }

    return last;
}

assert.equal(plans[3], undefined, "role slot 3 stays empty");
assert.equal(plans[4], undefined, "role slot 4 stays empty");
assert.equal(plans[5], undefined, "role slot 5 stays empty");

function startDelayOf(plan) {
    const waitAt = plan.findIndex(step => step.fn === WAIT_TAG &&
        step.args[0] === gates.masterGate);

    return waitAt >= 0 && plan[waitAt + 1]?.fn === SLEEP_TAG
        ? Number(plan[waitAt + 1].args[0]) : null;
}

assert.equal(startDelayOf(plans[6]), 300000, "the copy wave starts W6 at 300 µs");
assert.equal(startDelayOf(plans[9]), 1000000, "the copy wave starts W9 at 1 ms");

const lastGuard = config.GUARD_ROLES[config.GUARD_ROLES.length - 1];

for (let k = 0; k < config.GUARD_ROLES.length; k++) {
    const role = config.GUARD_ROLES[k];
    const plan = plans[role];
    const gateAt = plan.findIndex(step => step.fn === WAIT_TAG &&
        step.args[0] === gates.groupReleasedGate);

    assert.ok(gateAt >= 0, "guard " + role + " waits for the group release");
    assert.equal(plan[gateAt + 1]?.fn, SLEEP_TAG,
                 "guard " + role + " sleeps right after the release");
    assert.equal(plan[gateAt + 1].args[0], BigInt(config.guardDelays[k]),
                 "guard " + role + " uses its own dose delay");

    const signalAt = plan.findIndex(step => step.fn === SIGNAL_TAG &&
        step.args[0] === gates.guardLaunchedGate);

    if (role === lastGuard) {
        assert.ok(signalAt >= 0, "the last guard raises the guard gate");
        assert.ok(signalAt < lastSendIndex(plan),
                  "the last guard signals before queueing its own send");
    } else {
        assert.equal(signalAt, -1, "guard " + role + " does not raise the guard gate");
    }
}

const triggerPlan = plans[12];
const triggerSendAt = lastSendIndex(triggerPlan);
const triggerGateAt = triggerPlan.findIndex(step => step.fn === WAIT_TAG &&
    step.args[0] === gates.guardLaunchedGate);

assert.ok(triggerGateAt >= 0 && triggerGateAt < triggerSendAt,
          "the trigger waits for the guard gate before its send");
assert.equal(triggerPlan[triggerGateAt].args[1], 20000000n,
             "the guard launch wait uses the short ready timeout");

const triggerReleaseAt = triggerPlan.findIndex(step => step.fn === WAIT_TAG &&
    step.args[0] === gates.groupReleasedGate);

assert.ok(triggerReleaseAt >= 0, "the trigger waits for the group release");
assert.equal(triggerPlan[triggerReleaseAt].args[1], undefined,
             "the release wait keeps the default timeout");

const heldRoles = [6].concat(config.GUARD_ROLES);

for (let heldIndex = 0; heldIndex < heldRoles.length; heldIndex++) {
    const heldRole = heldRoles[heldIndex];
    const heldPlan = plans[heldRole];
    const readyAddress = gates.heldReadyGate + BigInt(heldIndex * 4);
    const readyAt = heldPlan.findIndex(step => step.fn === SIGNAL_TAG &&
        step.args[0] === readyAddress);
    const waitAt = triggerPlan.findIndex(step => step.fn === WAIT_TAG &&
        step.args[0] === readyAddress);

    assert.ok(readyAt >= 0, "held role " + heldRole + " raises its ready word");
    assert.equal(heldPlan[readyAt + 1]?.fn, TICK_TAG,
                 "the start tick stays adjacent to the send for the span readers");
    assert.ok(readyAt < lastSendIndex(heldPlan),
              "held role " + heldRole + " raises its ready word before its send");
    assert.ok(waitAt >= 0 && waitAt < triggerSendAt,
              "the trigger waits for held role " + heldRole + " ready before its send");
    assert.equal(triggerPlan[waitAt].args[1], 20000000n,
                 "held role " + heldRole + " ready wait uses the short timeout");
}

/* ----- The planner ignores foreign geometry: the shot is fixed ----- */

const altered = buildPlans({
    config: {...config, GUARD_ROLES: [10, 11], guardDelays: [150000, 300000],
        workerRoles: [0, 1, 2, 12]},
    REQ: REQ,
    clearPkt: 0x4001n,
    gates: gates,
    pinPkt: 0x4002n,
    prePkt: 0x4003n,
    roleHandles: Array.from({length: 13}, (unused, i) => 0x8000 + i),
    rootSession: 0x9000,
    triggerBuf: 0xa000n
});

assert.deepEqual(altered, plans, "a config edit no longer moves the worker plans");

console.log("guard-plan: ok");
