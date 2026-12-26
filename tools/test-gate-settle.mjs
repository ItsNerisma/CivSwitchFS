/*
 * Host-side test for the gate session settle helper. Gate.restore() used to
 * fail on a single transient state; the helper polls until the session is
 * back on one of the verified waiters or until the bounded timeout expires.
 */

import assert from "node:assert/strict";

globalThis.__CIVSWITCH_CORE_API__ = {
    waitMs: ms => new Promise(resolve => setTimeout(resolve, ms))
};

const {isSettledSession, waitForSettledSession, GATE_SETTLE_POLL_MS} =
    await import("../src/kaihen/settle.mjs");

const WAITERS = [0x1000, 0x1110, 0x1220];

assert.equal(isSettledSession({state: 1, parent: 0x1110}, WAITERS), true,
             "idle session on a known waiter is settled");
assert.equal(isSettledSession({state: 2, parent: 0x1110}, WAITERS), false,
             "busy session is not settled");
assert.equal(isSettledSession({state: 1, parent: 0x2000}, WAITERS), false,
             "idle session on an unknown waiter is not settled");
assert.equal(GATE_SETTLE_POLL_MS > 0, true);

let calls = 0;
const recovering = () => {
    calls++;

    if (calls < 3) {
        return {state: 2, parent: WAITERS[0], receiveResult: 3};
    }

    return {state: 1, parent: WAITERS[2], receiveResult: 3};
};
const settled = await waitForSettledSession(recovering, WAITERS, 100);
assert.equal(calls, 3, "the helper polls until the session settles");
assert.equal(settled.parent, WAITERS[2]);

let timeoutCalls = 0;
const stuck = () => {
    timeoutCalls++;
    return {state: 2, parent: WAITERS[0], receiveResult: 7};
};
const observed = await waitForSettledSession(stuck, WAITERS, 10);
assert.equal(isSettledSession(observed, WAITERS), false,
             "a stuck session is returned for the caller's diagnostic check");
assert.equal(timeoutCalls > 1, true, "the bounded wait retries before returning");
assert.equal(observed.receiveResult, 7);

console.log("Gate settle helper tests passed");
