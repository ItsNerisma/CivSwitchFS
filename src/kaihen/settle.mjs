// kaiHEN port — wait for the parked FS server session to return to idle
// receive on one of the verified native waiters.
//
// The gate used to get this pacing from awaited log lines (30 ms each). With
// the logs trimmed, a cancel or a gate step can run while the FS wait loop is
// still settling, so every strict "state === 1" check polls briefly instead of
// failing on the first transient observation.

import {waitMs} from "../core/runtime.mjs";

export const GATE_SETTLE_TIMEOUT_MS = 2000;
export const GATE_SETTLE_POLL_MS = 1;

export function isSettledSession(session, waiters) {
    return session.state === 1 && waiters.includes(session.parent);
}

export async function waitForSettledSession(inspect, waiters,
                                            timeoutMs = GATE_SETTLE_TIMEOUT_MS) {
    const deadline = Date.now() + timeoutMs;
    let session = await inspect();

    while (!isSettledSession(session, waiters) && Date.now() < deadline) {
        await waitMs(GATE_SETTLE_POLL_MS);
        session = await inspect();
    }

    return session;
}
