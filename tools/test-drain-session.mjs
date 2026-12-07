/*
 * Host check for the drain's session rotation decision.
 *
 * A session refuses its ninth concurrent content storage, and a measured boot needs nine
 * drain opens, so the drain has to move to a second session exactly once. Getting the
 * boundary wrong costs either a refused open (drain stops short of `k = 0`) or a rotation
 * that throws away the free slots of a session it had not filled.
 */

import assert from "node:assert/strict";
import {DRAIN_STORAGES_PER_SESSION, needsDrainSessionRotation} from "../src/core/log-format.mjs";

assert.equal(DRAIN_STORAGES_PER_SESSION, 8, "the platform caps a session at eight storages");

const opens = [];

for (let index = 0; index < 12; index++) {
    opens.push(needsDrainSessionRotation(index));
}

assert.deepEqual(opens, [false, false, false, false, false, false, false, false,
    true, true, true, true],
                 "the ninth open is the first to need another session");

/* The measured boot: nine opens, so one rotation and one open on the second session. */
let rotations = 0;
let opensOnSession = 0;

for (let index = 0; index < 9; index++) {
    if (needsDrainSessionRotation(opensOnSession)) {
        rotations++;
        opensOnSession = 0;
    }

    opensOnSession++;
}

assert.equal(rotations, 1, "nine auxiliaries rotate exactly once");
assert.equal(opensOnSession, 1, "and leave one storage on the second session");

/* Twelve auxiliaries still rotate once: two sessions hold sixteen. */
rotations = 0;
opensOnSession = 0;

for (let index = 0; index < 12; index++) {
    if (needsDrainSessionRotation(opensOnSession)) {
        rotations++;
        opensOnSession = 0;
    }

    opensOnSession++;
}

assert.equal(rotations, 1, "twelve auxiliaries still fit two sessions");

console.log("drain-session: ok");
