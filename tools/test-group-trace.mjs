/*
 * Host-side test for the reservation-group cycle trace. The counters and the group only exist
 * on the console, so this drives the helper over a fake runtime API and checks the property
 * production depends on: with the trace off, no counter read ever runs.
 */

import assert from "node:assert/strict";

const calls = {counters: 0, groups: 0};
const lines = [];
let countersFail = false;

globalThis.log = async message => {
    lines.push(message);
};

globalThis.__CIVSWITCH_CORE_API__ = {
    waitMs: () => Promise.resolve(),
    openReservationGroup: (rootSession, pktBuf, count) => {
        calls.groups++;
        return {ok: true, count, rootSession};
    },
    readAllocationCounters: () => {
        calls.counters++;

        if (countersFail) {
            return null;
        }

        const vector = new Array(16).fill(0);
        vector[3] = 0x4000 * calls.counters;
        vector[5] = 0x1b30 * calls.counters;

        return vector;
    }
};

const {setVerboseLogging} = await import("../src/core/logger.mjs");
const {openReservationGroupCycle} = await import("../src/core/helpers/group-trace.mjs");

// ----- trace off: the group opens and nothing else happens -----

const offGroup = openReservationGroupCycle({config: {TRACE_GROUP_CYCLE: false},
    label: "pin-group-cycle", pktBuf: null, rootSession: 7});

assert.equal(offGroup.ok, true);
assert.equal(offGroup.count, 59);
assert.equal(offGroup.rootSession, 7);
assert.equal(calls.groups, 1);
assert.equal(calls.counters, 0);
assert.equal(lines.length, 0);

// missing knob in an older config object reads as off

openReservationGroupCycle({config: {}, label: "pin-group-cycle", pktBuf: null, rootSession: 7});
assert.equal(calls.counters, 0);

// ----- trace on, verbose off: the line cannot print, so the reads are not paid -----

openReservationGroupCycle({config: {TRACE_GROUP_CYCLE: true}, label: "pin-group-cycle",
    pktBuf: null, rootSession: 7});
assert.equal(calls.counters, 0);
assert.equal(lines.length, 0);

// ----- trace on, verbose on: two reads and one line -----

setVerboseLogging(true);
lines.length = 0;

const tracedGroup = openReservationGroupCycle({config: {TRACE_GROUP_CYCLE: true},
    label: "copy-group-cycle", pktBuf: null, rootSession: 7});

assert.equal(tracedGroup.ok, true);
assert.equal(calls.counters, 2);
assert.equal(lines.length, 1);
assert.match(lines[0], /^OPEN: label=copy-group-cycle · c3=\+0x4000 · c5=\+0x1b30 · pages=\+4p/);

// a failed counter read keeps the group and prints nothing

countersFail = true;
lines.length = 0;

const unreadableGroup = openReservationGroupCycle({config: {TRACE_GROUP_CYCLE: true},
    label: "address-group-cycle", pktBuf: null, rootSession: 7});

assert.equal(unreadableGroup.ok, true);
assert.equal(lines.length, 0);

countersFail = false;

// the count stays a parameter, so the helper does not hard-code 59 twice

const smallGroup = openReservationGroupCycle({config: {TRACE_GROUP_CYCLE: true},
    label: "pin-group-cycle", pktBuf: null, rootSession: 7, count: 4});

assert.equal(smallGroup.count, 4);

console.log("Group cycle trace tests passed.");
