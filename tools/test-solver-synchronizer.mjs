/*
 * Host tests for the solver wave's synchronizer invariant.
 *
 * The burst that builds page P keeps one class-2 chunk, the permanent. That chunk is what stops
 * P dissolving at the retire, so the fill can put the page back together and the wave's release
 * has a page to hand to the guards. The allocator serves the partial slab's holes first, and
 * their count is unreadable: the permanent's index has to hold for every state. The old index
 * 64 held only until 64 holes, which this file proves by enumeration.
 */

import assert from "node:assert/strict";
import {
    locateSynchronizerPermanent,
    SYNCHRONIZER_PAGE_OBJECTS,
    SYNCHRONIZER_PERMANENT_INDEX
} from "../examples/probe-solver-f.mjs";

/* ----- Shape ----- */

assert.equal(SYNCHRONIZER_PAGE_OBJECTS, 128, "the class-2 page holds 128 chunks of 0x20");
assert.equal(SYNCHRONIZER_PERMANENT_INDEX, 127, "the permanent keeps the page's last slot");

/* ----- The production index, every prior-hole count ----- */

const states = SYNCHRONIZER_PAGE_OBJECTS;
let held = 0;

for (let priorHoles = 0; priorHoles < states; priorHoles++) {
    const location = locateSynchronizerPermanent({priorHoles});

    assert.equal(location.ok, true, "every hole count in 0..127 is a legal state");
    assert.equal(location.inFirstFreshPage, true,
                 "index 127 stays in the first fresh page at " + priorHoles + " holes");
    assert.equal(location.page, "fresh");
    assert.equal(location.pageIndex, 0);
    assert.equal(location.slot, 127 - priorHoles,
                 "the slot walks down as the partial slab takes more of the burst");
    assert.equal(location.firstFresh, priorHoles);
    assert.equal(location.lastFresh, priorHoles + 127);

    held++;
}

assert.equal(held, 128, "all 128 states are covered");

/* ----- The index this solver carried: sound up to 64 holes, then blind ----- */

let sound = 0;
let blind = 0;

for (let priorHoles = 0; priorHoles < states; priorHoles++) {
    const location = locateSynchronizerPermanent({permanentIndex: 64, priorHoles});

    if (location.inFirstFreshPage) {
        sound++;
        assert.equal(location.slot, 64 - priorHoles, "the 65th slot survives " + priorHoles + " holes");
    } else {
        blind++;
        assert.equal(location.page, "partial", "past 64 holes the permanent never reaches P");
        assert.equal(location.slot, null, "a hole's position inside the old slab is unknown");
    }
}

assert.equal(sound, 65, "index 64 holds for 65 of the 128 entry states");
assert.equal(blind, 63, "and loses the page for the other 63");
assert.deepEqual(locateSynchronizerPermanent({permanentIndex: 64, priorHoles: 64}), {
    ok: true,
    page: "fresh",
    pageIndex: 0,
    slot: 0,
    firstFresh: 64,
    lastFresh: 191,
    inFirstFreshPage: true
}, "the last state index 64 survives is the hole count that puts it at slot 0");

assert.equal(locateSynchronizerPermanent({permanentIndex: 64, priorHoles: 65}).inFirstFreshPage,
             false, "one hole more and the permanent is in the slab below");

/* ----- The fork's shape: 255 objects, permanent at 127 ----- */

for (let priorHoles = 0; priorHoles < states; priorHoles++) {
    const location = locateSynchronizerPermanent({objects: 255, priorHoles});

    assert.equal(location.inFirstFreshPage, true,
                 "the fork's anchor holds at " + priorHoles + " holes too");
    assert.equal(location.slot, 127 - priorHoles);
}

/* A two-page burst whose permanent sits on the second page does not anchor P. */
assert.equal(locateSynchronizerPermanent({objects: 255, permanentIndex: 200, priorHoles: 0})
    .inFirstFreshPage, false, "index 200 is on the second fresh page, not P");
assert.equal(locateSynchronizerPermanent({objects: 255, permanentIndex: 200, priorHoles: 0})
    .pageIndex, 1);

/* ----- Guards ----- */

assert.equal(locateSynchronizerPermanent({priorHoles: 128}).ok, false,
             "the partial slab cannot hold a whole page of holes");
assert.equal(locateSynchronizerPermanent({priorHoles: -1}).ok, false, "negative holes");
assert.equal(locateSynchronizerPermanent({permanentIndex: 128}).ok, false,
             "the index must be a slot of the burst");
assert.equal(locateSynchronizerPermanent({objects: 64, permanentIndex: 127}).ok, false,
             "an index past the burst's size is not a slot");
assert.equal(locateSynchronizerPermanent({pageObjects: 1}).ok, false,
             "a page of one chunk has no fresh-page arithmetic");

console.log("solver-synchronizer: ok");
