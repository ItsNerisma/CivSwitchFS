/*
 * Host tests for the solver wave's adjacency verdict.
 *
 * The aim assumes the guards' class-42 slab carves the page the release returned, and that the
 * victim's class-51 slab starts one page above it. No IPC read exposes either address, so the
 * solver checks the premises that, with the allocator's rules, are the proof. A wrong band here
 * either refuses a sound attempt or, worse, calls a broken one proven, and the console is the
 * only place the wave runs. Five readings, four bands, one ordering: all pure, replayed here.
 */

import assert from "node:assert/strict";
import {
    ADJACENCY_CHURN_CEILING,
    ADJACENCY_CLONE_CEILING,
    ADJACENCY_DOSE_CEILING,
    ADJACENCY_DOSE_FLOOR,
    ADJACENCY_RELEASE_CEILING,
    ADJACENCY_RELEASE_FLOOR,
    judgeAdjacency
} from "../examples/probe-solver-f.mjs";

/* ----- Bands ----- */

assert.equal(ADJACENCY_RELEASE_FLOOR, 0xD00, "the apply gate's own floor is the release's");
assert.equal(ADJACENCY_RELEASE_CEILING, 0x1100, "more than a page is not one page");
assert.equal(ADJACENCY_CHURN_CEILING, 0x800, "half a page of traffic is not a page free");
assert.equal(ADJACENCY_CLONE_CEILING, 0x800, "the clones may cost chunks, never a page");
assert.equal(ADJACENCY_DOSE_FLOOR, 0xF00, "the proof wants a page, the chunks are the parking's");
assert.equal(ADJACENCY_DOSE_CEILING, 0x1D00, "beyond a page and four chunks the frame is not ours");

function judge(overrides = {}) {
    return judgeAdjacency({
        releaseBytes: 0xFA0,
        churnBytes: 0x0,
        cloneBytes: 0x20,
        charges: [0x1C10, -0x80],
        parkedCount: 2,
        expectedParked: 2,
        firstAttempt: true,
        ...overrides
    });
}

/* ----- The attempt the 14:26:23 run measured ----- */

assert.deepEqual(judge(), {verdict: "proven", premise: null},
                 "the 14:26:23 wave held every premise: apply=0xfa0, churn=0x0, clones=0x20, dose 0x1c10");

/* ----- Release ----- */

assert.deepEqual(judge({releaseBytes: 0xD00}), {verdict: "proven", premise: null},
                 "the gate's floor is a page, since four opens of 0x18 leave 0xfa0");
assert.deepEqual(judge({releaseBytes: 0x1100}), {verdict: "proven", premise: null},
                 "the ceiling still counts one page");
assert.deepEqual(judge({releaseBytes: 0xCFF}), {verdict: "refused", premise: "release"},
                 "below the floor the page never left its slab");
assert.deepEqual(judge({releaseBytes: 0x2000}), {verdict: "refused", premise: "release"},
                 "two pages back move the aim's 0x1000 step");
assert.deepEqual(judge({releaseBytes: null}), {verdict: "unread", premise: "release"},
                 "an unsampled release cannot be judged");

/* ----- Churn ----- */

assert.deepEqual(judge({churnBytes: 0x800}), {verdict: "proven", premise: null},
                 "chunk traffic inside the band leaves the head alone");
assert.deepEqual(judge({churnBytes: 0x801}), {verdict: "refused", premise: "churn"},
                 "a page freed after ours would head the list and be taken");
assert.deepEqual(judge({churnBytes: -0x1000}), {verdict: "refused", premise: "churn"},
                 "a page demand in the wait window takes the page before the guards");
assert.deepEqual(judge({churnBytes: null}), {verdict: "unread", premise: "churn"},
                 "an unsampled window cannot be judged");

/* ----- Clones ----- */

assert.deepEqual(judge({cloneBytes: -0x1000}), {verdict: "refused", premise: "clones"},
                 "a clone that carves a page takes the released one");
assert.deepEqual(judge({cloneBytes: -0x800}), {verdict: "proven", premise: null},
                 "the clone band covers the four chunks a guard clone can cost");
assert.deepEqual(judge({cloneBytes: null}), {verdict: "unread", premise: "clones"},
                 "an unsampled clone window cannot be judged");

/* ----- Dose ----- */

assert.deepEqual(judge({charges: [0xCC0]}), {verdict: "refused", premise: "dose"},
                 "four chunks alone mean a partial slab served the guards, not a page");
assert.deepEqual(judge({charges: [0x1610]}), {verdict: "proven", premise: null},
                 "a page and two chunks is a page: the 14:57:07 reading, both handlers parked");
assert.deepEqual(judge({charges: [0xF00]}), {verdict: "proven", premise: null},
                 "the floor still admits a page minus the request's transients");
assert.deepEqual(judge({charges: [0xEF0]}), {verdict: "refused", premise: "dose"},
                 "below the floor the window paid chunks, not a page");
assert.deepEqual(judge({charges: [0x1D00]}), {verdict: "proven", premise: null},
                 "the ceiling still admits a page and four chunks");
assert.deepEqual(judge({charges: [0x1D10]}), {verdict: "refused", premise: "dose"},
                 "a page and five chunks is the trigger's scratch inside the window");
assert.deepEqual(judge({charges: [null, 0x1C80]}), {verdict: "proven", premise: null},
                 "one readable sample in band is enough");
assert.deepEqual(judge({charges: [0x1CC0, 0xF00]}), {verdict: "proven", premise: null},
                 "a page plus four chunks is the frame's signature");
assert.deepEqual(judge({charges: [0x2270], parkedCount: 3, expectedParked: 3, drainerChunks: 2}),
                 {verdict: "proven", premise: null},
                 "the drainer's two chunks widen the ceiling: a page, four guards and a long drainer");
assert.deepEqual(judge({charges: [0x2270]}), {verdict: "refused", premise: "dose"},
                 "without the drainer count the same reading is beyond the page and four guards");
assert.deepEqual(judge({charges: [0x2360], drainerChunks: 2}), {verdict: "proven", premise: null},
                 "the widened ceiling still admits a page and four chunks plus the drainer");
assert.deepEqual(judge({charges: [0x2370], drainerChunks: 2}), {verdict: "refused", premise: "dose"},
                 "beyond the widened ceiling the frame is not ours");
assert.deepEqual(judge({charges: [null, null]}), {verdict: "unread", premise: "dose"},
                 "no accounting reply cannot be judged");
assert.deepEqual(judge({charges: []}), {verdict: "unread", premise: "dose"},
                 "an empty sample list cannot be judged");

/* ----- Parking ----- */

assert.deepEqual(judge({parkedCount: 1}), {verdict: "refused", premise: "parking"},
                 "a handler that returned released its chunks");
assert.deepEqual(judge({parkedCount: 3, expectedParked: 3}), {verdict: "proven", premise: null},
                 "the drainers count in the expected total too");

/* ----- Ordering and the later attempts ----- */

assert.deepEqual(judge({releaseBytes: 0, churnBytes: 0x1000}), {verdict: "refused", premise: "release"},
                 "the first failing premise is the one reported");
assert.deepEqual(judge({firstAttempt: false}), {verdict: "unread", premise: "release"},
                 "later attempts carve their predecessor's page, so the release is unreadable");
assert.deepEqual(judge({firstAttempt: false, releaseBytes: 0, parkedCount: 0}),
                 {verdict: "unread", premise: "release"},
                 "a later attempt is never refused on its predecessor's page");

console.log("solver-adjacency: ok");
