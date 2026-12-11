/*
 * Drain composition for the solver wave's class-42 free-chunk sweep.
 *
 * The solver builds page P and needs the trigger's 0x301 scratch to be the fifth chunk of P's
 * class-42 slab, so d = 0x1000 - 4 * 0x330 = 0x340. The free list holds f chunks before the
 * wave, and the guards are served from them instead of carving P. f cannot be read over IPC
 * (ALLOC-15: c5 cannot see slab carves; no command exposes the slab list), so the wave adds
 * "drainer" renames whose chunks absorb the free list, then walks f UP from 0: f = 0 is the
 * only value whose geometry the aim assumes (WAVE-23), and a miss at f = 0 means the free
 * list outlasted the drainers, so the next attempt absorbs one chunk more. Starting at the
 * maximum walked the other way, and it gave the one attempt that owns the released page P to
 * the least likely f.
 *
 * This module is pure arithmetic: no runtime binding, so the host test can replay every f
 * without a console.
 */

/* The class-42 stride: five chunks per 0x1000 page, the last 0x10 bytes unusable. */
export const DRAIN_CHUNK_BYTES = 0x330;
/* The sweep's upper bound. Four armed drainers cover it: three long and one short. */
export const DRAIN_MAX_F = 6;
/* A long rename holds two class-42 chunks: both 0x301 normalized paths. */
export const DRAIN_CHUNKS_PER_LONG = 2;
/*
 * A short rename holds one: its source normalizes to 0x301, but a destination below 0x2FF
 * copies into class 41 and leaves the class-42 free list alone.
 */
export const DRAIN_CHUNKS_PER_SHORT = 1;
/* The guards the solver wave always fires: two renames, four class-42 chunks, chunk 0 to 3. */
export const SWEEP_GUARD_WORKERS = 2;
export const SWEEP_GUARD_CHUNKS = SWEEP_GUARD_WORKERS * DRAIN_CHUNKS_PER_LONG;

/**
 * Plan the drainer mix that absorbs exactly `f` class-42 chunks.
 *
 * An even f needs f/2 long drainers. An odd f needs (f-1)/2 long drainers plus one short one,
 * because a long drainer cannot take a single chunk.
 *
 * @param {number} f Free class-42 chunks to absorb, 0..DRAIN_MAX_F.
 * @returns {{ok: true, f: number, longDrainers: number, shortDrainers: number,
 *     totalDrainChunks: number, totalWorkers: number} |
 *     {ok: false, error: string}}
 */
export function planDrainComposition(f) {
    if (!Number.isInteger(f) || f < 0) {
        return {ok: false, error: "f must be a non-negative integer"};
    }

    if (f > DRAIN_MAX_F) {
        return {ok: false, error: "f " + f + " is above the drain maximum " + DRAIN_MAX_F};
    }

    const longDrainers = Math.floor(f / DRAIN_CHUNKS_PER_LONG);
    const shortDrainers = f % DRAIN_CHUNKS_PER_LONG;
    const totalDrainChunks = longDrainers * DRAIN_CHUNKS_PER_LONG +
        shortDrainers * DRAIN_CHUNKS_PER_SHORT;

    return {
        ok: true,
        f: f,
        longDrainers: longDrainers,
        shortDrainers: shortDrainers,
        totalDrainChunks: totalDrainChunks,
        totalWorkers: longDrainers + shortDrainers + SWEEP_GUARD_WORKERS
    };
}

/**
 * Decide what one sweep attempt proved, and whether the walk continues.
 *
 * The readback is the only verdict: an alias means the header reached the target array. A
 * clean miss with every expected handler parked means the free list was longer than this f
 * absorbed, so the next attempt drains one chunk more. A miss with handlers still missing
 * means the parking itself failed; there is budget for one more try at the same f when the
 * caller leaves a retry.
 *
 * @param {{readback: string, parkedCount: number, expectedParked: number,
 *     retriesLeft: number}} result Attempt witness.
 * @returns {{action: "success" | "advance" | "retry" | "abort", reason: string}}
 */
export function decideSweepAction({readback, parkedCount, expectedParked, retriesLeft}) {
    if (readback === "aliased") {
        return {action: "success", reason: "the forged header reached the target array"};
    }

    if (readback !== "original") {
        return {action: "abort", reason: "readback " + readback + " cannot be judged"};
    }

    if (parkedCount >= expectedParked) {
        return {action: "advance", reason: "every expected handler parked; the free list outlasted the drainers"};
    }

    if (retriesLeft > 0) {
        return {action: "retry", reason: "parking came short of the expected handlers"};
    }

    return {action: "advance", reason: "parking came short and no retry is budgeted"};
}

/* ----- Adjacency verdict ----- */

/*
 * The aim assumes two page facts: the guards' class-42 slab carves the page the release
 * returned, and the victim's class-51 slab starts at that page + 0x1000. Neither address is
 * readable (cmd 1009 has no free-page counter for the expHeap, and a byte total cannot count
 * pages while slabs hold free chunks), so the verdict below does not measure them. It checks
 * the premises that, together with the allocator's rules, are the proof:
 *
 *   release  the apply burst materialised exactly one page. Fewer means the page never left
 *            its slab; more means a bigger block came back, and the 0x1000 step no longer
 *            holds whatever the guards carve.
 *   churn    the window between the close and the guards moved nothing. A page freed after
 *            ours would sit at the head of the one-page list, and the guards would take it.
 *   clones   the guards' clones cost chunks, not a page. A clone that carves a page takes the
 *            head before the renames do.
 *   dose     the guards' window paid a page: the class-42 slab carved fresh. The four chunks
 *            are the parking premise's job, because the decisive read can land between the
 *            two guards' allocations.
 *   parking  both handlers were still in the service when the trigger fired. A handler that
 *            returned released its chunks, and the dose then cannot frame the page.
 *
 * A "proven" verdict followed by `readback=original` is the evidence that the copy landed
 * where the geometry says and the victim was not there: the page above the released one is
 * the leg the chain does not gate, and the one the fork's manufactured gap forces.
 *
 * Only a wave's first attempt can read the release premise: later attempts carve the page
 * their predecessor freed, so the verdict reports "unread" instead of a guess.
 */
export const ADJACENCY_RELEASE_FLOOR = 0xD00;
export const ADJACENCY_RELEASE_CEILING = 0x1100;
export const ADJACENCY_CHURN_CEILING = 0x800;
export const ADJACENCY_CLONE_CEILING = 0x800;
/*
 * The dose premise certifies the PAGE, not the frame: the charge must carry a page carve and
 * nothing beyond a page plus the guards' four chunks. The chunk count in the charge is not a
 * premise, because the decisive read can land between the two guards' allocations: the
 * 14:57:07 crossing read 0x1610 (a page and two chunks) while both handlers were parked, so
 * the second guard's chunks simply fell after the read. The four chunks are certified by the
 * parking snapshot instead: a handler whose completion byte is still clear had not returned,
 * so its two chunks were alive when the trigger took its fifth. Four chunks alone (0xCC0) mean
 * no page was carved in the window, and the guards were served by a partial slab.
 *
 * The attempt's drainers hold their own class-42 chunks through the trigger (the f stock,
 * not the page's dose), so the ceiling widens by those chunks. Without the widening a sound
 * warm attempt reads 0x2270 -- a page, the guards' four and a long drainer's two -- and the
 * page premise would refuse it.
 */
export const ADJACENCY_DOSE_FLOOR = 0xF00;
export const ADJACENCY_DOSE_CEILING = 0x1D00;

function isReadable(value) {
    return typeof value === "number" && Number.isFinite(value);
}

/**
 * Judge whether the adjacency's premises held for one sweep attempt.
 *
 * The verdict is observational: it says which premise was read, which failed, or that the
 * attempt cannot be judged. A refusal names the first premise that failed, in the order the
 * chain depends on them.
 *
 * @param {{releaseBytes: number|null, churnBytes: number|null, cloneBytes: number|null,
 *     charges: Array<number|null>, parkedCount: number, expectedParked: number,
 *     firstAttempt: boolean, drainerChunks?: number}} attempt
 * @returns {{verdict: "proven" | "refused" | "unread", premise: string | null}}
 */
export function judgeAdjacency({releaseBytes, churnBytes, cloneBytes, charges,
    parkedCount, expectedParked, firstAttempt, drainerChunks = 0}) {
    if (!firstAttempt) {
        return {verdict: "unread", premise: "release"};
    }

    if (!isReadable(releaseBytes)) {
        return {verdict: "unread", premise: "release"};
    }

    if (releaseBytes < ADJACENCY_RELEASE_FLOOR || releaseBytes > ADJACENCY_RELEASE_CEILING) {
        return {verdict: "refused", premise: "release"};
    }

    if (!isReadable(churnBytes)) {
        return {verdict: "unread", premise: "churn"};
    }

    if (Math.abs(churnBytes) > ADJACENCY_CHURN_CEILING) {
        return {verdict: "refused", premise: "churn"};
    }

    if (!isReadable(cloneBytes)) {
        return {verdict: "unread", premise: "clones"};
    }

    if (Math.abs(cloneBytes) > ADJACENCY_CLONE_CEILING) {
        return {verdict: "refused", premise: "clones"};
    }

    const readable = (charges || []).filter(isReadable);

    if (!readable.length) {
        return {verdict: "unread", premise: "dose"};
    }

    const ceiling = ADJACENCY_DOSE_CEILING + drainerChunks * DRAIN_CHUNK_BYTES;
    const inBand = readable.some(charge =>
        charge >= ADJACENCY_DOSE_FLOOR && charge <= ceiling);

    if (!inBand) {
        return {verdict: "refused", premise: "dose"};
    }

    if (parkedCount < expectedParked) {
        return {verdict: "refused", premise: "parking"};
    }

    return {verdict: "proven", premise: null};
}

/* ----- Synchronizer invariant ----- */

/*
 * The burst that builds page P opens PAGE_OBJECTS class-2 objects, keeps one (the permanent)
 * and retires the other 127; the 127 children then fill the page. The kept chunk is what stops
 * P's slab dissolving at the retire: a class-2 slab with no live chunk hands its page back, and
 * the fill would carve whichever one-page block sits at the head, not P.
 *
 * The allocator serves the partial slab's free slots before it carves a fresh page, so the
 * permanent only stays in P when its index is at least the number of holes that slab still
 * held. That count is unreadable over IPC and spans 0..PAGE_OBJECTS-1, so only the page's last
 * slot holds for every state. Index 127 is the fork's TARGET_ADJACENT anchor for the same
 * reason; index 64 silently leaves the page as soon as the partial slab has 65 holes.
 */
export const SYNCHRONIZER_PAGE_OBJECTS = 128;
export const SYNCHRONIZER_PERMANENT_INDEX = SYNCHRONIZER_PAGE_OBJECTS - 1;

/**
 * Where a burst's permanent chunk lands, for a given prior-hole count.
 *
 * The partial slab's `priorHoles` free slots are served first, then fresh pages in slot order,
 * so burst index `permanentIndex` lands at offset `permanentIndex - priorHoles` in the first
 * fresh page. The interesting answer is `inFirstFreshPage`: when it is true the permanent
 * keeps P alive across the retire whatever the state was, and the fill puts the page back
 * together exactly.
 *
 * @param {{objects?: number, pageObjects?: number, permanentIndex?: number,
 *     priorHoles?: number}} burst Burst shape and the state it runs in.
 * @returns {{ok: true, page: "partial" | "fresh", pageIndex: number, slot: number,
 *     firstFresh: number, lastFresh: number, inFirstFreshPage: boolean} |
 *     {ok: false, error: string}}
 */
export function locateSynchronizerPermanent({objects = SYNCHRONIZER_PAGE_OBJECTS,
    pageObjects = SYNCHRONIZER_PAGE_OBJECTS, permanentIndex = SYNCHRONIZER_PERMANENT_INDEX,
    priorHoles = 0} = {}) {
    if (!Number.isInteger(pageObjects) || pageObjects < 2) {
        return {ok: false, error: "pageObjects must be at least 2"};
    }

    if (!Number.isInteger(objects) || objects < 1 || objects > pageObjects * 64) {
        return {ok: false, error: "objects must be a positive burst size"};
    }

    if (!Number.isInteger(permanentIndex) || permanentIndex < 0 || permanentIndex >= objects) {
        return {ok: false, error: "permanentIndex must be a slot of the burst"};
    }

    if (!Number.isInteger(priorHoles) || priorHoles < 0 || priorHoles >= pageObjects) {
        return {ok: false, error: "priorHoles must be 0..pageObjects-1"};
    }

    const firstFresh = priorHoles;
    const lastFresh = firstFresh + pageObjects - 1;

    if (permanentIndex < firstFresh) {
        return {ok: true, page: "partial", pageIndex: -1, slot: null,
            firstFresh, lastFresh, inFirstFreshPage: false};
    }

    const offset = permanentIndex - firstFresh;

    return {ok: true, page: "fresh", pageIndex: Math.floor(offset / pageObjects),
        slot: offset % pageObjects, firstFresh, lastFresh,
        inFirstFreshPage: offset < pageObjects};
}

/* ----- Settled level ----- */

/*
 * cmd 1009 returns the minimum free since the previous read, not a level: a single sample is
 * the deepest point of the interval before it. Two consecutive identical samples are the only
 * reading that is the level itself, because an interval with no dip has its minimum at its
 * end. So every bracket that claims a delta settles both ends first, exactly as the fork's
 * settledMemory does, and stops short of refusing anything: on a live host the counter may
 * never be quiet, and an unsettled bracket is a premise we cannot read, not an invalid boot.
 */
export const SETTLE_MAX_POLLS = 10;
export const SETTLE_POLL_MS = 20;

/**
 * The first level two consecutive samples agree on.
 *
 * @param {number[]} readings Samples in the order they were taken, oldest first.
 * @param {{maxPolls?: number}} options Poll budget; a pair found past it does not count.
 * @returns {{ok: true, free: number, polls: number, moved: number} |
 *     {ok: false, reason: string, polls: number, moved: number}}
 * `polls` counts the samples used, `moved` the transitions seen before the pair: a churn
 * metric that needs no extra instrumentation.
 */
export function settledLevel(readings, {maxPolls = SETTLE_MAX_POLLS} = {}) {
    const series = readings || [];
    let previous = null;
    let used = 0;
    let moved = 0;

    for (let index = 0; index < series.length && used < maxPolls; index++) {
        const value = series[index];

        if (typeof value !== "number" || !Number.isFinite(value)) {
            continue;
        }

        used++;

        if (previous !== null && value === previous) {
            return {ok: true, free: value, polls: index + 1, moved};
        }

        if (previous !== null) {
            moved++;
        }

        previous = value;
    }

    if (used < 2) {
        return {ok: false, reason: "too-few-samples", polls: used, moved};
    }

    return {ok: false, reason: "unsettled", polls: used, moved};
}

/*
 * The landing verdict, the 2026-12-10 protocol's instrument. A failed release has two
 * signatures a fixed wait cannot tell apart: tranches still in flight when the next phase
 * started (the wait left too early), or the return landed and the live game ate it back
 * (no wait can help). The verdict reads the samples a close pass already collects over its
 * own wait and names the regime: "steps-late" -- a level the counter certified rose again,
 * so the landing was still running; "eaten-after-max" -- the counter peaked then declined,
 * so the bytes came back and were consumed; "stable" -- neither. A pass that still
 * misbehaves against a stable verdict settles the third regime the old floor comment claims:
 * the class settles later than the counter (CLOSE_SETTLE_FLOOR_MS, 1-in-5 against 3-in-5
 * crossings) -- and that regime's signal is the pass's own serves, not this counter.
 *
 * The step threshold walks between the noise and the signal: the counter jitters 0x50, the
 * measured tranche was 0x1080, one light is 0x1C48 -- 0x1000 rejects the jitter and accepts
 * both real events.
 */
export const LANDING_STEP_BYTES = 0x1000;

/**
 * Classify a close pass's landing samples.
 *
 * @param {Array<{t: number, free: number}>} series Chronological samples; t is milliseconds
 * since the closes finished, free is the counter reading. The first sample belongs to the
 * interval before the closes (ALLOC-61: it reads the trough), and the classifier tolerates
 * it because every decision needs a pair or a margin, never a single reading.
 * @param {{stepBytes?: number}} options stepBytes overrides the tranche/eat threshold.
 * @returns {{ok: boolean, reason?: string, verdict: string, flatAtMs: number|null,
 * maxFree: number|null, lastFree: number|null, samples: number}} verdict is one of
 * "stable", "steps-late", "steps" (climbed without ever pausing), "eaten-after-max",
 * "steps-then-eaten", or "unread" with ok false.
 */
export function classifyLanding(series, {stepBytes = LANDING_STEP_BYTES} = {}) {
    const points = [];

    for (const point of series || []) {
        if (point && Number.isFinite(point.t) && Number.isFinite(point.free)) {
            points.push(point);
        }
    }

    if (points.length < 3) {
        return {ok: false, reason: "too-few-samples", verdict: "unread",
            flatAtMs: null, maxFree: null, lastFree: null, samples: points.length};
    }

    let flatIndex = null;

    for (let index = 1; index < points.length; index++) {
        if (points[index].free === points[index - 1].free) {
            flatIndex = index;
            break;
        }
    }

    let maxIndex = 0;

    for (let index = 1; index < points.length; index++) {
        if (points[index].free > points[maxIndex].free) {
            maxIndex = index;
        }
    }

    const maxFree = points[maxIndex].free;
    const lastFree = points[points.length - 1].free;
    let steps;

    if (flatIndex === null) {
        steps = maxFree - points[0].free > stepBytes;
    } else {
        steps = maxIndex >= flatIndex && maxFree - points[flatIndex].free > stepBytes;
    }

    const eaten = maxIndex < points.length - 1 && maxFree - lastFree > stepBytes;

    let verdict;

    if (steps && eaten) {
        verdict = "steps-then-eaten";
    } else if (steps) {
        verdict = flatIndex === null ? "steps" : "steps-late";
    } else if (eaten) {
        verdict = "eaten-after-max";
    } else {
        verdict = "stable";
    }

    return {ok: true, verdict,
        flatAtMs: flatIndex === null ? null : points[flatIndex].t,
        maxFree, lastFree, samples: points.length};
}
