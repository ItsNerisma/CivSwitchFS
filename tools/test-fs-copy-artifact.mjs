/*
 * Host checks for the copy-artifact decoder; no console and no FS memory involved.
 *
 * The decoder turns the pages below the descriptor array into the three numbers the wave
 * model has never read: the buffer chunk `c`, the slab distance `m` and the distance the
 * shot actually hit. Every one of them is arithmetic over bytes the copy itself laid down,
 * so the cases that matter are cheap to prove here: a whole filler page, a fresh buffer page
 * with its `/..\` prefix, a buffer chunk whose head a later request rewrote, and a page that
 * carries no fringe at all.
 *
 * The model rows are the decision the probe exists for: a measured `(m, c)` pair has to name
 * one guard count, or the artifact did not come from a shot this model predicts.
 */

import assert from "node:assert/strict";
import {
    COPY_PREFIX_BYTES,
    FILLER_BYTE,
    countFillerBefore,
    describeCopyPage,
    describeFillerMap,
    describeShotGeometry,
    formatCopyPage,
    formatFillerMap,
    formatShotRow,
    formatShotVerdict,
    pagesFromDistance
} from "../src/core/helpers/fs-copy-artifact.mjs";

const PAGE_BYTES = 0x1000;
const CHUNK_BYTES = 0x330;

/* ----- A page of the run ----- */

/* The whole page filler: the buffer is somewhere below, this page is only the ruler. */
const fillerPage = blankPage();
fillFiller(fillerPage, 0);
const wholeFiller = describeCopyPage(fillerPage, {chunkBytes: CHUNK_BYTES});

assert.equal(wholeFiller.kind, "filler");
assert.equal(wholeFiller.runStart, 0);
assert.equal(wholeFiller.runBytes, PAGE_BYTES);
assert.equal(wholeFiller.prefixFound, false);
assert.equal(wholeFiller.chunks.every(chunk => chunk.kind === "filler"), true);

/*
 * A fresh buffer page: the copy writes `/..\` at the chunk base and filler behind it. The
 * prefix is what makes the start exact, so the chunk is 1 and the run is 0xCD0 bytes, which
 * is the aim a 3-guard shot at run 1 fires.
 */
const freshPage = blankPage();
writeBytes(freshPage, CHUNK_BYTES, COPY_PREFIX_BYTES);
fillFiller(freshPage, CHUNK_BYTES + COPY_PREFIX_BYTES.length);
const fresh = describeCopyPage(freshPage, {chunkBytes: CHUNK_BYTES});

assert.equal(fresh.kind, "buffer");
assert.equal(fresh.tailStart, CHUNK_BYTES + COPY_PREFIX_BYTES.length);
assert.equal(fresh.runStart, CHUNK_BYTES);
assert.equal(fresh.runBytes, PAGE_BYTES - CHUNK_BYTES);
assert.equal(fresh.runBytes, 0xCD0);
assert.equal(fresh.prefixFound, true);
assert.equal(fresh.chunkIndex, 1);
assert.equal(fresh.aligned, true);
assert.equal(fresh.inSlab, true);
assert.equal(fresh.chunks[0].kind, "zero");
assert.equal(fresh.chunks[1].kind, "copy-start");

/*
 * The same page after a later request reused the buffer chunk and wrote its own path there.
 * The prefix is gone, the fringe start moved by the path length, and the chunk is still 1:
 * the probe can measure `c` on a boot where the promotion already ran.
 */
const reusedPage = blankPage();
writeAscii(reusedPage, CHUNK_BYTES, "/user/save");
fillFiller(reusedPage, CHUNK_BYTES + 10);
const reused = describeCopyPage(reusedPage, {chunkBytes: CHUNK_BYTES});

assert.equal(reused.kind, "buffer");
assert.equal(reused.prefixFound, false);
assert.equal(reused.chunkIndex, 1);
assert.equal(reused.aligned, false);
assert.equal(reused.runStart, CHUNK_BYTES + 10);

/*
 * A page with no fringe at all is not a miss: it is a page that no longer carries the
 * artifact. The decoder must say so instead of guessing a chunk.
 */
const plainPage = blankPage();
const absent = describeCopyPage(plainPage, {chunkBytes: CHUNK_BYTES});

assert.equal(absent.kind, "none");
assert.equal(absent.chunkIndex, -1);
assert.equal(absent.runStart, -1);

/* A free chunk's link is a canonical pointer, which the head classifier reports as such. */
const pointerPage = blankPage();
writeU64(pointerPage, 0x660, 0x35edb67000);
fillFiller(pointerPage, 0x990);
const pointed = describeCopyPage(pointerPage, {chunkBytes: CHUNK_BYTES});

assert.equal(pointed.chunks[2].kind, "pointer");
assert.equal(pointed.chunkIndex, 3);

/* Refusals instead of guesses. */
assert.equal(describeCopyPage([], {}).ok, false);
assert.equal(describeCopyPage(blankPage(), {chunkBytes: 0}).ok, false);

/* ----- The fringe arriving at the array ----- */

const boundaryPage = blankPage();
fillFiller(boundaryPage, 0);

assert.equal(countFillerBefore(boundaryPage, 0x600), 0x600);
assert.equal(countFillerBefore(boundaryPage, 0), 0);
assert.equal(countFillerBefore(boundaryPage, PAGE_BYTES + 8), 0);

const brokenBoundary = blankPage();
fillFiller(brokenBoundary, 0x200);

assert.equal(countFillerBefore(brokenBoundary, 0x600), 0x400);
assert.equal(countFillerBefore(brokenBoundary, 0x300), 0x100);
assert.equal(countFillerBefore(brokenBoundary, 0x200), 0);
assert.equal(countFillerBefore(brokenBoundary, 0x100), 0);

/* ----- From the measured pair to the shot ----- */

/* A 3-page run with the buffer at chunk 4 is the production distance 0x2340. */
const production = describeShotGeometry({pageDistance: 3, chunkIndex: 4});

assert.equal(production.ok, true);
assert.equal(production.distance, 0x2340);
assert.equal(production.match.guardCount, 2);
assert.equal(production.match.aim, 0x2340);
assert.equal(production.match.runPages, 3);

/* The one-page run at chunk 4 is the floor the solver aims at. */
const floorShot = describeShotGeometry({pageDistance: 1, chunkIndex: 4});

assert.equal(floorShot.distance, 0x340);
assert.equal(floorShot.match.guardCount, 2);
assert.equal(floorShot.match.aim, 0x340);

/*
 * The 4-guard regime: dose 8 carves one page and lands the buffer at chunk 3, so a shot at
 * run 3 fires 0x1670 and the artifact shows two pages between the slab bases. This is the row
 * that decides whether today's ladder measured what the model says it measured.
 */
const fourGuards = describeShotGeometry({pageDistance: 2, chunkIndex: 3});

assert.equal(fourGuards.distance, 0x1670);
assert.equal(fourGuards.match.guardCount, 4);
assert.equal(fourGuards.match.carvedPages, 1);
assert.equal(fourGuards.match.runPages, 3);
assert.equal(fourGuards.match.aim, 0x1670);

/* A chunk no guard count produces has to come back unmatched, not rounded to a neighbour. */
const unmatched = describeShotGeometry({pageDistance: 2, chunkIndex: 7});

assert.equal(unmatched.ok, true);
assert.equal(unmatched.match, null);
assert.match(formatShotVerdict(unmatched, 7), /no guard count/);

/* The measured distance has to decompose into whole pages, or the numbers describe nothing. */
assert.deepEqual(pagesFromDistance({distance: 0x2340, chunkIndex: 4}), {ok: true, pages: 3});
assert.deepEqual(pagesFromDistance({distance: 0x340, chunkIndex: 4}), {ok: true, pages: 1});
assert.deepEqual(pagesFromDistance({distance: 0xCD0, chunkIndex: 1}), {ok: true, pages: 1});
assert.equal(pagesFromDistance({distance: 0x1000, chunkIndex: 1}).ok, false);
assert.equal(pagesFromDistance({distance: 0, chunkIndex: 4}).ok, false);

/* A chunk offset in the array slab shifts the distance and is allowed to do so. */
assert.deepEqual(pagesFromDistance({distance: 0x2340 + 0x600, chunkIndex: 4, arrayChunk: 1}),
                 {ok: true, pages: 3});

/* ----- Where the non-filler bytes are ----- */

/*
 * A page whose fringe starts mid-chunk is the case the console produced: filler to the end,
 * a short run of non-filler bytes below it, and filler again under that. The map has to name
 * the run, because the run is the only thing that says whether the fringe belongs to a hit or
 * to a short write over an older one.
 */
const holeyPage = blankPage();
fillFiller(holeyPage, 0);
writeBytes(holeyPage, 0xf15, new Array(19).fill(0));
const holeyMap = describeFillerMap(holeyPage);

assert.equal(holeyMap.ranges.length, 1);
assert.equal(holeyMap.ranges[0].start, 0xf15);
assert.equal(holeyMap.ranges[0].length, 19);
assert.match(formatFillerMap(holeyMap), /^map: \+0xf15 \(19B /);

/*
 * The fresh page's map is one run from the zeroed chunk to the end of the prefix: the zeros and
 * `/..\` are contiguous, and only the filler above them separates them into anything else.
 */
const freshMap = describeFillerMap(freshPage);

assert.equal(freshMap.ranges.length, 1);
assert.equal(freshMap.ranges[0].start, 0);
assert.equal(freshMap.ranges[0].length, CHUNK_BYTES + COPY_PREFIX_BYTES.length);

/* A page of nothing but filler carries no evidence at all, and says so. */
assert.match(formatFillerMap(describeFillerMap(fillerPage)), /page is all filler/);

/* More runs than the log keeps are truncated instead of dropped silently. */
const busyPage = blankPage();
fillFiller(busyPage, 0);

for (let index = 0; index < 12; index++) {
    busyPage[index * 0x100] = 0x11;
}

const busyMap = describeFillerMap(busyPage, {maxRanges: 8});

assert.equal(busyMap.ranges.length, 8);
assert.equal(busyMap.truncated, true);
assert.match(formatFillerMap(busyMap), / · more$/);

assert.equal(describeFillerMap([]).ok, false);

/* ----- The lines the run log keeps ----- */

assert.match(formatCopyPage(wholeFiller), /^kind=filler · run=0x1000 from \+0x0 · .*heads=B B B B B$/);
assert.match(formatCopyPage(fresh), /^kind=buffer · run=0xcd0 from \+0x330 · chunk=1 · head=copy-prefix/);
assert.match(formatCopyPage(reused), /chunk=1 \(chunk relocated/);
assert.match(formatCopyPage(absent), /^kind=none · no filler suffix/);
assert.match(formatShotRow(production.match), /^2 guards · dose 4 chunks · carves 0 page\(s\) · c=4 · run 3 pages · aim 0x2340/);
assert.match(formatShotVerdict(production, 4), /matches 2 guards/);

console.log("fs-copy-artifact: ok");

function blankPage() {
    return new Array(PAGE_BYTES).fill(0);
}

function fillFiller(bytes, from) {
    for (let index = from; index < bytes.length; index++) {
        bytes[index] = FILLER_BYTE;
    }
}

function writeBytes(bytes, offset, values) {
    values.forEach((value, index) => {
        bytes[offset + index] = value;
    });
}

function writeAscii(bytes, offset, text) {
    writeBytes(bytes, offset, Array.from(text, character => character.charCodeAt(0)));
}

function writeU64(bytes, offset, value) {
    let word = BigInt(value);

    for (let index = 0; index < 8; index++) {
        bytes[offset + index] = Number(word & 0xFFn);
        word >>= 8n;
    }
}
