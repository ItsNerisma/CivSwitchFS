/*
 * Host-side test for the cache floor schedule. The gates that consume these values only
 * run on the console, so this test pins the resolver: which attempt gets which floors,
 * what an empty schedule means, and that resolving twice cannot drift.
 */

import assert from "node:assert/strict";

import {createFspIdentityConfig, resolveCacheFloors} from "../src/core/config.mjs";

const config = createFspIdentityConfig();
const WINDOW = config.WINDOW_MINIMUM_CACHE_HELD;
const FIELD = config.FIELD_MINIMUM_CACHE_HELD;

// ----- the production default: no schedule, both constants -----

/*
 * The schedule is an experiment setting, so the test asserts the resolver's semantics and
 * not which arms are configured today: an empty schedule means the two constants.
 */
assert.ok(Array.isArray(config.CACHE_FLOOR_SCHEDULE), "the schedule is always an array");
assert.deepEqual(resolveCacheFloors([], 1, WINDOW, FIELD), {window: WINDOW, field: FIELD});
assert.deepEqual(resolveCacheFloors(undefined, 3, 0x2600, 0x2810), {window: 0x2600, field: 0x2810});

// ----- the A/B schedule alternates, and cycles past its length -----

const schedule = [[0x2600, 0x2810], [0x600, 0x600]];

assert.deepEqual(resolveCacheFloors(schedule, 1, 0, 0), {window: 0x2600, field: 0x2810});
assert.deepEqual(resolveCacheFloors(schedule, 2, 0, 0), {window: 0x600, field: 0x600});
assert.deepEqual(resolveCacheFloors(schedule, 3, 0, 0), {window: 0x2600, field: 0x2810});
assert.deepEqual(resolveCacheFloors(schedule, 4, 0, 0), {window: 0x600, field: 0x600});

/* An attempt number below one, or missing, is the first attempt rather than a wrap. */
assert.deepEqual(resolveCacheFloors(schedule, 0, 0, 0), {window: 0x2600, field: 0x2810});
assert.deepEqual(resolveCacheFloors(schedule, null, 0, 0), {window: 0x2600, field: 0x2810});

// ----- an escalating schedule keeps its last entry -----

assert.deepEqual(resolveCacheFloors(schedule, 2, 0, 0, true), {window: 0x600, field: 0x600});
assert.deepEqual(resolveCacheFloors(schedule, 3, 0, 0, true), {window: 0x600, field: 0x600});
assert.deepEqual(resolveCacheFloors(schedule, 9, 0, 0, true), {window: 0x600, field: 0x600});
assert.deepEqual(resolveCacheFloors(schedule, 9, 0, 0, false), {window: 0x2600, field: 0x2810});

// ----- a partial entry falls back field by field -----

assert.deepEqual(resolveCacheFloors([[0x600]], 1, WINDOW, FIELD), {window: 0x600, field: FIELD});

/* Resolving twice returns the same values: the resolver never reads a mutated config. */
const fallbacks = {window: WINDOW, field: FIELD};
const first = resolveCacheFloors(schedule, 2, fallbacks.window, fallbacks.field);
const second = resolveCacheFloors(schedule, 2, fallbacks.window, fallbacks.field);

assert.deepEqual(first, second);

console.log("Cache floor tests passed.");
