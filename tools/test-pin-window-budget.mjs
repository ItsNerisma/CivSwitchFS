/*
 * Regression guard for the pin-wave window budget.
 *
 * W6's canary holds a 0x5A0 class-51 path buffer for the duration of its long
 * GetEntryType lookup. W9's OpenContentStorage must complete while that buffer is
 * still alive, otherwise the pin-window gate rejects the wave. W0's Commit of the
 * dirty file is what keeps the canary in flight. A 1 MiB write shrank the span too
 * much; 3 MiB is the measured baseline, while 4 or 7 MiB did not make the window
 * deterministic and only slowed every wave. Keep at least 3 MiB, with headroom
 * under the ~8 MiB BC save dirty cap.
 */

import assert from "node:assert/strict";
import {createFspIdentityConfig} from "../src/core/config.mjs";

const config = createFspIdentityConfig();

assert.ok(Number.isSafeInteger(config.DIRTY_FILE_SIZE),
          "DIRTY_FILE_SIZE must be an integer byte count");
assert.ok(config.DIRTY_FILE_SIZE >= 0x300000,
          "the pin-wave dirty write must stay at least 3 MiB so the canary spans the pin");
assert.ok(config.DIRTY_FILE_SIZE <= 0x700000,
          "the dirty write must leave headroom under the ~8 MiB BC save dirty cap");
assert.ok(config.DIRTY_FILE_SIZE <= config.REGIME_DRAIN_SAVE_GUARD_BYTES,
          "the dirty file must fit inside the save-space guard");

console.log("pin window budget: ok (" + config.DIRTY_FILE_SIZE + " bytes dirty write)");
