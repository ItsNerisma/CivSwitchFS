/*
 * Host test for the pin mini-wave W9 start delay patch.
 *
 * The raw W9 plan starts with WAIT(masterGate) then SLEEP(delay). The pin phase
 * rewrites that SLEEP argument to start the pin 100 µs after W6, and restores the
 * full-wave delay before any later raw frame runs.
 */

import assert from "node:assert/strict";

const writes = [];

globalThis.__CIVSWITCH_CORE_API__ = {
    frameArgSlot: (frame, count, stepIndex, argIndex) => {
        const tables = 0x1000;
        const stack = Math.ceil((tables + count * 0x100) / 0x1000) * 0x1000 + 0x10000;

        if (argIndex === 0) {
            return frame + BigInt(stack + (stepIndex - 1) * 0x140 + 0xe8);
        }

        return frame + BigInt(stack + stepIndex * 0x140 + 0x10 * argIndex);
    },
    write64: (address, value) => {
        writes.push({address: BigInt(address), value: BigInt(value)});
    }
};

const {PIN_W9_START_DELAY_NS, W9_START_DELAY_NS, setW9StartDelay} =
    await import("../src/core/helpers/wave.mjs");

const count = 8;
const waveData = {frames: Array.from({length: 13}, (_, index) => ({
    frame: 0x1000n + BigInt(index * 0x1000),
    count,
    index
}))};
const frame = waveData.frames[9].frame;

assert.equal(PIN_W9_START_DELAY_NS, 400000, "the pin wave starts W9 100 µs after W6 at 300 µs");
assert.equal(W9_START_DELAY_NS, 1000000, "the full-wave W9 delay stays at 1 ms");
assert.equal(PIN_W9_START_DELAY_NS < W9_START_DELAY_NS, true,
             "the pin-specific delay must be earlier than the full-wave delay");

setW9StartDelay(waveData, PIN_W9_START_DELAY_NS);

assert.equal(writes.length, 1, "the patch writes one sleep argument");
const expected = frame + BigInt(Math.ceil((0x1000 + count * 0x100) / 0x1000) * 0x1000 + 0x10000 + 0xe8);
assert.equal(writes[0].address, expected, "the patch targets W9 step 1 arg 0");
assert.equal(writes[0].value, BigInt(PIN_W9_START_DELAY_NS), "the sleep receives the pin delay");

setW9StartDelay(waveData, W9_START_DELAY_NS);

assert.equal(writes.length, 2, "the restore writes the full-wave delay back");
assert.equal(writes[1].address, expected, "the restore targets the same slot");
assert.equal(writes[1].value, BigInt(W9_START_DELAY_NS), "the full-wave delay is restored");

assert.throws(() => setW9StartDelay({frames: []}, PIN_W9_START_DELAY_NS),
              /W9 raw frame is missing/, "a missing W9 frame is refused");

console.log("Pin timing tests passed.");
