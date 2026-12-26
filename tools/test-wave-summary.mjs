/*
 * Host tests for the per-wave evidence summary layout.
 *
 * The offsets feed native machine predicates and host parsing alike, so the
 * three evidence slots of an IPC step (start tick, transport, end tick) are
 * pinned here against the plan coordinates they derive from.
 */

import {strict as assert} from "node:assert";
import {layout} from "../src/core/helpers/wave-summary.mjs";

const step = (name, kind) => ({fn: 1n, args: [0n, 0n, 0n, 0n],
    ...(name === undefined ? {} : {name}), ...(kind === undefined ? {} : {kind})});
const tick = () => step();
const send = role => step(role, "ipc");

const commit = [tick(), tick(), tick(), tick(), send("commit"), tick(), tick()];
const guard0 = [tick(), tick(), tick(), send("guard0"), tick(), tick()];
const guard1 = [tick(), tick(), tick(), send("guard1"), tick(), tick()];
const guard2 = [tick(), tick(), tick(), send("guard2"), tick(), tick()];
const trigger = [
    tick(), tick(),
    send("release"),
    tick(),
    send("guardAccountingReset"),
    tick(),
    send("claimAccounting"),
    tick(),
    send("guardAccounting"),
    tick(),
    tick(),
    send("trigger"),
    tick(),
    send("trigger1"),
    tick(),
    send("trigger2"),
    tick()
];

const wave = layout([commit, guard0, guard1, guard2, trigger]);

assert.equal(wave.resultBytes,
             (commit.length - 1 + guard0.length - 1 + guard1.length - 1 +
              guard2.length - 1 + trigger.length - 1) * 8,
             "result bytes cover every body call of every worker");

assert.deepEqual(wave.workers.map(worker => worker.resultOffset),
                 [0, 48, 88, 128, 168],
                 "worker result offsets accumulate plan lengths");

const commitSend = wave.byRole.commit;
assert.equal(commitSend.workerIndex, 0);
assert.equal(commitSend.index, 4);
assert.equal(commitSend.transportOffset, (4 - 1) * 8);
assert.equal(commitSend.startOffset, (4 - 2) * 8);
assert.equal(commitSend.endOffset, 4 * 8);

assert.equal(wave.byRole.guard0.transportOffset, 48 + 2 * 8);
assert.equal(wave.byRole.guard1.workerIndex, 2);
assert.equal(wave.byRole.guard2.workerIndex, 3);

assert.equal(wave.byRole.release.workerIndex, 4);
assert.equal(wave.byRole.trigger.workerIndex, 4);
assert.equal(wave.byRole.trigger1.workerIndex, 4);
assert.equal(wave.byRole.trigger2.workerIndex, 4);

const replyOffsets = wave.ipc.map(item => item.replyOffset);
assert.equal(replyOffsets.length, 11, "every ipc step gets one reply slot");
assert.equal(replyOffsets[0], Math.ceil(wave.resultBytes / 8) * 8,
             "the first reply follows the aligned result bank");
assert.ok(replyOffsets.every((offset, index) =>
    index === 0 || offset === replyOffsets[index - 1] + wave.replyBytes),
          "reply slots are contiguous and 80 bytes each");

assert.equal(wave.guardOffset, replyOffsets.at(-1) + wave.replyBytes);
assert.equal(wave.memoryOffset, wave.guardOffset + 32);
assert.equal(wave.memoryTransportOffset, wave.memoryOffset + 256);
assert.ok(wave.memoryTransportOffset + 16 <= 0x1000,
          "the summary fits its page");

assert.throws(() => layout([[
    tick(), send("bad"), tick()
], tick()]), /before the plan start|plan\.length|adjacent/, "a send at index 1 is refused");

assert.throws(() => layout([[
    tick(), tick(), send("tail")
], tick()]), /adjacent/, "a send without a trailing tick is refused");

console.log("wave summary tests passed");
