/*
 * Host-side test for the thread freeze.
 *
 * The svc calls need a console, so what runs here is what can be checked without one: the busy
 * classifier, the svc encoding the runtime scans for, and the call shape of the two svc vectors.
 *
 * The exclusion of the calling thread is the kernel's job (ResultBusy), not ours, so there is no
 * self-id decision left to test. What the test pins instead is that the freeze does not depend on
 * svcGetThreadId: that wrapper could not be located on the tested build, and a freeze that waits
 * for it skips in silence. It also pins that a handle known to answer ResultBusy is skipped
 * instead of being asked again on a later freeze.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const ROOT = new URL("..", import.meta.url).pathname;
const source = fs.readFileSync(`${ROOT}/src/core/threads.js`, "utf8");
const classifier = source.match(/function isUnpausableActivityResult[\s\S]*?\n}/)[0];

/* The constants the classifier reads travel with it, so the test sees the payload's values. */
const constants = source.match(/^const THREAD_ACTIVITY_[A-Z_]+ = .*$/gm).join("\n");

const context = vm.createContext({});

vm.runInContext(constants + "\n" + classifier +
                "\nthis.isUnpausableActivityResult = isUnpausableActivityResult;", context);

const {isUnpausableActivityResult} = context;

/* ResultBusy: the caller, and the one refractory background worker. */
assert.equal(isUnpausableActivityResult(0xFA01), true);

/* A pause that worked, and a refusal with another cause, are not busy. */
assert.equal(isUnpausableActivityResult(0), false);
assert.equal(isUnpausableActivityResult(0xFA02), false);
assert.equal(isUnpausableActivityResult(0xE401), false);

/* svc #imm16 is 0xD4000001 | (imm16 << 5). */
const encoding = BigInt(source.match(/const SVC_32_ENCODING = (0x[0-9A-Fa-f]+)n/)[1]);

assert.equal(encoding, 0xD4000001n | (0x32n << 5n));
assert.equal(encoding, 0xD4000641n);

/* The scan only accepts a wrapper whose next instruction is a return. */
assert.match(source, /read32\(addr\) === encoding && read32\(addr \+ 4n\) === RET_ENCODING/u);
assert.match(source, /var RET_ENCODING = 0xD65F03C0n;/u);

/*
 * Both svc vectors take the handle first. A swapped argument would pause the wrong thread or
 * report a bogus success, so the call shape is pinned here.
 */
assert.match(source, /call_rop\(activity, BigInt\(thread\.handle\),\s+BigInt\(THREAD_ACTIVITY_PAUSED\)\)/u);
assert.match(source, /call_rop\(activity, BigInt\(thread\.handle\),\s+BigInt\(THREAD_ACTIVITY_RUNNABLE\)\)/u);

/* The freeze must not gate on a second wrapper the build may not expose. */
assert.doesNotMatch(source, /SVC_GetThreadId/u);
assert.doesNotMatch(source, /call_rop\(getThreadId/u);

/* A walk that finds nothing must not pause every handle in sight: the bound stays. */
assert.match(source, /handle > 0 && handle < 0xFFFF8000/u);
assert.match(source, /const THREAD_WALK_LIMIT = 64;/u);

/*
 * freezeGameThreads over a stubbed walk: one busy handle, one paused, one other refusal. The
 * second call passes the busy handle back and must not ask the kernel about it again.
 */
const freezeSource = source.match(/function freezeGameThreads[\s\S]*?\n}/)[0];
const freezeCalls = [];
const freezeContext = vm.createContext({
    svcSetThreadActivityAddress: () => 0x1234n,
    walkGameThreads: () => ({
        threads: [
            {handle: 0x2a81b6, priority: 59, core: 5, mask: 1n},
            {handle: 0x100, priority: 10, core: 0, mask: 1n},
            {handle: 0x101, priority: 10, core: 0, mask: 1n}
        ],
        nodes: 4
    }),
    call_rop: function(activity, handle) {
        freezeCalls.push(Number(handle));

        if (Number(handle) === 0x2a81b6) {
            return 0xfa01n;
        }

        if (Number(handle) === 0x101) {
            return 0xfa02n;
        }

        return 0n;
    }
});

vm.runInContext(constants + "\n" + freezeSource + "\nthis.freezeGameThreads = freezeGameThreads;", freezeContext);

const first = freezeContext.freezeGameThreads(undefined);

assert.deepEqual(Array.from(first.paused, thread => thread.handle), [0x100]);
assert.deepEqual(Array.from(first.refused, entry => [entry.handle, entry.priority, entry.rc]),
                 [[0x2a81b6, 59, 0xfa01], [0x101, 10, 0xfa02]]);
assert.equal(first.skipped.length, 0);
assert.equal(first.nodes, 4);
assert.deepEqual(freezeCalls, [0x2a81b6, 0x100, 0x101]);

freezeCalls.length = 0;

const second = freezeContext.freezeGameThreads(new Set([0x2a81b6]));

assert.deepEqual(Array.from(second.paused, thread => thread.handle), [0x100]);
assert.deepEqual(Array.from(second.refused, entry => entry.handle), [0x101]);
assert.deepEqual(Array.from(second.skipped, thread => thread.handle), [0x2a81b6]);
assert.deepEqual(freezeCalls, [0x100, 0x101]);

console.log("Thread freeze tests passed.");
