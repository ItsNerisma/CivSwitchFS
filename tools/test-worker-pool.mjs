/*
 * Host tests for the persistent field-copy worker pool program.
 *
 * The pool compiles each plan into a two-generation VM program whose blocks are
 * cyclic (runA -> runB -> runA), so a successful buildVMFrame run here also
 * exercises the reusable-block path of the frame builder that only the console
 * would hit otherwise.
 */

import {strict as assert} from "node:assert";

globalThis.__CIVSWITCH_CORE_API__ = new Proxy({}, {
    get(target, property) {
        if (property === "findIntrinsics") {
            return () => ({equal64: 0x9000n});
        }

        if (property === "call_rop") {
            return () => 0;
        }

        if (property === "F_SignalToAddress") {
            return 0x8800n;
        }

        if (property === "F_WaitForAddress") {
            return 0x8900n;
        }

        if (property === "F_Sleep") {
            return 0x8a00n;
        }

        return 0n;
    }
});

const {buildPoolProgram} = await import("../src/core/helpers/worker-pool.mjs");
const {buildVMProgram, buildVMFrame} = await import("../src/core/helpers/resident-vm.mjs");

const SDK = 0x10000000;

function makeCode() {
    let next = 0x1000;
    const alloc = () => {
        const offset = next;
        next += 0x100;
        return {offset};
    };

    return {
        memcpy: alloc(), identity64: alloc(), equal64: alloc(),
        normalizeStatus: alloc(), scaleBool8: alloc(),
        memoryNonzero64: alloc(), memoryZero64: alloc(),
        memoryNonzero32: alloc(), memoryZero32: alloc(),
        memoryEqual64: alloc(), memoryEqualValue64: alloc(),
        memoryLessThan64: alloc(), longjmp: alloc(),
        store64: alloc(), load64: alloc(), load32: alloc(), store32: alloc(),
        addMemory64: alloc(), incrementMemory64: alloc(),
        decrementMemory64: alloc(), decrement64: alloc(),
        loadTable: alloc(), call4: alloc(), saveResult64: alloc(),
        discardResult64: alloc(), exit: alloc(), callX19: alloc(),
        fillStride32Loop: alloc(), identityArgument2: alloc(),
        subtract8: alloc()
    };
}

const call = (fn, args) => ({fn: BigInt(fn), args});

/* ----- 1. A literal plan builds the two-generation loop ----- */

const plan = [
    call(0x900, [0x100n, 0n, 1n, 5000000000n]),                  // 0: master wait, dropped
    call(0xa00, [0x11n, 5000000000n, 0n, 0xffffffffffffffffn]),  // 1: A, safe and huge literals
    call(0xa00, [0x22n, 0n, 0n, 0n]),                            // 2: B
    call(0xa00, [0x33n, 0n, 0n, 0n])                             // 3: C
];

const program = buildPoolProgram({
    plan,
    startGates: [0x100, 0x200],
    completionGate: 0x300,
    stopFlag: 0x400,
    resultBases: [0x1000, 0x2000],
    completionResultBases: [0x3000, 0x4000]
});

assert.equal(program.entry, "checkA");
assert.equal(program.prefix.length, 1);
assert.equal(program.prefix[0].args[0], 0x100, "the pool opens waiting on startGates[0]");
assert.equal(program.prefix[0].args[3], 0xffffffffffffffffn,
             "pool start gates wait without a timeout");

const checkA = program.blocks.checkA;
assert.equal(checkA.test.function, 0x9000, "the branch test calls equal64");
assert.deepEqual(checkA.test.args[0], {u64: 0x400}, "checkA tests the stop flag");
assert.equal(checkA.test.args[1], 1);
assert.equal(checkA.zero, "runA");
assert.equal(checkA.nonzero, "stopped");
assert.equal(program.blocks.stopped.calls.length, 1);

const runA = program.blocks.runA;
assert.equal(runA.prefix.length, 5, "runA runs the body, the completion signal and the next wait");
assert.equal(runA.prefix[0].args[0], 0x11);
assert.equal(runA.prefix[0].args[1], 5000000000, "a literal beyond 32 bits stays a safe number");
assert.equal(runA.prefix[0].args[3], 0xffffffffffffffffn, "a literal beyond 53 bits stays a bigint");
assert.equal(runA.prefix[0].saveResultTo, 0x1000);
assert.equal(runA.prefix[1].saveResultTo, 0x1008);
assert.equal(runA.prefix[2].saveResultTo, 0x1010);
assert.equal(runA.prefix[3].function, 0x8800, "the completion signal calls SignalToAddress");
assert.equal(runA.prefix[3].saveResultTo, 0x3000);
assert.equal(runA.prefix[4].function, 0x8900, "the next wait calls WaitForAddress");
assert.equal(runA.prefix[4].args[0], 0x200, "the worker waits on startGates[1]");
assert.deepEqual(runA.test.args[0], {u64: 0x400}, "runA tests the stop flag");
assert.equal(runA.test.args[1], 1);
assert.equal(runA.zero, "runB");
assert.equal(runA.nonzero, "stopped");

const runB = program.blocks.runB;
assert.equal(runB.prefix.length, 5);
assert.equal(runB.prefix[0].saveResultTo, 0x2000, "generation B stores into the second bank");
assert.equal(runB.prefix[3].saveResultTo, 0x4000);
assert.equal(runB.prefix[4].args[0], 0x100);
assert.equal(runB.zero, "runA");

console.log("  ok  buildPoolProgram shape");

/* ----- 2. The cyclic program builds a VM frame ----- */

const compiled = buildVMProgram({sdk: SDK, tableBase: 0x900000, stateBase: 0xa00000,
    program});
const built = buildVMFrame(0x50000000, SDK, compiled, makeCode());

assert.ok(built.frame instanceof Uint8Array);
assert.equal(built.frame.length % 4096, 0);
assert.ok(built.frame.length > 0);
assert.equal(built.proof.kind, "vm-frame");

console.log("  ok  pool program builds a VM frame (" + built.frame.length + " bytes)");

/*
 * The console build has no callX19 pattern. Every pool branch is normalized, so
 * the frame must build from the resident code table without it.
 */
const consoleCode = makeCode();
delete consoleCode.callX19;
delete consoleCode.memoryLessThan64;
const consoleBuilt = buildVMFrame(0x50000000, SDK,
                                  buildVMProgram({sdk: SDK, tableBase: 0x900000, stateBase: 0xa00000, program}),
                                  consoleCode);

assert.equal(consoleBuilt.proof.kind, "vm-frame");
assert.ok(consoleBuilt.frame.length > 0);

console.log("  ok  pool program builds without callX19 (" + consoleBuilt.frame.length + " bytes)");

/* ----- 3. Non-conditional plans and validation errors ----- */

const plain = [
    call(0x900, [0x100n, 0n, 1n, 0n]),
    call(0xa00, [0x11n, 0n, 0n, 0n])
];
const plainProgram = buildPoolProgram({
    plan: plain,
    startGates: [0x100, 0x200],
    completionGate: 0x300,
    stopFlag: 0x400,
    resultBases: [0x1000, 0x2000],
    completionResultBases: [0x3000, 0x4000]
});

assert.equal(plainProgram.blocks.runA.prefix.length, 3,
             "non-conditional run keeps the body, the completion signal and the wait");
assert.equal(plainProgram.blocks.runA.prefix[0].saveResultTo, 0x1000);
assert.equal(plainProgram.blocks.runA.prefix[1].saveResultTo, 0x3000);
assert.equal(plainProgram.blocks.runA.zero, "runB");
assert.equal(plainProgram.blocks.runA.test.args[0].u64, 0x400);
assert.equal(plainProgram.blocks.runA.test.function, 0x9000);

/* ----- A gate timeout skips the rest of the plan and re-parks the worker ----- */

const abortable = [
    call(0x8900, [0x10n, 0n, 1n, 250000000n]),                   // 0: master wait, dropped
    call(0xa00, [0x11n, 0n, 0n, 0n]),                            // 1: before the gate
    call(0x8900, [0x20n, 0n, 1n, 250000000n]),                   // 2: body gate wait
    call(0xa00, [0x22n, 0n, 0n, 0n])                             // 3: after the gate
];
const abortableProgram = buildPoolProgram({
    plan: abortable,
    startGates: [0x100, 0x200],
    completionGate: 0x300,
    stopFlag: 0x400,
    resultBases: [0x1000, 0x2000],
    completionResultBases: [0x3000, 0x4000]
});

assert.equal(abortableProgram.blocks.runA.test.args[0].u64, 0x1008,
             "the branch tests the wait result slot");
assert.equal(abortableProgram.blocks.runA.test.args[1], 0xEA01,
             "the branch compares the kernel timeout code");
assert.equal(abortableProgram.blocks.runA.zero, "finishA",
             "a non-timeout result continues the plan");
assert.equal(abortableProgram.blocks.runA.nonzero, "abortedA",
             "a timeout skips the rest of the plan");
assert.equal(abortableProgram.blocks.finishA.prefix[0].args[0], 0x22,
             "the tail runs after the wait block");

const abortedA = abortableProgram.blocks.abortedA;

assert.ok(abortedA, "the timeout branch has its own finish block");
assert.equal(abortedA.prefix.length, 2,
             "the aborted finish only signals completion and waits for the next generation");
assert.equal(abortedA.prefix[0].function, 0x8800, "it signals the completion gate");
assert.equal(abortedA.prefix[0].saveResultTo, 0x3000, "into the current completion bank");
assert.equal(abortedA.prefix[1].function, 0x8900, "then parks on the next start gate");
assert.equal(abortedA.prefix[1].args[0], 0x200, "for generation B");
assert.equal(abortedA.zero, "runB", "and resumes the normal loop after the stop test");
assert.equal(abortableProgram.blocks.waitTimeout, undefined,
             "the worker no longer dies in a waitTimeout terminal");

assert.throws(() => buildPoolProgram({
    plan: [call(0x900, [0x100n, 0n, 1n, 0n])],
    startGates: [0x100, 0x200],
    completionGate: 0x300,
    stopFlag: 0x400,
    resultBases: [0x1000, 0x2000],
    completionResultBases: [0x3000, 0x4000]
}), /no body calls/);

assert.throws(() => buildPoolProgram({
    plan: [call(0x900, [0n, 0n, 0n, 0n]),
        call(0xa00, [{workerResult: 1, bits: 32}, 0n, 0n, 0n])],
    startGates: [0x100, 0x200],
    completionGate: 0x300,
    stopFlag: 0x400,
    resultBases: [0x1000, 0x2000],
    completionResultBases: [0x3000, 0x4000]
}), /not supported/);

console.log("worker pool tests passed");
