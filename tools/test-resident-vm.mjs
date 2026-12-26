import {strict as assert} from "node:assert";
import {
    buildVMProgram,
    buildVMFrame,
    buildResidentCore,
    lowerResidentProgram,
    invocationState,
    coreProgram,
    ROW_BYTES_PROGRAM, ROW_BYTES_RESIDENT,
    CORE, OP,
    MODE_NEXT, MODE_BRANCH, MODE_RETURN,
    DONE_VALUE, ERROR_VALUE, SENTINEL,
} from "../src/core/helpers/resident-vm.mjs";

const SDK = 0x10000000;
const isBytes = value => value instanceof Uint8Array;
const u64 = (buf, off) => {
    let value = 0n;
    for (let i = 7; i >= 0; i--) {
        value = (value << 8n) | BigInt(buf[off + i]);
    }
    return value;
};

function makeCode() {
    let next = 0x1000;
    const alloc = () => {
        const off = next; next += 0x100; return {offset: off};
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
        subtract8: alloc(),
    };
}

// ─── 1. Constants sanity ─────────────────────────────────────────────────────

assert.equal(ROW_BYTES_PROGRAM, 0x50);
assert.equal(ROW_BYTES_RESIDENT, 0x58);
assert.equal(DONE_VALUE, 0x52564d44);
assert.equal(ERROR_VALUE, 0x52564d45);
assert.equal(MODE_NEXT, 1);
assert.equal(MODE_BRANCH, 2);
assert.equal(MODE_RETURN, 3);
assert.equal(SENTINEL, 0xfedcba9876543210n);
assert.equal(CORE.bytes, 112);
console.log("  ok  constants");

// ─── 2. buildVMProgram: trivial 2-block program ─────────────────────────────

{
    const code = makeCode();
    const program = {
        entry: "done",
        prefix: [{function: SDK + code.identity64.offset, args: [1, 0, 0, 0]}],
        blocks: {
            done: {calls: [
                {function: SDK + code.identity64.offset, args: [42, 0, 0, 0]},
            ]},
        },
    };
    const compiled = buildVMProgram({sdk: SDK, tableBase: 0x20000, stateBase: 0x30000, program});
    assert.ok(isBytes(compiled.image));
    assert.ok(isBytes(compiled.state));
    assert.equal(compiled.proof.kind, "vm-program");
    assert.equal(compiled.proof.architecture, "basic-block");
    assert.equal(compiled.proof.rows, 2);
    assert.equal(compiled.proof.terminals.length, 1);
    assert.equal(compiled.proof.terminals[0], "done");
    console.log("  ok  buildVMProgram trivial");
}

// ─── 3. buildVMProgram: branching program ────────────────────────────────────

{
    const code = makeCode();
    const program = {
        entry: "check",
        prefix: [{function: SDK + code.identity64.offset, args: [1, 0, 0, 0]}],
        blocks: {
            check: {
                test: {function: SDK + code.equal64.offset, args: [1, 1, 0, 0]},
                normalized: true,
                zero: "fallback",
                nonzero: "success",
            },
            success: {calls: [
                {function: SDK + code.identity64.offset, args: [1, 0, 0, 0]},
            ]},
            fallback: {calls: [
                {function: SDK + code.identity64.offset, args: [0, 0, 0, 0]},
            ]},
        },
    };
    const compiled = buildVMProgram({sdk: SDK, tableBase: 0x20000, stateBase: 0x30000, program});
    assert.equal(compiled.proof.rows, 4);
    assert.equal(compiled.proof.terminals.length, 2);
    assert.ok(compiled.proof.terminals.includes("success"));
    assert.ok(compiled.proof.terminals.includes("fallback"));
    const startRow = compiled.rows[compiled.proof.entryRow];
    assert.equal(startRow.opcode, OP.jump);
    console.log("  ok  buildVMProgram branching");
}

// ─── 5. buildVMFrame: trivial program ────────────────────────────────────────

{
    const code = makeCode();
    const program = {
        entry: "done",
        prefix: [{function: SDK + code.identity64.offset, args: [1, 0, 0, 0]}],
        blocks: {
            done: {calls: [
                {function: SDK + code.identity64.offset, args: [42, 0, 0, 0]},
            ]},
        },
    };
    const compiled = buildVMProgram({sdk: SDK, tableBase: 0x900000, stateBase: 0xa00000, program});
    const base = 0x50000000;
    const built = buildVMFrame(base, SDK, compiled, code);
    assert.ok(isBytes(built.frame));
    assert.ok(built.frame.length > 0);
    assert.ok(built.frame.length % 4096 === 0);
    assert.equal(built.proof.kind, "vm-frame");
    assert.ok(Number.isSafeInteger(built.proof.entryContext));
    assert.ok(built.proof.entryContext >= base);
    console.log("  ok  buildVMFrame trivial (" + built.frame.length + " bytes)");

    /*
     * Civ VII's call4 loads the callee from self + 0x70, where the self pointer is
     * the table entry base + 0x10, so the function must sit at table + 0x80 and
     * the 0x78 slot stays empty. SB4's call4 loads self + 0x68 instead.
     */
    const u64At = off => {
        let value = 0n;

        for (let i = 7; i >= 0; i--) {
            value = (value << 8n) | BigInt(built.frame[off + i]);
        }

        return value;
    };
    const tables = Object.values(built.proof.arena.segments)
        .map(segment => segment.tablesOffset)
        .find(offset => offset !== undefined);
    const identity = BigInt(SDK + code.identity64.offset);
    const slots = [];

    for (let off = 0; off < built.frame.length - 8; off += 8) {
        if (u64At(off) === identity) {
            slots.push(off);
        }
    }

    assert.ok(slots.some(off => (off - tables) % 0x100 === 0x80),
              "call4 function slot is not at table + 0x80");
    console.log("  ok  buildVMFrame call4 slot is table + 0x80");
}

// ─── 6. buildResidentCore ────────────────────────────────────────────────────

{
    const code = makeCode();
    const base = 0x50000000;
    const limit = 0x200000;
    const stateBase = 0xa00000;
    const tableBase = 0x900000;
    const returnContext = 0xb00000;
    const core = buildResidentCore({base, limit, sdk: SDK, code,
        stateBase, tableBase, returnContext});
    assert.ok(isBytes(core.frame));
    assert.ok(core.frame.length <= limit);
    assert.ok(core.frame.length > 0);
    assert.ok(Number.isSafeInteger(core.entryContext));
    assert.ok(core.entryContext >= base);
    assert.equal(core.proof.kind, "vm-frame");
    console.log("  ok  buildResidentCore (" + core.frame.length + " bytes)");
}

// ─── 7. lowerResidentProgram ─────────────────────────────────────────────────

{
    const code = makeCode();
    const program = {
        entry: "check",
        prefix: [{function: SDK + code.identity64.offset, args: [1, 0, 0, 0]}],
        blocks: {
            check: {
                test: {function: SDK + code.equal64.offset, args: [1, 1, 0, 0]},
                normalized: true,
                zero: "fallback",
                nonzero: "success",
            },
            success: {calls: [
                {function: SDK + code.identity64.offset, args: [1, 0, 0, 0]},
            ]},
            fallback: {calls: [
                {function: SDK + code.identity64.offset, args: [0, 0, 0, 0]},
            ]},
        },
    };
    const compiled = buildVMProgram({sdk: SDK, tableBase: 0x900000, stateBase: 0xa00000, program});
    const base = 0xc00000;
    const limit = 0xe00000;
    const lowered = lowerResidentProgram({compiled, sdk: SDK, code,
        base, limit, stateBase: 0xa00000});
    assert.ok(isBytes(lowered.image));
    assert.ok(lowered.rows > 0);
    assert.ok(lowered.sourceRows === compiled.proof.rows);
    assert.ok(lowered.entry >= base);
    assert.ok(lowered.bytes <= limit - base);
    assert.equal(lowered.terminals.length, 2);
    console.log("  ok  lowerResidentProgram (" + lowered.rows + " rows, " + lowered.bytes + " bytes)");
}

// ─── 8. invocationState ──────────────────────────────────────────────────────

{
    const current = 0xdeadbeef;
    const state = invocationState(current);
    assert.ok(isBytes(state));
    assert.equal(state.length, CORE.bytes);
    assert.equal(u64(state, CORE.current), BigInt(current));
    assert.equal(u64(state, CORE.terminal), SENTINEL);
    console.log("  ok  invocationState");
}

// ─── 9. coreProgram structure ────────────────────────────────────────────────

{
    const code = makeCode();
    const prog = coreProgram({sdk: SDK, code, stateBase: 0xa00000, returnContext: 0xb00000});
    assert.equal(prog.entry, "step");
    assert.ok(prog.blocks.step);
    assert.ok(prog.blocks.dispatch);
    assert.ok(prog.blocks.branch);
    assert.ok(prog.blocks["take-zero"]);
    assert.ok(prog.blocks["take-nonzero"]);
    assert.ok(prog.blocks.advance);
    assert.ok(prog.blocks.return);
    assert.ok(prog.blocks.error);
    assert.ok(prog.blocks.error.calls);
    assert.equal(Object.keys(prog.blocks).length, 9);
    console.log("  ok  coreProgram (9 blocks)");
}

// ─── 10. End-to-end: core + user program lowering ───────────────────────────

{
    const code = makeCode();
    const coreBase = 0x50000000;
    const coreLimit = 0x200000;
    const stateBase = 0xa00000;
    const tableBase = 0x900000;
    const returnContext = 0xb00000;

    const core = buildResidentCore({base: coreBase, limit: coreLimit,
        sdk: SDK, code, stateBase, tableBase, returnContext});

    const userProgram = {
        entry: "work",
        prefix: [{function: SDK + code.identity64.offset, args: [1, 0, 0, 0]}],
        blocks: {
            work: {
                test: {function: SDK + code.memoryNonzero64.offset, args: [0x100000, 0, 0, 0]},
                normalized: true,
                zero: "done",
                nonzero: "work",
            },
            done: {calls: [
                {function: SDK + code.identity64.offset, args: [0, 0, 0, 0]},
            ]},
        },
    };
    const compiled = buildVMProgram({sdk: SDK, tableBase: 0xd00000, stateBase: 0xe00000,
        program: userProgram});
    const lowered = lowerResidentProgram({compiled, sdk: SDK, code,
        base: 0xf00000, limit: 0x1100000, stateBase: 0xe00000});

    const initState = invocationState(lowered.entry);
    assert.equal(u64(initState, CORE.current), BigInt(lowered.entry));

    console.log("  ok  end-to-end (core=" + core.frame.length + "B, program=" + lowered.rows + " rows/" + lowered.bytes + "B)");
}

console.log("\nAll resident-vm tests passed.");
