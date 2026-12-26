/*
 * Host tests for empty role slots in the wave analysis.
 *
 * Slots 3, 4 and 5 carry no plan, so the frames array is sparse and a send index list built
 * with map over the sparse plans keeps undefined holes. The wave analyzer must skip those
 * slots instead of reading frames[3].frame (the console crash this test pins).
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import {ROOT} from "./bundle.mjs";

const SENTINEL = 0xfedcba9876543210n;

const context = vm.createContext({
    BigInt,
    Math,
    Number,
    Object,
    Array,
    FRAME_SENTINEL: SENTINEL,
    IPC_SEND_DISPATCHER: 0x1234n,
    readFrameResult: (frame, index) => {
        if (index === 99) {
            return SENTINEL;
        }

        return frame === 0x2000n ? 20n : 10n;
    }
});

vm.runInContext(fs.readFileSync(`${ROOT}/src/core/wave/orchestration.js`, "utf8"),
                context, {filename: "orchestration.js"});

const {collectSpans, roleSendCode} = context;

const frames = [];
frames[0] = {frame: 0x1000n, count: 3};
frames[6] = {frame: 0x2000n, count: 3};

/* Sparse send index list: slot 3 is undefined, the shape map used to produce. */
const sendIndices = [];
sendIndices[0] = 1;
sendIndices[3] = undefined;
sendIndices[6] = 2;

const labels = ["commit", "bottleneck", "fragment", "empty-3", "empty-4", "empty-5", "canary"];
const spans = Array.from(collectSpans(frames, sendIndices, labels));

assert.deepEqual(spans.map(span => span.name), ["commit", "canary"],
                 "only the populated slots carry a span");
assert.deepEqual(spans.map(span => [span.start, span.end]), [[10n, 10n], [20n, 20n]],
                 "each span reads the ticks around its populated send");
assert.equal(roleSendCode(frames, 3, undefined), null,
             "an empty slot with an undefined send index answers no send");
assert.equal(roleSendCode(frames, 3, -1), null, "a negative send index answers no send");
assert.equal(roleSendCode(frames, 0, 99), null, "a sentinel result answers no send");
assert.equal(roleSendCode(frames, 0, 1), 10, "a populated slot reports its send code");

console.log("Sparse slot tests passed.");
