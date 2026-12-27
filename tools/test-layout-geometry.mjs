/*
 * Host-side regression for the SDK heap geometry check.
 *
 * The heap bounds are relative to the verified SDK page, not to a 2 MiB-aligned
 * pool base. A boot whose captureStart phase is 0xD8000 instead of 0xEE000 must
 * pass; a capture window that leaves the derived heap must still refuse.
 */

import assert from "node:assert/strict";

globalThis.__CIVSWITCH_CORE_API__ = {};

const {deriveSdkHeapBounds} = await import("../src/kaihen/layout.mjs");

const SDK = 0x5f6cbd8000;
const CAPTURE_START = SDK - 0x500000;

function layoutFor(sdk, captureStart) {
    return {
        sdk,
        sdkPageStart: sdk,
        sdkPageEnd: sdk + 0x1000,
        captureStart,
        captureEnd: captureStart + 0x4d8000
    };
}

const unalignedCapture = layoutFor(SDK, CAPTURE_START);

assert.notEqual(CAPTURE_START % 0x200000, 0xee000,
                "the fixture must use a non-0xEE000 capture phase");
const unaligned = deriveSdkHeapBounds(unalignedCapture);

assert.equal(unaligned.start, SDK - 0x9ee000);
assert.equal(unaligned.end, SDK + 0x12000);
assert.equal(unalignedCapture.captureStart >= unaligned.start, true);
assert.equal(unalignedCapture.captureEnd <= unaligned.end, true);

const alignedSdk = 0x4f849ee000;
const alignedCapture = layoutFor(alignedSdk, alignedSdk - 0x500000);

assert.equal(alignedCapture.captureStart % 0x200000, 0xee000);
assert.deepEqual(deriveSdkHeapBounds(alignedCapture),
                 {start: alignedSdk - 0x9ee000, end: alignedSdk + 0x12000});

const outOfHeap = {...unalignedCapture, captureEnd: unaligned.end + 0x1000};

assert.throws(() => deriveSdkHeapBounds(outOfHeap),
              /does not contain the verified SDK page and capture window/,
              "a capture window outside the derived heap must still fail");

const pageOutOfHeap = {...unalignedCapture, sdkPageStart: unaligned.start - 0x1000,
    sdkPageEnd: unaligned.start};

assert.throws(() => deriveSdkHeapBounds(pageOutOfHeap),
              /does not contain the verified SDK page and capture window/,
              "an SDK page outside the derived heap must still fail");

console.log("SDK heap geometry checks passed");
