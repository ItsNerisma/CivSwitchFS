// Tests for the pure ESM log formatters (src/core/log-format.mjs).
// These import the module directly — no sandbox needed.
import { describe, it, expect } from "vitest";
import {
    formatCode,
    formatFailureSuffix,
    formatAliasTiming,
} from "../src/core/log-format.mjs";

describe("formatCode", () => {
    it("renders a padded 8-digit hex code", () => {
        expect(formatCode(0x2ee4)).toBe("0x00002ee4");
        expect(formatCode(0)).toBe("0x00000000");
    });
    it("treats the value as unsigned 32-bit", () => {
        expect(formatCode(-1)).toBe("0xffffffff");
    });
    it("returns n/a for null / undefined", () => {
        expect(formatCode(null)).toBe("n/a");
        expect(formatCode(undefined)).toBe("n/a");
    });
});

describe("formatFailureSuffix", () => {
    it("is empty when there is no failure reason", () => {
        expect(formatFailureSuffix({})).toBe("");
        expect(formatFailureSuffix(null)).toBe("");
    });
    it("includes reason, and detail when present", () => {
        expect(formatFailureSuffix({ failureReason: "shape" }))
            .toBe(" (reason=shape)");
        expect(formatFailureSuffix({ failureReason: "margin", failureDetail: "299" }))
            .toBe(" (reason=margin; detail=299)");
    });
});

describe("formatAliasTiming", () => {
    it("formats elapsed milliseconds as seconds with one decimal", () => {
        expect(formatAliasTiming(2500)).toBe(" (elapsed 2.5s)");
    });
});
