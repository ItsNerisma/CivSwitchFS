// Pins the ROLE map to roleLabels. The groom addresses worker roles by bare
// positional indices (1 = bottleneck, 9 = release, ...); ROLE names those
// indices. If someone reorders roleLabels or edits ROLE, these assertions fail
// before a mislabeled index can reach the groom.
import { describe, it, expect } from "vitest";
import { createFspIdentityConfig, ROLE } from "../src/core/config.mjs";

// The slot order the whole pipeline assumes. Kept here independently so a change
// to roleLabels can't silently "agree with itself".
const EXPECTED_LABEL_AT = {
    COMMIT: "commit", BOTTLENECK: "bottleneck",
    FRAG0: "frag0", FRAG1: "frag1", FRAG2: "frag2", FRAG3: "frag3",
    CANARY: "canary", FILLER0: "filler0", FILLER1: "filler1",
    RELEASE: "release", GUARD0: "guard0", GUARD1: "guard1", TRIGGER: "trigger",
};

const config = createFspIdentityConfig();

describe("ROLE map <-> roleLabels", () => {
    it("exports the same ROLE object on the config", () => {
        expect(config.ROLE).toBe(ROLE);
    });

    it("names the expected label at every ROLE index", () => {
        for (const [name, label] of Object.entries(EXPECTED_LABEL_AT)) {
            expect(config.roleLabels[ROLE[name]]).toBe(label);
        }
    });

    it("covers every roleLabels slot exactly once (no gaps, no drift)", () => {
        const indices = Object.values(ROLE).slice().sort((a, b) => a - b);
        const allSlots = config.roleLabels.map((_label, i) => i);
        expect(indices).toEqual(allSlots);
    });
});

describe("protectedRoles via ROLE", () => {
    it("is every active worker role except bottleneck, release and trigger", () => {
        const excluded = [ROLE.BOTTLENECK, ROLE.RELEASE, ROLE.TRIGGER];
        const expected = config.workerRoles
            .filter((role) => !excluded.includes(role))
            .sort((a, b) => a - b);
        const actual = config.protectedRoles.slice().sort((a, b) => a - b);
        expect(actual).toEqual(expected);
    });
});
