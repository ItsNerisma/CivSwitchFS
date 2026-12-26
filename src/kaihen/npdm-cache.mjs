// Cache of the RO title's signed main.npdm on the SD card.
//
// The donor pair's /main.npdm at the SD root doubles as the policy cache:
// prepareDonor writes it there on the first run, and later boots read it
// early in kaihen.js and skip the RO CodeFS open and capture. A valid cache
// starts with the NPDM magic and stays within 0x100..0x10000 bytes. A missing
// or invalid cache is a miss, never a launch failure: the donor captures the
// policy again. Delete /main.npdm to force a fresh capture after a firmware
// update.

import {sdGetEntryType, sdReadFile} from "./sdcard.mjs";

export const RO_NPDM_CACHE_PATH = "/main.npdm";
export const RO_NPDM_MAX_BYTES = 0x10000;
const RO_NPDM_MIN_BYTES = 0x100;
const NPDM_MAGIC = [0x4e, 0x50, 0x44, 0x4d];

export function isValidRoNpdm(bytes) {
    if (!Array.isArray(bytes) || bytes.length < RO_NPDM_MIN_BYTES ||
        bytes.length > RO_NPDM_MAX_BYTES) {
        return false;
    }

    for (let i = 0; i < NPDM_MAGIC.length; i++) {
        if (bytes[i] !== NPDM_MAGIC[i]) {
            return false;
        }
    }

    return true;
}

export function readCachedRoNpdm(context, sd) {
    try {
        const entry = sdGetEntryType(context, sd, RO_NPDM_CACHE_PATH);

        if (!(entry.transport === 0 && entry.result === 0)) {
            return null;
        }

        const file = sdReadFile(context, sd, RO_NPDM_CACHE_PATH,
                                RO_NPDM_MAX_BYTES);

        if (!isValidRoNpdm(file.bytes)) {
            return null;
        }

        return {bytes: file.bytes, size: file.size, cached: true};
    } catch {
        return null;
    }
}
