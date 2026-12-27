/*
 * Host-side check of the local trigger save built by tools/persist-build.mjs.
 *
 * The save must keep the pristine template untouched outside the currentTurnDate
 * record and embed the exact standalone stage as the hidden XSSP trigger. The
 * installer bootstrap and standalone stage must still match the manifest and
 * the files written to disk.
 */

import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {mkdtemp, readFile, rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import path from "node:path";
import {ROOT} from "./bundle.mjs";
import {buildPersistentImage} from "./persist-build.mjs";

const SAVE_FILE_NAME = "XSTRIG.Civ7Save";
const MAX_SAVE_BYTES = 4 * 1024 * 1024;
const HIDDEN_TRIGGER = "<span style=\"display:none\">XSSP:0:";

function findRecord(bytes) {
    assert.equal(bytes.subarray(0, 4).toString("latin1"), "CIV7");
    let record = null;

    for (let index = 4; index <= bytes.length - 20; index++) {
        if (bytes[index] !== 0xfe || bytes[index + 1] !== 0x5a ||
            bytes[index + 2] !== 0x61 || bytes[index + 3] !== 0xe8) {
            continue;
        }

        assert.equal(record, null, "duplicate currentTurnDate record");
        const framing = bytes.readUInt32LE(index + 12);
        const count = framing & 0x1fffffff;

        assert.equal(framing & 0xe0000000, 0x60000000);
        assert.ok(count >= 1 && count <= bytes.length - index - 20);
        assert.equal(bytes[index + 20 + count - 1], 0);
        record = {header: index, start: index + 20, end: index + 20 + count};
    }

    assert.ok(record, "missing currentTurnDate record");
    return record;
}

function decodeHtmlText(value) {
    return value.replaceAll("&lt;", "<").replaceAll("&amp;", "&");
}

const outputDir = await mkdtemp(path.join(tmpdir(), "cfs-persist-save-"));

try {
    const built = await buildPersistentImage({chain: true, minifyPayload: true, outputDir});
    const {image, save, manifest} = built;
    const stage = await readFile(path.join(outputDir, "standalone.js"), "ascii");

    assert.equal(image.profile, "civ7-sdk-19f22ec5");
    assert.equal(image.chain, true);
    assert.match(manifest.version, /\+kaihen$/);
    assert.equal(Buffer.byteLength(stage, "utf8"), stage.length,
                 "standalone stage is not pure ASCII");
    assert.equal(image.bytes, Buffer.byteLength(stage, "ascii"));
    assert.ok(save.length > 0 && save.length < MAX_SAVE_BYTES,
              "trigger save is " + save.length + " bytes");

    assert.equal(manifest.saveFile, SAVE_FILE_NAME);
    assert.equal(manifest.saveBytes, save.length);
    assert.equal(manifest.saveSha256,
                 createHash("sha256").update(save).digest("hex"));

    const written = await readFile(path.join(outputDir, SAVE_FILE_NAME));

    assert.deepEqual(written, save, "written save differs from the returned image");
    const writtenManifest = JSON.parse(await readFile(path.join(outputDir, "install-image.json"), "utf8"));

    assert.deepEqual(writtenManifest, manifest);

    const template = await readFile(path.join(ROOT, "persist", "save_template.bin"));
    const templateRecord = findRecord(template);
    const saveRecord = findRecord(save);

    assert.equal(template.subarray(templateRecord.start, templateRecord.end - 1)
        .toString("latin1"), "4000 BCE");
    assert.equal(saveRecord.header, templateRecord.header);
    assert.equal(saveRecord.start, templateRecord.start);
    assert.deepEqual(save.subarray(0, saveRecord.header + 12),
                     template.subarray(0, templateRecord.header + 12),
                     "save changed bytes before the trigger record length");
    assert.deepEqual(save.subarray(saveRecord.header + 16, saveRecord.start),
                     template.subarray(templateRecord.header + 16, templateRecord.start),
                     "save changed bytes around the trigger record length");
    assert.deepEqual(save.subarray(saveRecord.end),
                     template.subarray(templateRecord.end),
                     "save changed bytes after the trigger record");

    const value = save.subarray(saveRecord.start, saveRecord.end - 1).toString("latin1");
    const markerIndex = value.indexOf(HIDDEN_TRIGGER);

    assert.ok(markerIndex > 0, "save lost the hidden XSSP trigger prefix");
    assert.ok(value.endsWith("</span>"), "save lost the hidden trigger terminator");
    const encoded = value.slice(markerIndex + HIDDEN_TRIGGER.length, value.length - "</span>".length);

    assert.ok(/^(?:[^<&]|&amp;|&lt;)+$/.test(encoded), "trigger payload is not HTML-escaped text");
    assert.equal(decodeHtmlText(encoded), stage,
                 "save does not embed the exact standalone stage");

    console.log("trigger save: stage " + image.bytes + " bytes, save " + save.length +
        " bytes, sha256 " + manifest.saveSha256);
} finally {
    await rm(outputDir, {recursive: true, force: true});
}
