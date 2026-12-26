/*
 * Host-side test for the official kaiHEN SD layout contract shared by
 * tools/kaihen.mjs and the chain (SD_MANIFEST in kaihen/state.mjs).
 */

import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {manifestFor, sdStatusLine} from "./kaihen.mjs";
import {SD_MANIFEST} from "../src/kaihen/sd-layout.mjs";

const REQUIRED_PATHS = {
    bootstrap: "/kaihen/bootstrap.bin",
    ro: "/kaihen/bin/ro/main",
    hen: "/kaihen/bin/hen/main",
    game: "/kaihen/bin/game/main",
    attach: "/kaihen/bin/attach/subsdk"
};

for (const [name, sdPath] of Object.entries(REQUIRED_PATHS)) {
    assert.equal(SD_MANIFEST[name].path, sdPath, name + " uses the official path");
    assert.ok(!SD_MANIFEST[name].optional, name + " is required");
}

async function writeFile(root, relative) {
    const target = path.join(root, relative);
    await fs.mkdir(path.dirname(target), {recursive: true});
    await fs.writeFile(target, "x");
}

async function withShip(files, run) {
    const root = await fs.mkdtemp(path.join(os.tmpdir(), "kaihen-ship-"));

    try {
        for (const relative of files) {
            await writeFile(root, relative);
        }

        return await run(root);
    } finally {
        await fs.rm(root, {recursive: true, force: true});
    }
}

const OFFICIAL_TREE = [
    "sdcard/kaihen/bin/ro/main",
    "sdcard/kaihen/bin/hen/main",
    "sdcard/kaihen/bin/game/main",
    "sdcard/kaihen/bin/attach/subsdk"
];

/* Official zip: root bootstrap.bin + sdcard/ tree. */
await withShip(["bootstrap.bin", ...OFFICIAL_TREE], async root => {
    const files = await manifestFor({ship: root});
    const byName = Object.fromEntries(files.map(file => [file.name, file]));

    assert.equal(byName.bootstrap.path, "/kaihen/bootstrap.bin");
    assert.equal(byName.bootstrap.source, path.join(root, "bootstrap.bin"));
    assert.equal(byName.attach.path, "/kaihen/bin/attach/subsdk");
    assert.equal(byName.attach.source, path.join(root, "sdcard/kaihen/bin/attach/subsdk"));
});

/* SD-root layout: no sdcard/ wrapper, bootstrap already at kaihen/bootstrap.bin. */
await withShip([
    "kaihen/bootstrap.bin",
    "kaihen/bin/ro/main",
    "kaihen/bin/hen/main",
    "kaihen/bin/game/main",
    "kaihen/bin/attach/subsdk"
], async root => {
    const files = await manifestFor({ship: root});
    const byName = Object.fromEntries(files.map(file => [file.name, file]));

    assert.equal(byName.bootstrap.source, path.join(root, "kaihen/bootstrap.bin"));
    assert.equal(byName.ro.source, path.join(root, "kaihen/bin/ro/main"));
});

/* Missing attach must fail with the path to add. */
await withShip([
    "bootstrap.bin",
    "sdcard/kaihen/bin/ro/main",
    "sdcard/kaihen/bin/hen/main",
    "sdcard/kaihen/bin/game/main"
], async root => {
    await assert.rejects(() => manifestFor({ship: root}),
                         error => error.message.includes("Missing attach") &&
                             error.message.includes("/kaihen/bin/attach/subsdk"));
});

/* Optional files missing are skipped, not fatal. */
await withShip(["bootstrap.bin", ...OFFICIAL_TREE], async root => {
    const files = await manifestFor({ship: root, system: true, libs: true,
        hbmenu: true, programs: true});

    assert.deepEqual(files.map(file => file.name).sort(),
                     ["attach", "bootstrap", "game", "hen", "ro"]);
});

/* The status output is one batched line; every file token still matches alone. */
const batchedStatus = "KH: SD file bootstrap ok; SD file ro ok; SD file root ok";
assert.ok(sdStatusLine("bootstrap").test(batchedStatus), "first status token matches");
assert.ok(sdStatusLine("ro").test(batchedStatus), "a later status token matches");
assert.ok(sdStatusLine("hen").test("SD file hen size 1 != 2") === false,
          "a size mismatch does not match ok");
assert.ok(sdStatusLine("rot").test(batchedStatus) === false,
          "a name prefix does not match another file");
