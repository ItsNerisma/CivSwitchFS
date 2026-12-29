/*
 * Host-side test for the official kaiHEN SD layout contract shared by
 * tools/kaihen.mjs and the chain (SD_MANIFEST in kaihen/state.mjs).
 */

import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {checkShipPlugins, manifestFor, sdStatusLine} from "./kaihen.mjs";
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

assert.deepEqual(SD_MANIFEST.bootstrap.alternates, ["/kaihen/bin/bootstrap.bin"]);
assert.equal(SD_MANIFEST.creport.path, "/kaihen/bin/creport/rtld");
assert.ok(SD_MANIFEST.creport.optional, "creport is optional");
assert.equal(SD_MANIFEST.hpak.path, "/switch/hpak.nro");
assert.ok(SD_MANIFEST.hpak.optional, "hpak is optional");

async function writeFile(root, relative, bytes = "x") {
    const target = path.join(root, relative);
    await fs.mkdir(path.dirname(target), {recursive: true});
    await fs.writeFile(target, bytes);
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

/* SD-root layout: no sdcard/ wrapper, bootstrap at kaihen/bootstrap.bin. */
await withShip([
    "kaihen/bootstrap.bin",
    "kaihen/bin/bootstrap.bin",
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

/* Older SD-root layout: kaihen/bin/bootstrap.bin is still accepted as a source. */
await withShip([
    "kaihen/bin/bootstrap.bin",
    "kaihen/bin/ro/main",
    "kaihen/bin/hen/main",
    "kaihen/bin/game/main",
    "kaihen/bin/attach/subsdk"
], async root => {
    const files = await manifestFor({ship: root});
    const bootstrap = files.find(file => file.name === "bootstrap");

    assert.equal(bootstrap.source, path.join(root, "kaihen/bin/bootstrap.bin"));
    assert.equal(bootstrap.path, "/kaihen/bootstrap.bin");
});

/* The zip-root bootstrap.bin wins over sdcard/kaihen/bootstrap.bin. */
await withShip(["bootstrap.bin", "sdcard/kaihen/bootstrap.bin", ...OFFICIAL_TREE], async root => {
    const files = await manifestFor({ship: root});
    const bootstrap = files.find(file => file.name === "bootstrap");

    assert.equal(bootstrap.source, path.join(root, "bootstrap.bin"));
});

/* Without a zip-root copy, sdcard/kaihen/bootstrap.bin is used. */
await withShip(["sdcard/kaihen/bootstrap.bin", ...OFFICIAL_TREE], async root => {
    const files = await manifestFor({ship: root});
    const bootstrap = files.find(file => file.name === "bootstrap");

    assert.equal(bootstrap.source, path.join(root, "sdcard/kaihen/bootstrap.bin"));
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

/* 1.0.0 tree: creport, hpak and plugin files are staged when present. */
await withShip(["bootstrap.bin", ...OFFICIAL_TREE,
    "sdcard/kaihen/bin/creport/rtld",
    "sdcard/switch/hpak.nro",
    "sdcard/kaihen/plugins/demo/demo.nso",
    "sdcard/kaihen/plugins/demo/toolbox.json",
    "sdcard/kaihen/plugins/loose.nso"
], async root => {
    const files = await manifestFor({ship: root, programs: true});
    const byName = Object.fromEntries(files.map(file => [file.name, file]));

    assert.equal(byName.creport.path, "/kaihen/bin/creport/rtld");
    assert.equal(byName.creport.source, path.join(root, "sdcard/kaihen/bin/creport/rtld"));
    assert.equal(byName.hpak.path, "/switch/hpak.nro");
    assert.equal(byName.hpak.source, path.join(root, "sdcard/switch/hpak.nro"));
    assert.equal(byName["plugin:demo/demo.nso"].path, "/kaihen/plugins/demo/demo.nso");
    assert.equal(byName["plugin:loose.nso"].path, "/kaihen/plugins/loose.nso");
});

function nsoBytes() {
    const header = Buffer.alloc(0x100);
    header.write("NSO0", 0, "latin1");

    for (let segment = 0; segment < 3; segment++) {
        header.writeUInt32LE(0x100, 0x10 + segment * 0x10);
        header.writeUInt32LE(0, 0x60 + segment * 4);
    }
    return header;
}

/* Plugin preflight warns on missing or incomplete NSOs. */
await withShip([], async root => {
    await writeFile(root, "sdcard/kaihen/plugins/good/good.nso", nsoBytes());
    await writeFile(root, "sdcard/kaihen/plugins/bad/bad.nso", "NSO0");
    await writeFile(root, "sdcard/kaihen/plugins/missing/toolbox.json", "{}");
    await writeFile(root, "sdcard/kaihen/plugins/loose.nso", nsoBytes());

    const check = await checkShipPlugins(root);

    assert.deepEqual(check.plugins.sort(), ["bad", "good", "loose", "missing"]);
    assert.ok(check.warnings.some(line =>
        line.includes("plugin missing has no missing.nso")));
    assert.ok(check.warnings.some(line =>
        line.includes("plugin bad will not start")));
    assert.ok(!check.warnings.some(line => line.includes("plugin good")));
    assert.ok(!check.warnings.some(line => line.includes("plugin loose")));
});

/* The status output is one batched line; every file token still matches alone. */
const batchedStatus = "KH: SD file bootstrap ok; SD file ro ok; SD file root ok";
assert.ok(sdStatusLine("bootstrap").test(batchedStatus), "first status token matches");
assert.ok(sdStatusLine("ro").test(batchedStatus), "a later status token matches");
assert.ok(sdStatusLine("hen").test("SD file hen size 1 != 2") === false,
          "a size mismatch does not match ok");
assert.ok(sdStatusLine("rot").test(batchedStatus) === false,
          "a name prefix does not match another file");
