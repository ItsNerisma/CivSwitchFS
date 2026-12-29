/*
 * Host-side tests for tools/check-sd.mjs and the shared SD layout contract.
 */

import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {SD_MANIFEST} from "../src/kaihen/sd-layout.mjs";
import {checkSdTree, formatSdReport} from "./check-sd.mjs";

async function writeFile(root, sdPath, bytes = "x") {
    const target = path.join(root, ...sdPath.split("/").filter(Boolean));
    await fs.mkdir(path.dirname(target), {recursive: true});
    await fs.writeFile(target, bytes);
}

async function withRoot(run) {
    const root = await fs.mkdtemp(path.join(os.tmpdir(), "kaihen-sd-check-"));

    try {
        await run(root);
    } finally {
        await fs.rm(root, {recursive: true, force: true});
    }
}

const requiredPaths = Object.values(SD_MANIFEST).filter(item => !item.optional).map(item => item.path);
const optionalPaths = Object.values(SD_MANIFEST).filter(item => item.optional).map(item => item.path);

await withRoot(async root => {
    for (const sdPath of requiredPaths) {
        await writeFile(root, sdPath, "abcd");
    }

    const report = await checkSdTree(root);
    assert.equal(report.ok, true);
    assert.deepEqual(report.missingRequired, []);
    assert.deepEqual(report.missingOptional, optionalPaths);

    const output = formatSdReport(report);
    assert.equal(output.exitCode, 0);
    assert.ok(output.lines.some(line => line.includes("/kaihen/bootstrap.bin (4 bytes)")));
    assert.ok(output.lines.some(line => line.includes("Optional files missing")));
});

await withRoot(async root => {
    for (const sdPath of requiredPaths) {
        if (sdPath !== "/kaihen/bin/attach/subsdk") {
            await writeFile(root, sdPath);
        }
    }
    await writeFile(root, "/hbmenu.nro");

    const report = await checkSdTree(root);
    assert.equal(report.ok, false);
    assert.deepEqual(report.missingRequired, ["/kaihen/bin/attach/subsdk"]);
    assert.ok(!report.missingOptional.includes("/hbmenu.nro"));

    const output = formatSdReport(report);
    assert.equal(output.exitCode, 1);
    assert.ok(output.lines.some(line => line.includes("Missing required files: /kaihen/bin/attach/subsdk")));
});

await withRoot(async root => {
    for (const sdPath of requiredPaths) {
        if (sdPath !== "/kaihen/bootstrap.bin") {
            await writeFile(root, sdPath);
        }
    }
    await writeFile(root, "/kaihen/bin/bootstrap.bin");

    const report = await checkSdTree(root);
    assert.equal(report.ok, true);
    assert.equal(report.legacyBootstrap, true);
    assert.deepEqual(report.missingRequired, []);
    const bootstrap = report.files.find(file => file.name === "bootstrap");
    assert.equal(bootstrap.legacy, true);
    assert.equal(bootstrap.resolvedPath, "/kaihen/bin/bootstrap.bin");

    const output = formatSdReport(report);
    assert.equal(output.exitCode, 0);
    assert.ok(output.lines.some(line =>
        line.includes("Using legacy bootstrap at /kaihen/bin/bootstrap.bin")));
});

await withRoot(async root => {
    for (const sdPath of requiredPaths) {
        await writeFile(root, sdPath, sdPath === "/kaihen/bootstrap.bin" ? "canonical" : "x");
    }
    await writeFile(root, "/kaihen/bin/bootstrap.bin", "legacy-bytes");

    const report = await checkSdTree(root);
    assert.equal(report.ok, true);
    assert.equal(report.legacyBootstrap, true);
    const bootstrap = report.files.find(file => file.name === "bootstrap");
    assert.equal(bootstrap.legacy, false);
    assert.equal(bootstrap.resolvedPath, "/kaihen/bootstrap.bin");

    const output = formatSdReport(report);
    assert.ok(!output.lines.some(line => line.includes("Using legacy bootstrap")));
});

await withRoot(async root => {
    for (const sdPath of requiredPaths) {
        if (sdPath === "/kaihen/bin/ro/main") {
            await fs.mkdir(path.join(root, ...sdPath.split("/").filter(Boolean)), {recursive: true});
        } else {
            await writeFile(root, sdPath);
        }
    }

    const report = await checkSdTree(root);
    assert.equal(report.ok, false);
    assert.deepEqual(report.missingRequired, ["/kaihen/bin/ro/main"]);
});
