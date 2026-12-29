/*
 * PC-side check of the kaiHEN SD layout expected by the payload.
 *
 * Usage: node tools/check-sd.mjs <sd-root>
 *        npm run check:sd -- <sd-root>
 *
 * Works on Linux, macOS and Windows. It checks the same SD_MANIFEST paths as
 * the console chain: required files fail the check (exit 1), optional files
 * only warn, and the legacy /kaihen/bin/bootstrap.bin path is accepted when
 * the canonical /kaihen/bootstrap.bin is missing.
 */

import fs from "node:fs/promises";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {SD_MANIFEST, sdItemPaths} from "../src/kaihen/sd-layout.mjs";

const LEGACY_BOOTSTRAP_PATH = "/kaihen/bin/bootstrap.bin";

function sdTarget(root, sdPath) {
    const parts = sdPath.split("/").filter(Boolean);
    return path.join(root, ...parts);
}

async function checkFile(target) {
    try {
        const info = await fs.stat(target);
        return {present: info.isFile(), size: info.size};
    } catch {
        return {present: false, size: 0};
    }
}

export async function checkSdTree(root) {
    const files = [];
    const missingRequired = [];
    const missingOptional = [];

    for (const [name, item] of Object.entries(SD_MANIFEST)) {
        let info = {present: false, size: 0};
        let resolvedPath = null;

        for (const candidate of sdItemPaths(item)) {
            const candidateInfo = await checkFile(sdTarget(root, candidate));

            if (candidateInfo.present) {
                info = candidateInfo;
                resolvedPath = candidate;
                break;
            }
        }

        const optional = Boolean(item.optional);
        const legacy = Boolean(resolvedPath && resolvedPath !== item.path);
        files.push({name, path: item.path, resolvedPath, optional,
            present: info.present, size: info.size, legacy});

        if (!info.present) {
            if (optional) {
                missingOptional.push(item.path);
            } else {
                missingRequired.push(item.path);
            }
        }
    }

    const legacyFile = await checkFile(sdTarget(root, LEGACY_BOOTSTRAP_PATH));
    return {
        root,
        files,
        missingRequired,
        missingOptional,
        legacyBootstrap: legacyFile.present,
        ok: missingRequired.length === 0
    };
}

function formatFileLine(file) {
    let tag;

    if (!file.present) {
        if (file.optional) {
            tag = "[warn]";
        } else {
            tag = "[FAIL]";
        }
    } else {
        tag = "[ ok ]";
    }

    const kind = file.optional ? "optional" : "required";
    let detail = "missing";

    if (file.present) {
        detail = file.size + " bytes" +
            (file.legacy ? " at " + file.resolvedPath : "");
    }

    return tag + " " + kind + " " + file.path + " (" + detail + ")";
}

function formatHint() {
    return "Copy the contents of the kaiHEN release's sdcard/ folder to the SD root; " +
        "sdcard/ is the folder inside the release zip, not a path on the card. " +
        "Releases through 1.0.0 ship bootstrap.bin at the zip root: copy it to " +
        "/kaihen/bootstrap.bin. A release whose sdcard/ folder contains kaihen/bootstrap.bin " +
        "lands at the same path. The older /kaihen/bin/bootstrap.bin path is still accepted.";
}

export function formatSdReport(report) {
    const lines = ["kaiHEN SD layout check: " + report.root];

    for (const file of report.files) {
        lines.push(formatFileLine(file));
    }

    const bootstrap = report.files.find(file => file.name === "bootstrap");

    if (bootstrap?.legacy) {
        lines.push("Using legacy bootstrap at " + bootstrap.resolvedPath +
            " (copy it to " + bootstrap.path + ").");
    }

    if (!report.ok) {
        lines.push("Missing required files: " + report.missingRequired.join(", "));
        lines.push(formatHint());
        return {lines, exitCode: 1};
    }

    lines.push("SD layout OK: all required kaiHEN files present.");

    if (report.missingOptional.length > 0) {
        lines.push("Optional files missing (R-held hbmenu, shared libraries, crash reports and bundled apps may not work): " +
            report.missingOptional.join(", "));
    }

    return {lines, exitCode: 0};
}

function printUsage() {
    console.log("Usage: node tools/check-sd.mjs <sd-root>");
    console.log("       npm run check:sd -- <sd-root>");
    console.log("");
    console.log("<sd-root> is the mounted SD card root: the directory containing kaihen/ and hbmenu.nro.");
    console.log("Examples:");
    console.log("  Linux:   npm run check:sd -- /run/media/<user>/<card>");
    console.log("  macOS:   npm run check:sd -- /Volumes/<card>");
    console.log("  Windows: npm run check:sd -- \"E:\\\"");
}

async function main(argv) {
    const args = argv.slice(2);

    if (args.length !== 1 || args[0] === "--help" || args[0] === "-h") {
        printUsage();
        process.exitCode = args.length === 1 ? 0 : 2;
        return;
    }

    const root = path.resolve(args[0]);
    let info;
    try {
        info = await fs.stat(root);
    } catch {
        console.error("SD root not found: " + root);
        process.exitCode = 1;
        return;
    }

    if (!info.isDirectory()) {
        console.error("SD root is not a directory: " + root);
        process.exitCode = 1;
        return;
    }

    const report = await checkSdTree(root);
    const output = formatSdReport(report);
    for (const line of output.lines) {
        console.log(line);
    }
    process.exitCode = output.exitCode;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    await main(process.argv);
}
