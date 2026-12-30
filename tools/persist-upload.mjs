/** Upload the built XSTRIG.Civ7Save to the console through sw2-webfile-manager. */

import {readFile} from "node:fs/promises";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {ROOT} from "./bundle.mjs";

export const SAVE_PATH = "/0100c3601518c000/1000927456ed54c2a06815f1fdc5629d/saves/Single/XSTRIG.Civ7Save";
const DEFAULT_PORT = 7777;
const SAVE_FILE = path.join(ROOT, "dist/persist/XSTRIG.Civ7Save");
const UPLOAD_TIMEOUT_MS = 120_000;

/*
 * The save manager commits the write before it answers 200 or 201, so a successful upload is a
 * persisted save. The response carries the final path and byte count; both must match what we
 * sent before the run reports success.
 */
export async function uploadSave({host, port = DEFAULT_PORT, filePath = SAVE_FILE, fetchImpl = fetch}) {
    const bytes = await readFile(filePath);

    if (bytes.length < 28 || bytes.subarray(0, 4).toString("latin1") !== "CIV7") {
        throw new Error("Not a Civ VII save: " + filePath);
    }

    const query = "volume=save&path=" + encodeURIComponent(SAVE_PATH) + "&overwrite=1";
    let response;

    try {
        response = await fetchImpl(`http://${host}:${port}/api/upload?${query}`, {
            method: "POST",
            headers: {
                "Content-Type": "application/octet-stream",
                "Content-Length": String(bytes.length)
            },
            body: bytes,
            redirect: "error",
            signal: AbortSignal.timeout(UPLOAD_TIMEOUT_MS)
        });
    } catch (error) {
        if (error?.cause?.code === "ECONNREFUSED") {
            throw new Error(`Connection refused on ${host}:${port}; is sw2-webfile-manager running?`);
        }

        throw new Error(String(error?.message || error));
    }

    let reply = null;

    try {
        reply = await response.json();
    } catch {
        reply = null;
    }

    if (!response.ok) {
        const detail = reply?.error?.message ? ": " + reply.error.message : "";
        throw new Error(`Upload failed with HTTP ${response.status}${detail}`);
    }

    if (!reply || reply.path !== SAVE_PATH || reply.size !== bytes.length) {
        throw new Error("Unexpected upload response");
    }

    return {path: SAVE_PATH, bytes: bytes.length, replaced: reply.replaced === true};
}

function usage() {
    return "Usage: npm run persist:upload -- <console-ip> [--port 7777] [--file path]";
}

function parseArgs(args) {
    const options = {host: "", port: DEFAULT_PORT, filePath: SAVE_FILE};

    for (let index = 0; index < args.length; index++) {
        const arg = args[index];

        if (arg === "--port") {
            const value = args[++index];

            if (!value || !/^\d+$/.test(value)) {
                throw new Error("Invalid port");
            }

            options.port = Number.parseInt(value, 10);
            continue;
        }

        if (arg === "--file") {
            const value = args[++index];

            if (!value) {
                throw new Error("Missing value for --file");
            }

            options.filePath = path.resolve(value);
            continue;
        }

        if (arg.startsWith("--")) {
            throw new Error("Unknown option: " + arg);
        }

        if (options.host) {
            throw new Error("Too many positional arguments");
        }

        options.host = arg;
    }

    if (!options.host) {
        throw new Error("Missing console IP");
    }

    if (!Number.isInteger(options.port) || options.port < 1 || options.port > 65535) {
        throw new Error("Invalid port");
    }

    return options;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    try {
        const options = parseArgs(process.argv.slice(2));

        console.log("Close Civilization VII before uploading; the save is committed on write.");
        console.log(`Uploading ${path.relative(ROOT, options.filePath)} to ${options.host}:${options.port}...`);

        const result = await uploadSave(options);
        const action = result.replaced ? "Replaced" : "Created";

        console.log(`${action} save:/${result.path} (${result.bytes} bytes).`);
        console.log("Restart Civilization VII and choose Load Game.");
    } catch (error) {
        console.error("Save upload failed: " + String(error?.message || error));
        console.error(usage());
        process.exitCode = 1;
    }
}
