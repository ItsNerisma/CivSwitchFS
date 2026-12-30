/** Build and upload XSTRIG.Civ7Save to the console through sw2-webfile-manager. */

import {readFile} from "node:fs/promises";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {normalizeRelayHost, normalizeRelayPort, ROOT} from "./bundle.mjs";
import {buildPersistentImage} from "./persist-build.mjs";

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

export async function buildAndUpload({host, port = DEFAULT_PORT, filePath = SAVE_FILE, build = true,
    buildOptions = {}, fetchImpl = fetch, onBuilt = null}) {
    if (build) {
        await buildPersistentImage(buildOptions);
    }

    if (onBuilt) {
        onBuilt();
    }

    return uploadSave({host, port, filePath, fetchImpl});
}

function usage() {
    return "Usage: npm run persist:upload -- <console-ip> [--port 7777] [--chain|--split] " +
        "[--relay <pc-ip>] [--relay-port <port>] [--no-build] [--file path]";
}

export function parseArgs(args) {
    const options = {
        host: "",
        port: DEFAULT_PORT,
        filePath: "",
        build: true,
        debugPayload: false,
        minifyPayload: true,
        minifyPayloadSpecified: false,
        chain: true,
        split: false,
        relayHost: "",
        relayPort: 0,
        relaySpecified: false
    };
    let buildOptionSpecified = false;
    let chainSpecified = false;
    let splitSpecified = false;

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
            options.build = false;
            continue;
        }

        if (arg === "--no-build") {
            options.build = false;
            continue;
        }

        if (arg === "--chain") {
            options.chain = true;
            options.split = false;
            chainSpecified = true;
            buildOptionSpecified = true;
            continue;
        }

        if (arg === "--split") {
            options.split = true;
            options.chain = false;
            splitSpecified = true;
            buildOptionSpecified = true;
            continue;
        }

        if (arg === "--debug-payload") {
            options.debugPayload = true;
            buildOptionSpecified = true;
            continue;
        }

        if (arg === "--minify-payload") {
            options.minifyPayload = true;
            options.minifyPayloadSpecified = true;
            buildOptionSpecified = true;
            continue;
        }

        if (arg === "--no-minify-payload") {
            options.minifyPayload = false;
            options.minifyPayloadSpecified = true;
            buildOptionSpecified = true;
            continue;
        }

        if (arg === "--relay") {
            const value = args[++index];

            if (!value) {
                throw new Error("Missing value for --relay: the IPv4 address of this machine");
            }

            options.relayHost = normalizeRelayHost(value);
            options.relaySpecified = true;
            buildOptionSpecified = true;
            continue;
        }

        if (arg === "--relay-port") {
            const value = args[++index];

            if (!value) {
                throw new Error("Missing value for --relay-port");
            }

            options.relayPort = normalizeRelayPort(value);
            options.relaySpecified = true;
            buildOptionSpecified = true;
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

    if (chainSpecified && splitSpecified) {
        throw new Error("Choose either --chain (embedded) or --split (SD-loaded)");
    }

    if (options.debugPayload) {
        if (options.minifyPayloadSpecified) {
            throw new Error("Choose either --debug-payload or --minify-payload");
        }

        options.minifyPayload = false;
    }

    if (buildOptionSpecified && !options.build) {
        throw new Error("Build options require a build; remove --no-build or --file");
    }

    return options;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    try {
        const options = parseArgs(process.argv.slice(2));
        const filePath = options.filePath || SAVE_FILE;

        console.log("Close Civilization VII before uploading; the save is committed on write.");

        if (options.build) {
            console.log(`Building the save (${options.split ? "--split" : "--chain"})...`);

            if (options.relayHost) {
                let relayTarget = options.relayHost;

                if (options.relayPort) {
                    relayTarget += ":" + options.relayPort;
                }

                console.log("Log relay target: " + relayTarget);
            }
        } else {
            console.log(`Uploading the existing ${path.relative(ROOT, filePath)}.`);
        }

        const result = await buildAndUpload({
            host: options.host,
            port: options.port,
            filePath,
            build: options.build,
            buildOptions: {
                debugPayload: options.debugPayload,
                minifyPayload: options.minifyPayload,
                chain: options.chain,
                split: options.split,
                relayHost: options.relayHost,
                relayPort: options.relayPort
            },
            onBuilt: () => console.log(`Uploading ${path.relative(ROOT, filePath)} to ${options.host}:${options.port}...`)
        });
        const action = result.replaced ? "Replaced" : "Created";

        console.log(`${action} save:/${result.path} (${result.bytes} bytes).`);
        console.log("Restart Civilization VII and choose Load Game.");
    } catch (error) {
        console.error("Save upload failed: " + String(error?.message || error));
        console.error(usage());
        process.exitCode = 1;
    }
}
