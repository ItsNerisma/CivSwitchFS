#!/usr/bin/env node
/** Build the solver probe's persistent image and install it into the Civ VII trigger save. */

import path from "node:path";
import {fileURLToPath} from "node:url";
import {buildPersistentImage} from "./persist-build.mjs";
import {install} from "./persist.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PROBE_ENTRY = path.join(ROOT, "examples/probe-solver.mjs");
const BOOTSTRAP = path.join(ROOT, "dist/persist/persist-bootstrap.js");
const TEMPLATE = path.join(ROOT, "dist/persist/save-template.bin");

/*
 * The solver probe as a persisted image. The stock persist installs the promotion chain,
 * which is buildPayload's default entry; this command names the probe instead, and the
 * image's own assembly does the rest: the probe's bundle is built with the relay address
 * baked in, injected into the CivSwitch bootstrap, compressed and installed into the
 * trigger save. Loading the prepared save then runs the probe through the same path the
 * promotion chain uses.
 *
 * Why a separate command: the goal is the earliest reachable FS state. The chat entry
 * lands minutes into the game's menu, by which time the game has cached hundreds of
 * class-51 chunks; the persisted entry fires when the prepared save loads, and the probe's
 * own baseline line then reads the depth the early regime really offers.
 */

function parseArgs(args) {
    const positional = [];
    const options = {
        port: 9026,
        relayHost: "",
        relayPort: 0
    };

    for (let index = 0; index < args.length; index++) {
        const arg = args[index];

        if (arg === "--relay") {
            const value = args[++index];

            if (!value) {
                throw new Error("Missing value for --relay: the IPv4 address of this machine");
            }

            options.relayHost = value;
            continue;
        }

        if (arg === "--relay-port") {
            const value = args[++index];

            if (!value) {
                throw new Error("Missing value for --relay-port");
            }

            options.relayPort = Number(value);
            continue;
        }

        if (arg === "--port") {
            const value = args[++index];

            if (!value) {
                throw new Error("Missing value for --port");
            }

            options.port = Number(value);
            continue;
        }

        if (arg.startsWith("--")) {
            throw new Error(`Unknown option: ${arg}`);
        }

        positional.push(arg);
    }

    if (positional.length !== 1) {
        throw new Error("Usage: npm run persist:probe -- <SWITCH_IP> [--port 9026] [--relay <pc-ip>] [--relay-port <port>]");
    }

    return {host: positional[0], ...options};
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    try {
        const options = parseArgs(process.argv.slice(2));

        console.log("Building the solver probe's persistent image...");

        if (options.relayHost) {
            let relayTarget = options.relayHost;

            if (options.relayPort) {
                relayTarget += ":" + options.relayPort;
            }

            console.log("Log relay target: " + relayTarget);
        }

        await buildPersistentImage({entry: PROBE_ENTRY, minifyPayload: true,
            relayHost: options.relayHost, relayPort: options.relayPort});

        console.log("Installing into the trigger save...");

        await install(options.host, options.port, BOOTSTRAP, TEMPLATE);

        console.log("Probe persisted. Restart the game, then Load the prepared save.");
    } catch (error) {
        console.error("Probe persistence failed: " + error.message);
        process.exitCode = 1;
    }
}
