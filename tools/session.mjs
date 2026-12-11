/*
 * Run the same entry several times in a row against a rebooting console, and record what each
 * run did. The operator reboots between sessions; this tool waits for the loader with
 * --wait-ready, so it can be armed before the reboot and lands in the first seconds of the boot.
 *
 * Usage:
 *   npm run session -- --label <slug> <console-ip>
 *   npm run session -- --label <slug> --runs 3 --entry examples/probe-solver.mjs <console-ip>
 *   npm run session -- --label prime --grep "front@|readback=" 192.168.0.13
 *
 * This touches a real console, so it follows the repository rule: only on explicit request.
 *
 * Why a wrapper exists at all. A console that dies mid-run still answers nothing, and a session
 * that keeps sending to a dead console wastes the boot and can corrupt the next reading. The
 * chain therefore stops at the first run whose log carries no "Cleanup complete", which is the
 * last line the payload writes on every clean path. The same freeze took four runs on one boot
 * once (WAVE-31), so the run count is capped at three by default.
 *
 * Every session writes two files, both under logs/:
 *   session-<label>-<stamp>.out   the raw console output of every run, in order
 *   session-<label>-<stamp>.json  a manifest: which log belongs to which run, how long it took,
 *                                 whether it cleaned up, and the marker lines it matched
 * The label is the part that survives: `logs/20261211-091821-703Z.log` says when, never why.
 */

import {spawnSync} from "node:child_process";
import {appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync} from "node:fs";
import path from "node:path";
import {ROOT} from "./bundle.mjs";

/* The payload's own last line on a clean path. Its absence means the console stopped responding. */
const CLEANUP_MARKER = "Cleanup complete";
const DEFAULT_RUNS = 3;
/* A run takes 15-90 s once the loader is up; --wait-ready can sit for a whole reboot. */
const RUN_TIMEOUT_MS = 1_200_000;
const DEFAULT_MARKERS = [
    "Hunting the boundary|window start=",
    "Victim placed|the wave is skipped|no victim",
    "Sweeping f=|Checking the dose",
    "Triggering the copy",
    "-- logs saved to"
].join("|");

function formatStamp(date = new Date()) {
    const pad = (value, width = 2) => String(value).padStart(width, "0");

    return `${date.getUTCFullYear()}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}-` +
        `${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}`;
}

function usage() {
    return "Usage: npm run session -- --label <slug> [--runs N] [--entry <file>] [--grep <regex>] [--run-timeout <seconds>] [--relay <pc-ip>] [--relay-port <port>] <console-ip>";
}

function parseArgs(args) {
    const options = {
        label: "",
        runs: DEFAULT_RUNS,
        entry: "",
        markers: "",
        ip: "",
        relay: "",
        relayPort: "",
        runTimeoutMs: RUN_TIMEOUT_MS,
        help: false
    };
    const positional = [];

    for (let index = 0; index < args.length; index++) {
        const arg = args[index];
        const takeValue = () => {
            const value = args[++index];

            if (!value) {
                throw new Error("Missing value for " + arg);
            }

            return value;
        };

        if (arg === "--help" || arg === "-h") {
            options.help = true;
            continue;
        }

        if (arg === "--label") {
            options.label = takeValue();
            continue;
        }

        if (arg === "--runs") {
            options.runs = Number.parseInt(takeValue(), 10);
            continue;
        }

        if (arg === "--entry") {
            options.entry = takeValue();
            continue;
        }

        if (arg === "--grep") {
            options.markers = takeValue();
            continue;
        }

        if (arg === "--run-timeout") {
            /* Seconds. A smoke test of the chain itself, without waiting out a real boot. */
            options.runTimeoutMs = Number.parseInt(takeValue(), 10) * 1000;
            continue;
        }

        if (arg === "--relay") {
            options.relay = takeValue();
            continue;
        }

        if (arg === "--relay-port") {
            options.relayPort = takeValue();
            continue;
        }

        if (arg.startsWith("--")) {
            throw new Error("Unknown option " + arg);
        }

        positional.push(arg);
    }

    if (positional.length > 0) {
        options.ip = positional[0];
    }

    return options;
}

/*
 * `--entry` takes a path or a bare example name: `probe-solver` means
 * `examples/probe-solver.mjs`, which is what the operator types. Resolved once, before anything
 * is sent, so a typo cannot cost a boot.
 */
function resolveEntry(entry) {
    if (!entry) {
        return "";
    }

    if (existsSync(path.resolve(ROOT, entry))) {
        return entry;
    }

    const asExample = path.join("examples", entry.endsWith(".mjs") ? entry : entry + ".mjs");

    if (existsSync(path.resolve(ROOT, asExample))) {
        return asExample;
    }

    throw new Error("Entry not found: " + entry + " (also tried " + asExample + ")");
}

/* Validate before touching anything: a typo must not cost a boot. */
function validate(options) {
    if (!options.ip) {
        throw new Error("Missing console IP. " + usage());
    }

    if (!Number.isInteger(options.runs) || options.runs < 1) {
        throw new Error("--runs must be a positive integer");
    }

    if (!Number.isInteger(options.runTimeoutMs) || options.runTimeoutMs < 1000) {
        throw new Error("--run-timeout must be a whole number of seconds");
    }

    if (!options.label) {
        throw new Error("--label is required: it records why the runs happened. " + usage());
    }

    if (!/^[a-z0-9][a-z0-9-]*$/.test(options.label)) {
        throw new Error("--label must be lowercase letters, digits and dashes");
    }

    options.entry = resolveEntry(options.entry);
}

function sendArgs(options) {
    const args = [path.join(ROOT, "tools", "send.mjs"), "--save-logs", "--wait-ready"];

    if (options.entry) {
        args.push("--entry", options.entry);
    }

    if (options.relay) {
        args.push("--relay", options.relay);
    }

    if (options.relayPort) {
        args.push("--relay-port", options.relayPort);
    }

    args.push(options.ip);

    return args;
}

/*
 * The tool prints the log path it wrote, so the mapping comes from the run itself and never from
 * a guess about which file is newest. Two runs can start inside the same second.
 */
function logPathFrom(output) {
    const match = /-- logs saved to (.+?) --/.exec(output);

    return match ? match[1].trim() : "";
}

function readLog(relativePath) {
    const absolute = path.resolve(ROOT, relativePath);

    if (!relativePath || !existsSync(absolute)) {
        return null;
    }

    return readFileSync(absolute, "utf8");
}

function matchedMarkers(log, pattern) {
    if (!log) {
        return [];
    }

    const compiled = new RegExp(pattern);

    return log.split("\n").filter(line => compiled.test(line));
}

function runOnce(options, index) {
    const startedAt = new Date();
    const result = spawnSync(process.execPath, sendArgs(options), {
        cwd: ROOT,
        encoding: "utf8",
        timeout: options.runTimeoutMs,
        maxBuffer: 32 * 1024 * 1024
    });
    const output = `${result.stdout || ""}${result.stderr || ""}`;
    const logPath = logPathFrom(output);
    const log = readLog(logPath);
    const cleaned = Boolean(log && log.includes(CLEANUP_MARKER));

    return {
        index: index,
        startedAt: startedAt.toISOString(),
        durationMs: Date.now() - startedAt.getTime(),
        exitCode: result.status,
        timedOut: result.error ? String(result.error.code || result.error.message) : "",
        logPath: logPath,
        cleanedUp: cleaned,
        markers: matchedMarkers(log, options.markers || DEFAULT_MARKERS),
        log: log || "",
        output: output,
        /* The tail only, for the manifest: the whole stream is in the session's .out file, and
         * a manifest nobody can read at a glance defeats the point of keeping one. */
        outputTail: output.slice(-1200)
    };
}

/*
 * One block per run: the tool's own output, then the payload's log stream. Keeping both in one
 * file is the point -- the per-run log stays where --save-logs put it, for a single run, and the
 * session file reads as the whole session without opening six files.
 */
function formatRunBlock(run) {
    const head = `\n===== run ${run.index} at ${run.startedAt} ` +
        `(${run.cleanedUp ? "clean" : "NO CLEANUP"}, ${run.logPath || "no log"}) =====\n`;

    if (!run.log) {
        return `${head}-- no payload log was written --\n${run.output}`;
    }

    return `${head}--- tool output ---\n${run.output}\n--- payload log ${run.logPath} ---\n` +
        `${run.log}${run.log.endsWith("\n") ? "" : "\n"}`;
}

function main() {
    const options = parseArgs(process.argv.slice(2));

    if (options.help) {
        console.log(usage());
        return;
    }

    validate(options);

    const logsDir = path.join(ROOT, "logs");

    mkdirSync(logsDir, {recursive: true});

    const stamp = formatStamp();
    const sessionBase = path.join(logsDir, `session-${options.label}-${stamp}`);
    const outputPath = `${sessionBase}.out`;
    const manifestPath = `${sessionBase}.json`;
    const runs = [];

    console.log(`-- session "${options.label}": ${options.runs} run(s) to ${options.ip} --`);

    for (let index = 1; index <= options.runs; index++) {
        console.log(`-- run ${index}/${options.runs} starting --`);

        const run = runOnce(options, index);

        runs.push(run);
        appendFileSync(outputPath, formatRunBlock(run), "utf8");
        console.log(`-- run ${index}: ${run.cleanedUp ? "clean" : "NO CLEANUP"} ` +
            `(${Math.round(run.durationMs / 1000)} s, ${run.logPath || "no log"}) --`);

        if (!run.cleanedUp) {
            console.log("-- the console stopped answering; the chain stops here --");
            break;
        }
    }

    writeFileSync(manifestPath, `${JSON.stringify({
        label: options.label,
        ip: options.ip,
        entry: options.entry || "(default)",
        runsRequested: options.runs,
        runsCompleted: runs.filter(run => run.cleanedUp).length,
        outputPath: path.relative(ROOT, outputPath),
        /* The log text lives in the .out file, not here: a manifest is for looking things up. */
        runs: runs.map(run => Object.assign({}, run, {log: undefined, output: undefined}))
    }, null, 4)}\n`, "utf8");

    console.log("\n-- session summary --");

    for (const run of runs) {
        console.log(`run ${run.index}: ${run.cleanedUp ? "clean" : "NO CLEANUP"}  ${run.logPath}`);

        for (const line of run.markers) {
            console.log(`    ${line.trim().slice(0, 180)}`);
        }
    }

    console.log(`\n-- wrote ${path.relative(ROOT, outputPath)} and ` +
        `${path.relative(ROOT, manifestPath)} --`);
}

try {
    main();
} catch (error) {
    console.error(String(error?.message || error));
    process.exitCode = 1;
}
