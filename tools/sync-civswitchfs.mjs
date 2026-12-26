/**
 * Port a newer CivSwitchFS checkout into this kaiHEN fork.
 *
 * Files the fork never touched are copied from upstream. Files that carry a
 * kaiHEN delta go through a three-way merge against the last synced upstream
 * commit, so clean upstream edits merge automatically and fork changes stay.
 */

import {spawnSync} from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {fileURLToPath} from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const STATE_FILENAME = ".civswitchfs-sync.json";
const DEFAULT_UPSTREAM = path.resolve(ROOT, "..", "CivSwitchFS");
const MAX_GIT_OUTPUT = 64 * 1024 * 1024;

export function syncUpstream(options = {}) {
    const root = options.root || ROOT;
    const upstream = options.upstream || path.resolve(root, "..", "CivSwitchFS");
    const toRef = options.to || "HEAD";
    const dryRun = options.dryRun === true;
    const markSynced = options.markSynced === true;
    const stateFile = path.join(root, STATE_FILENAME);

    checkUpstream(upstream);
    const state = readState(stateFile);

    if (markSynced) {
        const target = resolveCommit(upstream, toRef);

        if (!target) {
            throw new Error("Cannot resolve upstream commit " + toRef);
        }

        if (!dryRun) {
            writeState(stateFile, target);
        }

        return {baseCommit: state?.baseCommit || null, toCommit: target, actions: [], conflicts: []};
    }

    const requestedBase = options.from || (state ? state.baseCommit : null);

    if (!requestedBase) {
        throw new Error("No upstream baseline in " + STATE_FILENAME + "; pass --from <commit> once");
    }

    const baseCommit = resolveCommit(upstream, requestedBase);

    if (!baseCommit) {
        throw new Error("Synced baseline " + requestedBase + " is missing from " + upstream);
    }

    const toCommit = resolveCommit(upstream, toRef);

    if (!toCommit) {
        throw new Error("Cannot resolve upstream commit " + toRef);
    }

    if (baseCommit === toCommit) {
        return {baseCommit, toCommit, actions: [], conflicts: []};
    }

    if (!dryRun) {
        requireCleanWorktree(root);
    }

    const changes = listChanges(upstream, baseCommit, toCommit);
    const plan = planChanges(root, upstream, baseCommit, toCommit, changes);

    if (!dryRun) {
        applyActions(plan.actions);
    }

    if (!dryRun && plan.conflicts.length === 0) {
        writeState(stateFile, toCommit);
    }

    return {baseCommit, toCommit, actions: plan.actions, conflicts: plan.conflicts};
}

function checkUpstream(upstream) {
    if (!fs.existsSync(upstream)) {
        throw new Error("CivSwitchFS checkout not found at " + upstream +
            "; pass --upstream <path>");
    }

    const result = runGit(upstream, ["rev-parse", "--git-dir"], {allowFailure: true});

    if (result.status !== 0) {
        throw new Error("Not a git checkout: " + upstream);
    }
}

function runGit(cwd, args, options = {}) {
    const result = spawnSync("git", ["-C", cwd, ...args], {
        encoding: null,
        maxBuffer: MAX_GIT_OUTPUT
    });

    if (result.error) {
        throw result.error;
    }

    if (result.status !== 0 && !options.allowFailure) {
        const stderr = result.stderr ? result.stderr.toString("utf8").trim() : "";

        throw new Error("git " + args[0] + " failed" + (stderr ? ": " + stderr : ""));
    }

    return result;
}

function resolveCommit(upstream, ref) {
    const result = runGit(upstream, ["rev-parse", "--verify", `${ref}^{commit}`], {allowFailure: true});

    if (result.status !== 0) {
        return null;
    }

    return result.stdout.toString("utf8").trim();
}

function readState(file) {
    try {
        const data = JSON.parse(fs.readFileSync(file, "utf8"));

        if (data && typeof data.baseCommit === "string") {
            return data;
        }
    } catch (error) {
        if (error?.code !== "ENOENT") {
            throw new Error("Invalid " + STATE_FILENAME + ": " + String(error?.message || error));
        }
    }

    return null;
}

function writeState(file, commit) {
    const state = {
        repo: "CivSwitchFS",
        baseCommit: commit,
        syncedAt: new Date().toISOString().slice(0, 10)
    };

    fs.writeFileSync(file, JSON.stringify(state, null, 2) + "\n");
}

function requireCleanWorktree(root) {
    const result = runGit(root, ["status", "--porcelain"]);
    const status = result.stdout.toString("utf8").trim();

    if (status) {
        throw new Error("Working tree has uncommitted changes; commit or stash them before syncing");
    }
}

function listChanges(upstream, baseCommit, toCommit) {
    const result = runGit(upstream, ["diff", "--name-status", "--no-renames", "-z", baseCommit, toCommit]);
    const tokens = result.stdout.toString("utf8").split("\0");
    const changes = [];

    for (let index = 0; index + 1 < tokens.length; index += 2) {
        const status = tokens[index];
        const file = tokens[index + 1];

        if (!status || !file) {
            continue;
        }

        changes.push({status: status[0], file});
    }

    return changes;
}

function destinationPath(root, file) {
    const normalized = path.posix.normalize(file);

    if (normalized === ".." || normalized.startsWith("../") || path.posix.isAbsolute(normalized)) {
        throw new Error("Unsafe upstream path: " + file);
    }

    return path.join(root, ...normalized.split("/"));
}

function showFile(upstream, commit, file) {
    const result = runGit(upstream, ["show", `${commit}:${file}`], {allowFailure: true});

    if (result.status !== 0) {
        return null;
    }

    return result.stdout;
}

function planChanges(root, upstream, baseCommit, toCommit, changes) {
    const actions = [];
    const conflicts = [];

    for (const change of changes) {
        const target = destinationPath(root, change.file);

        if (change.status === "A") {
            planAdded(upstream, toCommit, change.file, target, actions, conflicts);
        } else if (change.status === "D") {
            planDeleted(upstream, baseCommit, change.file, target, actions, conflicts);
        } else {
            planModified(upstream, baseCommit, toCommit, change.file, target, actions, conflicts);
        }
    }

    return {actions, conflicts};
}

function planAdded(upstream, toCommit, file, target, actions, conflicts) {
    const next = showFile(upstream, toCommit, file);

    if (!next) {
        conflicts.push({file, reason: "upstream copy is unreadable"});
        return;
    }

    if (!fs.existsSync(target)) {
        actions.push({kind: "write", file, target, content: next});
        return;
    }

    const current = fs.readFileSync(target);

    if (current.equals(next)) {
        actions.push({kind: "unchanged", file, target});
        return;
    }

    conflicts.push({file, reason: "added upstream but the fork already has a different file"});
}

function planDeleted(upstream, baseCommit, file, target, actions, conflicts) {
    if (!fs.existsSync(target)) {
        actions.push({kind: "unchanged", file, target});
        return;
    }

    const base = showFile(upstream, baseCommit, file);
    const current = fs.readFileSync(target);

    if (base && current.equals(base)) {
        actions.push({kind: "delete", file, target});
        return;
    }

    conflicts.push({file, reason: "deleted upstream but modified in the fork"});
}

function planModified(upstream, baseCommit, toCommit, file, target, actions, conflicts) {
    const base = showFile(upstream, baseCommit, file);
    const next = showFile(upstream, toCommit, file);

    if (!base || !next) {
        conflicts.push({file, reason: "upstream version is unreadable"});
        return;
    }

    if (!fs.existsSync(target)) {
        conflicts.push({file, reason: "missing in the fork"});
        return;
    }

    const current = fs.readFileSync(target);

    if (current.equals(next)) {
        actions.push({kind: "unchanged", file, target});
        return;
    }

    if (current.equals(base)) {
        actions.push({kind: "write", file, target, content: next});
        return;
    }

    const merged = mergeFile(file, current, base, next);

    if (merged.conflict) {
        conflicts.push({file, reason: merged.conflict});

        if (merged.content) {
            actions.push({kind: "write-conflict", file, target, content: merged.content});
        } else {
            actions.push({kind: "conflict", file, target});
        }

        return;
    }

    actions.push({kind: "write", file, target, content: merged.content});
}

function mergeFile(file, current, base, next) {
    if (hasNulByte(current) || hasNulByte(base) || hasNulByte(next)) {
        return {conflict: "binary file", content: null};
    }

    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "civswitchfs-sync-"));

    try {
        const oursPath = path.join(tempDir, "ours");
        const basePath = path.join(tempDir, "base");
        const theirsPath = path.join(tempDir, "theirs");
        fs.writeFileSync(oursPath, current);
        fs.writeFileSync(basePath, base);
        fs.writeFileSync(theirsPath, next);

        const result = spawnSync("git", [
            "merge-file", "-p", "--diff3",
            "-L", "fork", "-L", "base", "-L", "upstream",
            oursPath, basePath, theirsPath
        ], {encoding: null, maxBuffer: MAX_GIT_OUTPUT});

        if (result.error) {
            throw result.error;
        }

        if (result.status === 0) {
            return {conflict: null, content: result.stdout};
        }

        if (result.status > 0 && result.status < 128) {
            return {conflict: "merge conflict", content: result.stdout};
        }

        const stderr = result.stderr ? result.stderr.toString("utf8").trim() : "";

        throw new Error("Could not merge " + file + (stderr ? ": " + stderr : ""));
    } finally {
        fs.rmSync(tempDir, {recursive: true, force: true});
    }
}

function hasNulByte(buffer) {
    return buffer.includes(0);
}

function applyActions(actions) {
    for (const action of actions) {
        if (action.kind === "write" || action.kind === "write-conflict") {
            fs.mkdirSync(path.dirname(action.target), {recursive: true});
            fs.writeFileSync(action.target, action.content);
        } else if (action.kind === "delete" && fs.existsSync(action.target)) {
            fs.rmSync(action.target);
        }
    }
}

function parseArgs(args) {
    const options = {
        upstream: DEFAULT_UPSTREAM,
        to: "HEAD",
        from: null,
        dryRun: false,
        markSynced: false,
        help: false
    };

    for (let index = 0; index < args.length; index++) {
        const arg = args[index];

        if (arg === "--upstream") {
            const value = args[++index];

            if (!value) {
                throw new Error("Missing value for --upstream");
            }

            options.upstream = path.resolve(value);
            continue;
        }

        if (arg === "--to") {
            const value = args[++index];

            if (!value) {
                throw new Error("Missing value for --to");
            }

            options.to = value;
            continue;
        }

        if (arg === "--from") {
            const value = args[++index];

            if (!value) {
                throw new Error("Missing value for --from");
            }

            options.from = value;
            continue;
        }

        if (arg === "--dry-run") {
            options.dryRun = true;
            continue;
        }

        if (arg === "--mark-synced") {
            options.markSynced = true;
            continue;
        }

        if (arg === "--help" || arg === "-h") {
            options.help = true;
            continue;
        }

        throw new Error("Unknown option: " + arg);
    }

    return options;
}

function helpText() {
    return [
        "Usage: node tools/sync-civswitchfs.mjs [options]",
        "",
        "Options:",
        "  --upstream <path>  CivSwitchFS checkout (default: ../CivSwitchFS)",
        "  --to <ref>         Upstream commit or ref to sync (default: HEAD)",
        "  --from <commit>    Override the baseline stored in " + STATE_FILENAME,
        "  --dry-run          Report the plan without writing files",
        "  --mark-synced      Record the resolved upstream HEAD after a conflict",
        "  --help             Show this help"
    ].join("\n");
}

function printResult(result, dryRun) {
    if (result.baseCommit === result.toCommit && result.actions.length === 0) {
        console.log("Already in sync at " + result.toCommit + ".");
        return;
    }

    const verb = dryRun ? "Would" : "Applied";
    const written = result.actions.filter(action => action.kind === "write" || action.kind === "write-conflict");
    const deleted = result.actions.filter(action => action.kind === "delete");

    console.log("CivSwitchFS " + result.baseCommit.slice(0, 12) + " -> " +
        result.toCommit.slice(0, 12) + " (" + written.length + " write, " +
        deleted.length + " delete, " + result.conflicts.length + " conflict).");

    for (const action of result.actions) {
        if (action.kind === "write-conflict") {
            console.log("CONFLICT " + action.file + " (conflict markers written)");
        } else if (action.kind === "write") {
            console.log(verb + " " + action.file);
        } else if (action.kind === "delete") {
            console.log(verb + " delete " + action.file);
        }
    }

    for (const conflict of result.conflicts) {
        console.log("CONFLICT " + conflict.file + ": " + conflict.reason);
    }

    if (result.conflicts.length) {
        console.log("Resolve the conflicts, then run: npm run sync:civswitchfs -- --mark-synced");
        return;
    }

    if (dryRun) {
        console.log("Dry run only; no files were written.");
        return;
    }

    console.log("Synced to " + result.toCommit + "; run npm run check before committing.");
}

function main() {
    try {
        const options = parseArgs(process.argv.slice(2));

        if (options.help) {
            console.log(helpText());
            return;
        }

        if (options.markSynced && options.dryRun) {
            throw new Error("Choose either --mark-synced or --dry-run");
        }

        const result = syncUpstream({
            upstream: options.upstream,
            to: options.to,
            from: options.from,
            dryRun: options.dryRun,
            markSynced: options.markSynced
        });

        if (options.markSynced) {
            if (!options.dryRun) {
                console.log("Recorded " + result.toCommit + " as synced.");
            }

            return;
        }

        printResult(result, options.dryRun);

        if (result.conflicts.length) {
            process.exitCode = 1;
        }
    } catch (error) {
        console.error("Sync failed: " + String(error?.message || error));
        process.exitCode = 1;
    }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    main();
}
