/*
 * Host-side test for tools/sync-civswitchfs.mjs: plain files copy, fork deltas
 * merge three-way, deleted files disappear, and conflicts stay unresolved
 * until --mark-synced records the new baseline.
 */

import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {syncUpstream} from "./sync-civswitchfs.mjs";

function git(cwd, args) {
    const result = spawnSync("git", ["-C", cwd, ...args], {encoding: "utf8"});

    assert.equal(result.status, 0, "git " + args.join(" ") + " failed: " + result.stderr);
    return result.stdout.trim();
}

function initRepo(dir) {
    fs.mkdirSync(dir, {recursive: true});
    git(dir, ["init", "-q"]);
    git(dir, ["config", "user.name", "Sync Test"]);
    git(dir, ["config", "user.email", "sync-test@example.invalid"]);
}

function commitAll(dir, message) {
    git(dir, ["add", "-A"]);
    git(dir, ["commit", "-q", "-m", message]);
    return git(dir, ["rev-parse", "HEAD"]);
}

function readState(dir) {
    return JSON.parse(fs.readFileSync(path.join(dir, ".civswitchfs-sync.json"), "utf8"));
}

const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "civswitch-sync-test-"));

try {
    const upstreamDir = path.join(tempRoot, "upstream");
    const forkDir = path.join(tempRoot, "fork");
    initRepo(upstreamDir);

    fs.writeFileSync(path.join(upstreamDir, "shared.txt"), "one\n");
    fs.writeFileSync(path.join(upstreamDir, "delta.txt"), "a\nb\nc\n");
    fs.writeFileSync(path.join(upstreamDir, "removed.txt"), "bye\n");
    const base = commitAll(upstreamDir, "base");

    initRepo(forkDir);
    fs.writeFileSync(path.join(forkDir, "shared.txt"), "one\n");
    fs.writeFileSync(path.join(forkDir, "delta.txt"), "A\nb\nc\n");
    fs.writeFileSync(path.join(forkDir, "removed.txt"), "bye\n");
    fs.writeFileSync(path.join(forkDir, ".civswitchfs-sync.json"),
                     JSON.stringify({repo: "CivSwitchFS", baseCommit: base, syncedAt: "2026-12-26"}) + "\n");
    commitAll(forkDir, "fork base");

    fs.writeFileSync(path.join(upstreamDir, "shared.txt"), "two\n");
    fs.writeFileSync(path.join(upstreamDir, "delta.txt"), "a\nb\nC\n");
    fs.rmSync(path.join(upstreamDir, "removed.txt"));
    fs.writeFileSync(path.join(upstreamDir, "added.txt"), "new\n");
    const firstSync = commitAll(upstreamDir, "upstream change");

    const result = syncUpstream({root: forkDir, upstream: upstreamDir});

    assert.equal(result.conflicts.length, 0, "clean upstream edits and fork deltas merge");
    assert.equal(result.toCommit, firstSync);
    assert.equal(fs.readFileSync(path.join(forkDir, "shared.txt"), "utf8"), "two\n");
    assert.equal(fs.readFileSync(path.join(forkDir, "delta.txt"), "utf8"), "A\nb\nC\n");
    assert.equal(fs.existsSync(path.join(forkDir, "removed.txt")), false);
    assert.equal(fs.readFileSync(path.join(forkDir, "added.txt"), "utf8"), "new\n");
    assert.equal(readState(forkDir).baseCommit, firstSync);
    commitAll(forkDir, "first sync");

    fs.writeFileSync(path.join(upstreamDir, "delta.txt"), "U\nb\nC\n");
    const conflictSync = commitAll(upstreamDir, "upstream conflict");

    const conflict = syncUpstream({root: forkDir, upstream: upstreamDir});

    assert.equal(conflict.conflicts.length, 1, "overlapping edit on a fork delta is reported");
    assert.equal(conflict.conflicts[0].file, "delta.txt");
    assert.equal(readState(forkDir).baseCommit, firstSync, "conflict leaves the baseline untouched");
    assert.match(fs.readFileSync(path.join(forkDir, "delta.txt"), "utf8"), /<<<<<<< fork/);

    syncUpstream({root: forkDir, upstream: upstreamDir, markSynced: true});
    assert.equal(readState(forkDir).baseCommit, conflictSync, "--mark-synced records the new baseline");
} finally {
    fs.rmSync(tempRoot, {recursive: true, force: true});
}

console.log("CivSwitchFS sync tests passed.");
