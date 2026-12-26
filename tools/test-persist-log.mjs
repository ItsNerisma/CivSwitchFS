/*
 * Host-side test for the persistent loader's log: immediate append, one display frame per line.
 *
 * persist/core.js chained every line on a shared promise tail with a requestAnimationFrame per
 * line, so the promise returned by the Nth line settled N frames later. A paced await in a
 * persist run then paid the whole queue after a log burst (about 9 s after the FS-GEO dump in
 * logs/20261226-153100-438Z-persist.log). This pins the send-loader contract the payload
 * expects: the line is in the DOM when log() returns, and its promise waits a single frame.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import * as acorn from "acorn";
import {ROOT} from "./bundle.mjs";

const source = fs.readFileSync(path.join(ROOT, "persist", "core.js"), "utf8");
const tree = acorn.parse(source, {ecmaVersion: "latest", sourceType: "script"});
let lazyLogNode = null;

function walk(node) {
    if (!node || typeof node !== "object") {
        return;
    }

    if (node.type === "FunctionExpression" && node.id?.name === "lazyLog") {
        lazyLogNode = node;
    }

    for (const key of Object.keys(node)) {
        const child = node[key];

        if (Array.isArray(child)) {
            child.forEach(walk);
        } else if (child && typeof child === "object" && child.type) {
            walk(child);
        }
    }
}

walk(tree);
assert.ok(lazyLogNode, "lazyLog function found in persist/core.js");

function createElement(tag) {
    return {
        tag,
        style: {},
        attributes: {},
        children: [],
        parentNode: null,
        textContent: "",
        scrollTop: 0,
        setAttribute(name, value) {
            this.attributes[name] = value;
        },
        appendChild(child) {
            child.parentNode = this;
            this.children.push(child);
            return child;
        },
        removeChild(child) {
            const index = this.children.indexOf(child);

            if (index >= 0) {
                this.children.splice(index, 1);
            }

            child.parentNode = null;
            return child;
        }
    };
}

const originalWindow = globalThis.window;
const originalDocument = globalThis.document;
const originalRequestFrame = globalThis.requestAnimationFrame;
const frames = [];

try {
    const body = createElement("body");
    globalThis.document = {
        documentElement: {clientWidth: 1280},
        body,
        createElement
    };
    globalThis.window = {innerWidth: 1280};
    globalThis.requestAnimationFrame = callback => {
        frames.push(callback);
        return frames.length;
    };

    const lazyLog = new Function("return (" + source.slice(lazyLogNode.start, lazyLogNode.end) + ");")();
    const flushMicrotasks = () => new Promise(resolve => setTimeout(resolve, 0));
    const flushFrame = async () => {
        const callbacks = frames.splice(0);

        for (const callback of callbacks) {
            callback();
        }

        await flushMicrotasks();
    };

    /* First call installs the overlay, appends the line at once, and waits one frame. */
    let firstResolved = false;
    const first = lazyLog("first line").then(() => {
        firstResolved = true;
    });
    const overlay = body.children[0];

    assert.ok(overlay, "the overlay is installed on the first call");
    assert.equal(overlay.children.length, 1, "the first line is appended before any frame");
    assert.equal(typeof window.log.clear, "function", "the installed log keeps clear()");
    assert.equal(frames.length, 1, "one frame request per log call");

    await flushMicrotasks();
    assert.equal(firstResolved, false, "the promise waits for the display frame");

    /*
     * A second line logged before that frame is appended immediately too, and must settle on
     * that same first frame, not on a frame of its own behind a queue.
     */
    let secondResolved = false;
    const second = window.log("second line").then(() => {
        secondResolved = true;
    });

    assert.equal(overlay.children.length, 2, "the second line appends before the frame");
    assert.equal(frames.length, 2, "one frame request per line, no shared chain");

    await flushFrame();
    assert.equal(firstResolved, true, "the first line painted on the first frame");
    assert.equal(secondResolved, true, "the second line settles on the same first frame");

    await first;
    await second;

    /* A multi-line message appends every row at once and still waits a single frame. */
    const multi = window.log("row a\nrow b");

    assert.equal(overlay.children.length, 4, "both rows of a multi-line message are in the DOM");
    assert.equal(frames.length, 1, "a multi-line message asks for one frame");
    await flushFrame();
    await multi;

    /* clear() clears in place and waits a single frame. */
    let clearedResolved = false;
    const cleared = window.log.clear().then(() => {
        clearedResolved = true;
    });

    assert.equal(overlay.textContent, "", "clear empties the overlay at once");
    assert.equal(overlay.scrollTop, 0, "clear resets the scroll position");
    assert.equal(frames.length, 1, "clear asks for one frame");

    await flushMicrotasks();
    assert.equal(clearedResolved, false, "clear still waits for paint");
    await flushFrame();
    assert.equal(clearedResolved, true, "clear settles on the next frame");
    await cleared;
} finally {
    globalThis.window = originalWindow;
    globalThis.document = originalDocument;
    globalThis.requestAnimationFrame = originalRequestFrame;
}
