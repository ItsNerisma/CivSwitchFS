let verboseLogging = false;

/*
 * How often a log line is allowed to yield to the game's frame loop.
 *
 * `globalThis.log` returns a promise that settles on the next display frame, and every call site
 * awaits it, so returning it on every line would make every line a frame. The line still lands in
 * the DOM when it is written; only the yield is paced, every 250 ms, keeping the game's frame
 * loop alive during a run.
 */
const LOG_FRAME_YIELD_MS = 250;

let lastLogYieldAt = 0;

export function setVerboseLogging(enabled) {
    const previous = verboseLogging;
    verboseLogging = enabled === true;
    return previous;
}

export function isVerboseLogging() {
    return verboseLogging;
}

/**
 * Write one log line and yield to the game's frame loop at a bounded rate.
 *
 * The promise the loader returns is settled on the next display frame. Callers await it, so
 * returning it on every line would make every line a frame; returning a resolved promise on all
 * but every `LOG_FRAME_YIELD_MS` keeps both the ordering of the writes and a live game loop.
 *
 * @param {string} message Line to write.
 * @returns {Promise<void>} Resolves at once, or with the frame once the pacing allows one.
 */
export function log(message) {
    return writeLogLine(message);
}

/**
 * Write a phase boundary line through the same paced path as any other line.
 *
 * A milestone used to await a display frame of its own, which forced one frame at every phase
 * boundary on top of the paced yields. The line still lands in the log and the DOM in order;
 * only the yield is bounded, at most once per `LOG_FRAME_YIELD_MS`, like every other line.
 *
 * @param {string} message Line to write.
 * @returns {Promise<void>} Resolves at once, or with the frame once the pacing allows one.
 */
export async function logMilestone(message) {
    await writeLogLine(message);
}

function writeLogLine(message) {
    const pending = globalThis.log(message);

    if (!pending || typeof pending.then !== "function") {
        return Promise.resolve();
    }

    if (typeof pending.catch === "function") {
        pending.catch(() => {});
    }

    const now = Date.now();

    if (now - lastLogYieldAt < LOG_FRAME_YIELD_MS) {
        return Promise.resolve();
    }

    lastLogYieldAt = now;
    return Promise.resolve(pending).catch(() => {});
}

export async function verboseLog(message) {
    if (!verboseLogging || !message) {
        return;
    }

    await log(message);
}
