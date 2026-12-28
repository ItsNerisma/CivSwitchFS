# How the exploit works

From path normalization bug to PID 1, one wave at a time. All values are for firmware 23.0.1, Civ VII 1.0.0, and the production shot (10 workers).

---

### What the exploit achieves

The exploit rewrites one entry in `fsp-srv`'s content-storage cache so a read at offset `0x1400000` returns the 16 bytes held at offset `0` followed by the next 512 KiB of `fsp-srv` heap memory. Through that window it finds the root filesystem object, the NCA and the save backend, promotes their stored PIDs to `1`, and exposes the elevated session for follow-up payloads.

```
  rewrite cache ──► aliased read ──► find FS objects ──► write PID = 1
  entry                returns heap   (root, NCA, save)   verify User access
                       memory                             expose fspSrv
```

---

### Overview

The payload runs six phases. Each depends on the previous one.

```
  ┌───────────────┐  ┌─────────────────┐  ┌──────────────────┐
  │  0. REGIME    │  │  1. PREPARE     │  │  2. CACHE ALIAS  │
  │               │  │                 │  │                  │
  │  read the     │  │  freeze, open   │  │  7 copy waves    │
  │  buffer level ├─►│  sessions, pin, ├─►│  install the     │
  │  drain to the │  │  anchor,        │  │  18-byte header  │
  │  shot band    │  │  candidate,     │  │  (still frozen)  │
  │               │  │  held page      │  │                  │
  └───────────────┘  └─────────────────┘  └────────┬─────────┘
                                                   │
                                     neighbor openings, then thaw
                                                   │
  ┌───────────────┐  ┌─────────────────┐  ┌────────▼─────────┐
  │  5. PROMOTE   │  │  4. ENDPOINT    │  │  3. DISCOVERY    │
  │               │  │                 │  │                  │
  │  write PID 1  │  │  retained       │  │  read 512 KiB,   │
  │  in all three │◄─┤  read/write to  │◄─┤  release cache   │
  │  verify User  │  │  any heap addr  │  │  entries, find   │
  │  expose fspSrv│  │                 │  │  root, NCA, save │
  └───────────────┘  └─────────────────┘  └──────────────────┘
```

1. **Regime**: read the buffer-manager level (heap counter 3). A fresh boot sits at or below the target and the gate is a logged no-op; a level above the target is drained before any attempt exists.
2. **Prepare**: freeze the game's threads, open sessions, create the scratch tree, install the resident VM, qualify the pin in a wave, open the anchor, the absorber and the candidate storages, then hold one class-2 page.
3. **Cache alias**: run the copy steps for the 18-byte header, one zero byte per step and up to 3 waves per step. The copy waves run on the resident VM while the game stays frozen.
4. **Discovery**: open the release neighbours, thaw the game, then read 512 KiB through the alias. Release cache entries one at a time and diff the view to find pointer candidates. Walk the heap to locate the root filesystem object and its NCA and save backends.
5. **Endpoint**: build a retained read/write path through two cache entries. One entry holds the descriptor (the pointer), the other carries the data. Retarget the pointer to reach any address in `fsp-srv` memory.
6. **Promote**: write PID `1` into all three objects, verify every byte, test with `OpenContentStorageFileSystem(User)`, list `/`, then expose the session as `globalThis.fspSrv` and the retained memory endpoint as `globalThis.fsMemory`.

---

### The regime gate

One number decides whether the calibrated aim can work: the buffer-manager level, heap counter 3. Winning runs started with that counter between `0x4000` and `0x4c000`, and no state at `0x58000` or above has ever hit. The target is `0x40000`. On the five validation runs, the gate read `0x14000` on a fresh console: below the target, zero cycles. The same counter, read at alias entry (`before-alias`), was between `0x8000` and `0x18000` on those five runs (typically `0x10000`).

The first phase of every run reads the level and pulls it down when it sits above the target, before any attempt exists. The mechanics live in [src/core/steps/regime.mjs](src/core/steps/regime.mjs) and the bounds in [src/core/config.mjs](src/core/config.mjs).

```
  cleanup any parked /NS2_REGIME from a crashed run
  read counter 3
      │
      ├─ level ≤ 0x40000 ──► attempts run unaided (a fresh boot)
      │
      └─ above the target
           cache-mount pass: ≤ 8 cycles of one 1 MiB file, deleted at the end
           write-park battery: ≤ 8 cycles of one 7 MiB file, kept on the save
           reached the band, or cap exhausted: the attempts run anyway
```

- **Purge first.** A run that died before its teardown leaves its drain files parked on the save. The gate deletes `/NS2_REGIME` and commits before reading the level, so the leftovers do not pile up. A retry pass never purges: the files an earlier pass parked still hold their pages down.
- **Cache-mount pass.** The game's writable `cache` mount is the first drain stage. Each cycle creates one 1 MiB file, writes it dirty and commits. The first transaction parks about 56 to 60 pages in region A, and the pages stay held after the pass deletes its tree. Two cycles without a level drop end the pass, and so does the first refusal. The pass touches no save space and keeps an 8 MiB free-space guard. Never raise the transaction above 1 MiB: larger writes or commits can refuse and poison the mount until reboot.
- **Write-park battery.** Each cycle creates one 7 MiB file, writes it dirty and commits. Nothing is deleted during the run: a delete returns the blocks just in time to serve the next cycle's create, and the drain stalls after one cycle. Left in place, each file parks its pages for good. The battery closes the window when the cache pass plateaus or yields nothing, stops at 8 cycles and keeps a 16 MiB free-space guard, because the attempts need 12 MiB for their temporary save data.
- **Bounds.** The cache pass stops at 8 cycles; the save battery stops at 8 cycles; a cap that never reaches the band still lets the attempts run, because a grown pool can hit above it. The verdict goes to the log, not a refusal.
- **Teardown.** After the attempts, once the window no longer matters, the run deletes the parked save files and commits the deletion. The cache tree was already deleted by its pass; the pages it parked stay held.
- **Retry drain.** A fresh boot usually starts in band, so the gate plays no phase and reports the drain card unplayed. After an attempt whose readback did not confirm the alias (`original`, `unavailable`, or no readback at all), the attempt loop replays the same pass before the retry: cache pass and write-park battery under the same caps and guards, no purge, and its own file names (`p1-drain0`, `p1-drain1`, …) so a create never lands on a file an earlier pass left parked. One pass per run. The blind and address retries stay out: their readback reads `aliased`, and those either hit on the replay or start beyond what the battery can close.

On a fresh boot the gate logs `The heap window already sits in the shot band; the attempts run unaided.` and the copy starts without a drain cycle.

---

### The freeze

From just before the workers are allocated to the end of the neighbour openings, the payload suspends the game's threads. The game allocates and frees all the time, and the aim was calibrated on one heap arrangement. Freezing holds that arrangement still while the pin, the anchor, the candidate, the held page and the copy waves are at work.

```
  arrival ──► attempt setup, baseline ──► freeze ──► workers, pin, candidate, copy ──► neighbor openings ──► thaw ──► discovery
```

The freeze walks the kernel thread list and pauses every game thread with `svcSetThreadActivity`. The kernel refuses to pause the calling thread, and one refractory background worker answers the same `ResultBusy`: both stay runnable. The busy handles are remembered for the run, so later freezes skip them instead of asking again. The log line reads `FREEZE: 14 of 16 game threads paused, 1 busy · thaw after the neighbor openings.` The mechanics live in [src/core/threads.js](src/core/threads.js).

The thaw waits for the neighbour openings because the game must not get the time to take back the blocks the copy freed while the release storages are prepared. Discovery, address qualification and promotion then run on the live game, the way the known promotions did. Every exit path thaws before it ends, and the attempt cleanup thaws as a fallback. The held class-2 page is released after the promotion, or by the attempt cleanup.

Two failures are known. Once, applied during a post-drain allocation storm, the freeze hung the console: a send waited on a lock held by a paused thread. And a payload that dies inside the frozen window leaves the threads suspended: the game stops responding, so close it from the HOME menu or hard reboot. [BRICK_RISKS.md](BRICK_RISKS.md) covers the exit.

---

### The target: the descriptor array

When `fsp-srv` opens a content storage (`OpenContentStorage`, cmd 200), it allocates four cache arrays on its heap, one per storage layer. The exploit targets the first layer's array: `0x5A0` bytes holding ten entries of `0x90`. Each entry maps a file offset to a memory block, and a read offset picks its entry by `(offset >> 14) % 10`.

```
  descriptor array (0x5A0 bytes, 10 entries)
  ┌──────────┬──────────┬──────────┬─────── ───┬──────────┐
  │ entry 0  │ entry 1  │ entry 2  │    ...    │ entry 9  │
  │          │          │          │           │          │
  │ offset → │ offset → │ offset → │           │ offset → │
  │ block    │ block    │ block    │           │ block    │
  └──────────┴──────────┴──────────┴─────── ───┴──────────┘
```

The exploit rewrites one entry so it says "at offset `0x1400000`, I have the block from offset `0`." A subsequent `IStorage::Read` at `0x1400000` hits this entry and returns the wrong block, followed by the heap memory that sits behind it in the same read.

Normal IPC commands cannot reach the descriptor array. It is internal to `fsp-srv`. The only way to write to it is through the heap.

---

### The write mechanism: path buffer overflow

The FS path normalizer has a bug triggered by the `/..\` prefix on a multi-buffer path. The normalizer allocates a heap buffer and copies the normalized path into it, but the copy overshoots the buffer's allocation. The excess bytes land in adjacent heap memory.

```
  Path bytes (two 0x800 pieces, 0x1000 in total)

  ┌─────────────────────────────────────────────────────────────────┐
  │                                                                 │
  │  0x0000  /..\             triggers the normalization bug        │
  │  0x0004  BBBBBBBBBBB...   filler (0x42)                         │
  │    ...   BBBBBBBBBBB...   covers the aim, the buffer-to-array   │
  │                         distance                                │
  │  aim     ██ alias hdr ██  18 bytes that rewrite the cache entry │
  │  aim+18  NUL               ends the copy here                   │
  │    ...   BBB...            padding, never copied                │
  │                                                                 │
  └─────────────────────────────────────────────────────────────────┘
                   ▲
                   │
        only these 18 bytes matter
```

The first 4 bytes (`/..\`) trigger the bug. The filler covers the aim, the distance from the copy buffer to the descriptor array. The 18 bytes at that distance are the alias header that rewrites the cache entry, and the NUL right behind them ends the copy, so the padding behind it never reaches the heap. The path is padded to whole `0x800` pieces so every wave sends the same two messages. At the production aim (`0x670`) the header and its NUL both fit inside the trigger's own `0x800` piece, and the second piece is never copied.

---

### The heap model

`fsp-srv` allocates from one page heap: `0x1000`-byte pages, split into per-size-class slabs. Three classes matter here.

- **Class 42**: chunks of `0x330`, five per slab page. The path normalizer's copy buffer (a `0x301` scratch) comes from this class, and so do the guards' rename buffers.
- **Class 51**: chunks of `0x600`. The descriptor array (`0x5A0`) comes from this class.
- **Reservation objects**: `0xD0` each, 59 of them per group (`59 × 0xD0 = 0x2FF0`), a slab of about three pages.

The page heap hands out a free run from its bottom. The exploit manufactures the run below the descriptor array instead of hoping for one. Before the candidate storage opens, the payload holds one anchor reservation group; the candidate's class-51 array lands above the group's slab, and closing the group right after the open returns a three-page block directly below the array. Before the first copy group, the payload charges one class-2 page (`CLASS_PAGE_BURST_PAGES = 1`) from the bottom of that run, which leaves the two-page run the aim assumes. During a wave the four guards carve their class-42 chunks from the run first, and the trigger's copy buffer takes the next free chunk.

```
  the two-page run below the descriptor array

  ┌──────────────────────────┐   high addresses
  │  descriptor array        │   class 51
  ├──────────────────────────┤
  │                          │
  │   aim bytes still free   │   ← the header must cross this
  │                          │
  ├──────────────────────────┤
  │  copy buffer (class 42)  │   one 0x330 chunk in the run
  ├──────────────────────────┤
  │  guards' 0x330 chunks    │   8 chunks: one 5-chunk slab page
  │        ...               │   and 3 chunks of the next page
  └──────────────────────────┘   low addresses
```

The aim is arithmetic, not a guess:

```
  aim = (runPages - carvedPages) * 0x1000 - chunkIndex * 0x330
```

The production dose is four guards, eight `0x330` chunks. Five chunks fill one class-42 slab page and three chunks come out of the next page, so for the two-page run the formula gives `(2 - 1) * 0x1000 - 3 * 0x330 = 0x670`. That is the only aim production fires (`MARKER_OFFSET` in [src/core/config.mjs](src/core/config.mjs)). There is no sweep: every attempt fires the same shot, and the readback classifies what happened.

---

### The pin

The pin is an `OpenContentStorage` (cmd 200) whose handle is kept open across all waves. It serves three roles:

1. **Order**: the pin is opened **before** the candidate storage, so the candidate's cache array lands above the pin's allocation.
2. **Anchor**: the pin's own pages stay allocated below the array for the whole run. Closing the pin would free them and move the heap the aim was derived from.
3. **Fingerprint**: one content-storage object costs 6,960 bytes (`0x1B30`) on this build. The counters (cmd 1009) read that cost, the run records the first reading and locks it once a later wave reproduces it exactly. A different reading means a different build, not a bad wave.

```
  Correct order                           Wrong order
  ─────────────────────────────           ─────────────────────────────
  1. open pin        → pages below        1. open candidate  → array low
  2. open candidate  → array above pin    2. open pin        → pages high

  heap: [pin][candidate array]            heap: [candidate array][pin]
  the run below the array exists          the aim has nothing to land in
```

The pin wave is the only wave still run by raw ROP workers. It launches three roles (commit, canary, release) and skips the trigger, guards and fragment. W9 sends the pin request on the root session, clears the counter floor and reads the counters, frees the reservation group, then W6's canary span brackets the pin span. W0's 3 MiB commit is what keeps the canary's `0x5A0` path buffer alive while W9 opens the pin; a shorter dirty write shrinks that span and lets a fast save filesystem return the canary before the pin ends, failing `pin-window`. The exact delay depends on the save backend, so a larger write does not make the window deterministic. Both waves start W6 at 300 µs: the pin mini-wave starts W9 100 µs after W6 (400 µs, `PIN_W9_START_DELAY_NS`) while the copy waves keep the 700 µs full-wave stagger (W9 at 1 ms). Moving both 700 µs earlier leaves the canary end anchored to the commit's end and moves the pin end earlier by the shift, widening the pin window, while the copy guards start 700 µs earlier against the unchanged bottleneck read and widen the copy margin. The wave qualifies the pin when the reply carries exactly one handle, the pin span sits inside the canary span, the cost matches 6,960 bytes, and the heap counters return within 192 bytes (`HEAP_JITTER_BYTES`). A qualified pin handle is saved for every later wave; the pin phase allows up to five waves (`MAX_PIN_WAVES`) and stops when the same counter vector repeats `PIN_FROZEN_WAVE_REPEATS` times in a row. Later copy waves reuse the handle: their W9 pin probe becomes a plain counter read.

---

### The anchor and the held page

The candidate phase runs after the pin is qualified, and it builds the geometry the copy waves will use.

- **Anchor group.** The host opens one reservation group (59 cmd-1200 objects) just before the absorber and the candidate storage, then closes it right after the candidate open. Its three-page slab sits below the array and returns to the class allocator as a three-page free block, which the held page and the guard dose then carve.
- **Absorber storage.** A fifth content storage opens inside the anchor window, after the anchor group and before the candidate, and reads 16 bytes at offset `0` so its bucket-0 descriptor holds a real block. The class-51 stock decides who owns chunk 0 of the slab carved above the anchor: with three stock chunks the three earlier opens (working storage, auxiliary, pin) use them and the absorber carves the slab, while with four the absorber takes the last stock chunk and the candidate carves it. The pin takes the slab when only two stock chunks are left. The open brackets the allocation counters: a dropped buffer-manager state (`c3`) says the open carved the slab, a flat state says it took a stock chunk. A carved absorber is closed again before the candidate open, so its chunk 0 returns to the slab and the candidate takes it; the readback then answers `aliased` directly, as before the absorber existed. A stock-chunk absorber stays open: the candidate carves chunk 0 and the oracle below still covers a landing in the pin or in the absorber's array. The open fills the fifth chunk of the class-55 slab and costs one class-51 chunk; a failed open or prime is logged and the attempt carries on without it.
- **Swap on an original readback.** When the candidate readback is `original`, the payload cross-reads `ALIAS_OFFSET` through the pin and the absorber. If one of them answers `aliased`, the header landed in that handle's array: the chain continues on it for discovery, address qualification, promotion and retirement, the untouched candidate is closed before the neighbour openings to give its session slot back, and the attempt line reads `alias=aliased swap=absorber` (or `swap=pin`).
- **Candidate storage and readback baselines.** The host opens the candidate storage (`OpenContentStorage`), reads 16 bytes at offset `0` and at `ALIAS_OFFSET` through the working storage handle (the control bytes and the alias control bytes), then reads 16 bytes at offset `0` through the candidate (the prime bytes). The control and alias bytes must differ, and the prime read must match the control bytes: that gives `primeHex`, the 16 bytes the alias must return from offset `0`. Two readback descriptors are primed (`ALIAS_READBACK_SLOTS = 2`): slot 0 keeps the offset-0 block that the alias needs, and slot 1 gets one 16-byte read so a copy that lands one descriptor off shows a moved baseline. A copy that crossed the array would otherwise read back as unchanged.
- **Held class-2 page.** Before the first copy group, the payload charges one class-2 page: 128 cmd-400 objects (`0x20` each, 128 chunks per slab) in a domain session of their own. The burst measures its own charge with `cmd 1009` and refuses a burst that did not charge a full page (`CLASS_PAGE_BYTES = 0x1000`). One owner close returns all 128 objects and the page in a single IPC. The page stays held through the copy waves and the neighbour openings, because the address-header copies rely on the same geometry, and is released after the promotion or by the attempt cleanup. The mechanics live in [src/core/helpers/class-page.mjs](src/core/helpers/class-page.mjs) and [src/core/steps/alias.mjs](src/core/steps/alias.mjs).

---

### The reservations: 59 objects per wave

The copy buffer has to land in the free run below the descriptor array, at the distance the aim says. Every wave prepares that run by releasing a reservation group.

```
  ① Before the wave: 59 reservations are alive

  ┌──────┬──────┬─ ─ ─ ─┬──────┐   ┌───────────────────┐
  │  r0  │  r1  │       │  r58 │   │  descriptor array │
  │ 0xD0 │ 0xD0 │       │ 0xD0 │   │  (kept alive)     │
  └──────┴──────┴─ ─ ─ ─┴──────┘   └───────────────────┘


  ② During the wave: W9 closes the group, one CloseObject

  ┌─────────────────────────────────────┐   ┌───────────────────┐
  │░░░░░░░░░░░░░ free run ░░░░░░░░░░░░░░│   │  descriptor array │
  │░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░│   │  stays put        │
  └─────────────────────────────────────┘   └───────────────────┘


  ③ The guards carve chunks, the trigger's buffer lands in the run

  ┌─────────────────────────────────────┐   ┌───────────────────┐
  │▓▓▓▓▓▓▓▓ guards + buffer ▓▓▓▓▓▓▓▓▓▓▓▓│   │  descriptor array │
  │         aim bytes still free        │ ← │██ header lands ██ │
  └─────────────────────────────────────┘   └───────────────────┘
```

A group is one fresh domain session holding 59 cmd-1200 objects, each costing `0xD0` on `fsp-srv`'s heap, wrapped into one owner object (`outer`). During the wave W9 sends one domain `CloseObject` (type 2) to that owner, which releases all 59 objects and leaves the free run below the array. The guards then carve their `0x330` chunks and the trigger's buffer takes the next free chunk at the aim's distance.

For copy waves the group is built by the resident copy-series program: clone the persistent factory session's root, `ConvertToDomain`, read the counters, create 59 cmd-1200 objects, read the counters again, wrap the session into its owner, then require the allocation delta to be exactly `59 × 0xD0 = 0x2FF0`. A failed build closes its member session and is retried up to 5 times with a 10 ms pause (`MAX_COPY_GROUP_ATTEMPTS`, `GROUP_RETRY_PAUSE_MS`), because the delta check reads a global counter across a 2 ms window and foreign allocations can fail it. A resident VM run that timed out is never retried: its worker may still be alive on the same VM instance, so the attempt stops unsafe instead. The pin wave and the anchor group use the host builder ([src/core/wave/reservation.js](src/core/wave/reservation.js)), which retries its own build up to 3 times.

The reservations exist only to shape the heap. They are separate IPC objects, created before the wave, and one worker frees them during it. The attempt's held class-2 page is the other main-thread lever: one page held under the array shrinks the three-page anchor run to the two-page run the aim needs.

---

### Why the path needs fragments

Each IPC message carries one path piece of `0x800` bytes, and the normalizer bug only fires on a path assembled from several messages: a path that fits in one message never reaches the copy at all. The payload is padded to whole pieces, so every wave sends the same two messages. At the production aim (`0x670`), two pieces carry it:

```
  ┌───────────┬────────┬─────────────────┬────────────────────────────────────┐
  │  Message  │ Worker │    Content      │  Covers path offset                │
  ├───────────┼────────┼─────────────────┼────────────────────────────────────┤
  │  cmd 7    │  W12   │  trigger head   │  0x0000 .. 0x07FF  (/..\ + header) │
  │  cmd 1002 │  W2    │  piece 1        │  0x0800 .. 0x0FFF  (never copied)  │
  └───────────┴────────┴─────────────────┴────────────────────────────────────┘
```

The trigger (W12) carries the first piece, which starts with `/..\` and holds the alias header at `0x670`. The fragment worker (W2) delivers the second piece (`cmd 1002`); the path needs more than one message for the bug to fire at all, and the normalizer stops at the NUL so W2's bytes are never copied.

```
  Path assembled in fsp-srv (production shot):

  piece 0 (trigger)                     piece 1 (W2)
  ┌────────────────────────────────────┬─────────────────────┐
  │/..\BBBBBBBBBBBBBBBBBBBBBBBBBBB██NUL│ BBBBBBBBBBBBBBBBBBB │
  │              0x800                 │       0x800         │
  └────────────────────────────────────┴─────────────────────┘
  0x0000                           0x670 ▲
                                       alias │
                                       header │
```

---

### The wave: one timed run of the arrangement

A wave is one run of the arrangement: fresh group, fresh race, fresh evidence. The pin wave fires once per pin attempt on raw ROP workers. The copy waves fire on the persistent VM worker pool ([src/core/helpers/wave-vm.mjs](src/core/helpers/wave-vm.mjs) and [src/core/helpers/worker-pool.mjs](src/core/helpers/worker-pool.mjs)), which executes the same call lists the raw worker frames would.

#### Dispatch order

`fsp-srv` serves several requests at once. Each request runs on a server thread, and the shared paths are serialised inside the service by the allocator lock, the slot table lock and the per-accessor mutexes. The exploit controls two things: the order in which the requests are received, and which of them are still pending when the trigger runs. The plans carry fixed start delays and gate waits:

```
  fsp-srv dispatch order during a copy wave
  ┌────────────────────────────────────────────────────────────────┐
  │                                                                │
  │  ┌─────────────────────────────────────────────────────────┐   │
  │  │  W0: commit (cmd 10)                                    │   │
  │  │  Commits the 3 MiB dirty file staged before the wave.   │   │
  │  │  Blocks the server while it runs; every other worker    │   │
  │  │  queues its request behind it.                          │   │
  │  └────────────────────────┬────────────────────────────────┘   │
  │                           ▼                                    │
  │  ┌─────────────────────────────────────────────────────────┐   │
  │  │  W1: bottleneck (IStorage::Read 64 KiB)   at +300 µs    │   │
  │  │  W2: path piece (cmd 1002)                at +350 µs    │   │
  │  │  W6: canary (GetEntryType, 1440-char path) at +300 µs   │   │
  │  │                                                         │   │
  │  │  Dispatched first. The reassembly buffer for the full   │   │
  │  │  path is allocated HERE, before the run exists.         │   │
  │  └────────────────────────┬────────────────────────────────┘   │
  │                           ▼                                    │
  │  ┌─────────────────────────────────────────────────────────┐   │
  │  │  W9: pin probe, counter reads, release  at +1000 µs     │   │
  │  │  CloseObject on the 59-reservation group.               │   │
  │  │  Creates the free run below the array.                  │   │
  │  └────────────────────────┬────────────────────────────────┘   │
  │                           ▼                                    │
  │  ┌─────────────────────────────────────────────────────────┐   │
  │  │  W7, W8, W10, W11: guards (RenameFile, two paths each)  │   │
  │  │  Wait for the group release, then sleep 100, 150, 200,  │   │
  │  │  250 µs. Hold two 0x330 chunks each: the dose that      │   │
  │  │  sets the aim.                                          │   │
  │  └────────────────────────┬────────────────────────────────┘   │
  │                           ▼                                    │
  │  ┌─────────────────────────────────────────────────────────┐   │
  │  │  W12: trigger (GetEntryType with /..\ path)             │   │
  │  │  Waits for the guard release, the last guard's signal,  │   │
  │  │  the canary and four guards' ready words, then W1's     │   │
  │  │  completion signal. Normalizer allocates the copy       │   │
  │  │  buffer in the run. Buffer overflows into the array.    │   │
  │  └─────────────────────────────────────────────────────────┘   │
  │                                                                │
  └────────────────────────────────────────────────────────────────┘
```

The delays and gates determine queue position, not wall-clock precision. Only allocations dispatched after the release (guards, trigger) can land in the run. Piece and bottleneck allocations happen before the run exists and cannot consume it.

#### Worker roles

All workers share one pinned CPU core and one priority order (`base + index`, from `config.workerRoles`): `0, 1, 2, 6, 9, 7, 8, 10, 11, 12`. A runnable worker always queues behind the ones before it.

```
  ┌────────┬───────────────────┬─────────────────────────────────────────────┐
  │ Worker │ Role              │ What it does                                │
  ├────────┼───────────────────┼─────────────────────────────────────────────┤
  │ W0     │ commit            │ cmd 10, commits the 3 MiB dirty file        │
  │ W1     │ bottleneck        │ IStorage::Read 64 KiB, temporal gate        │
  │ W2     │ path fragment     │ cmd 1002, the second 0x800 path piece       │
  │ W3-W5  │ unused            │ no packet, no frame, not launched           │
  │ W6     │ canary            │ cmd 7 on a 1440-char path                   │
  │ W7-W8  │ guards            │ cmd 5 RenameFile, two 0x300 paths each      │
  │ W9     │ release           │ pin probe + counters + free the 59 objects  │
  │ W10-11 │ guards            │ cmd 5 RenameFile; W11 signals the trigger   │
  │ W12    │ trigger           │ cmd 7 with the /..\ overflow path           │
  └────────┴───────────────────┴─────────────────────────────────────────────┘
```

The production shot launches 10 of the 13 slots. Slots 3 to 5 carry no plan and no frame, and keep their historical `frag1` to `frag3` labels in `roleLabels`; slots 7 and 8 keep `filler0` and `filler1`, the names they had before they became guards. The log uses those labels.

W12 does not use a simple delay. It waits for W9's group release and the last guard's signal, then for five ready words (the canary and the four guards), sleeps the trigger delay (zero), copies the bottleneck's completion flag into `spacingDecision`, waits for W1's completion signal, and samples three abort words. Each guard and the canary signal their ready word right before their send, and the margin gate requires W1's receive span to end at least 300 microseconds after the last guard's send started: that overlap is the proof the server is still busy when the trigger fires.

A copy wave's trigger must fail with `0x2eec02` (FS description 6006). That error is the overflow path answering; any other result means the request never took the bug's branch.

---

### The resident VM

The copy phase does not rebuild raw worker frames on every wave. During setup, before the copy window opens, the payload compiles its copy plans into VM programs and installs them once ([src/core/helpers/resident-vm.mjs](src/core/helpers/resident-vm.mjs), [src/core/helpers/resident-runtime.mjs](src/core/helpers/resident-runtime.mjs)). Two executors use the compiler:

```
  copy wave pool   wave-vm.mjs + worker-pool.mjs   10 persistent workers, 2 generations
  copy series      wave-vm-series.mjs              one resident program per group build
```

- **Copy wave pool.** For each of the 10 active roles, `buildVmWavePlans` converts the role's plan: the two handle-dependent sends (W9's release and W12's trigger) read their handle from a state slot the host writes before each wave, and W12's abort guards become a flag-valued memcpy length. `buildPoolProgram` wraps the body in two generations: a worker parks on start gate A, waits for the stop flag to stay clear, runs its plan, signals its completion gate, then parks on start gate B for the next wave. All 10 workers are installed as VM frames and launched as raw kernel threads parked on `masterGate`. Per copy wave the host resets the generation's result banks and gates, writes the group's session handle and the trigger handle into the state slots, opens the generation's start gate, polls the completion bank (up to 1000 ms), and copies each plan's result words into the evidence frames `analyzeWave` reads. The generation flips between waves. A timeout stops and joins the workers before the group is closed; the attempt stops unsafe. The stop flag turns a parked worker into its `stopped` terminal.
- **Copy series.** [src/core/helpers/wave-vm-series.mjs](src/core/helpers/wave-vm-series.mjs) installs the resident interpreter core once (a frame, a state page and a row table), compiles one basic-block program and lowers it into a resident row table. Each invocation runs on a raw kernel thread and ends in a terminal the host reads. Phase 0 (scratch) performs the step's dirty write (3 MiB, open/write/close), clears the gate block, restores the packet backups, and copies the staged trigger and fragment pieces. Phase 1 (group) clones the factory root, converts the member session, reads the counter vector, creates the 59 reservations, reads the vector again, wraps the session into its owner, and checks the allocation delta against `0x2FF0`. The program returns the member handle, root object, outer id and both counter vectors in its state page. The seven steps' payload pieces are staged once before the step loop (two `0x800` pieces per step). A resident VM timeout is not retried: the worker may still be alive on the same VM instance.
- **Shape caches.** The compiler measures a lowered table and a worker frame once per program shape, on placeholder bases, and reuses the size on the real bases. The verbose setup line prints the build timings; on the validated builds the whole pool installs in about 250 ms during setup, outside every copy window.

---

### The copy process: 7 waves for 18 bytes

The alias header is 18 bytes and contains 7 NUL (`0x00`) bytes. The normalizer stops copying at the first NUL of the path: the copy writes everything up to that NUL and includes it. One wave can therefore install exactly one zero byte, the one its terminator lands on, and the header costs one wave per zero (`CACHE_ALIAS_PREFIX` in [src/core/config.mjs](src/core/config.mjs)).

```
  Alias header (18 bytes):

  byte:   00  00  40  01  00  00  00  00  41  41  41  41  41  41  41  41  01  00
  index:   0   1   2   3   4   5   6   7   8   9  10  11  12  13  14  15  16  17
          ^^  ^^          ^^  ^^  ^^  ^^                                    ^^
```

The first 8 bytes are the alias read offset, `0x1400000`, little-endian. The next 8 are filler (`0x41`): the entry's range field, whose value the readback only has to recognize. Byte 16 is the data flag (`1`). Byte 17 is the trailing NUL that leaves the entry clean.

Why `0x1400000`: the cache lookup compares the read offset against the entry's key, so the offset must be aligned to the `0x4000` block size, land in bucket 0 (`(offset >> 14) % 10 === 0`), and leave room for the 512 KiB read behind it inside the storage. Offsets that miss the alignment never hit the rewritten entry.

Each step's path carries the whole prefix up to the zero it installs, so the steps run longest first: a later step rewrites the shared prefix, installs one more zero near the front, and leaves the tail behind it untouched. The zeros not yet installed travel as `0x42` placeholders. `nulWrites` in [src/core/helpers/wave.mjs](src/core/helpers/wave.mjs) builds the seven steps from the header's zero count.

```
  ┌──────┬────────────────────────────────────────────────────┬──────────┐
  │ Step │ Payload at the aim (0x42 = placeholder)            │ Installs │
  ├──────┼────────────────────────────────────────────────────┼──────────┤
  │   1  │ 42 42 40 01 42 42 42 42 41 41 41 41 41 41 41 41    │ NUL 17   │
  │      │ 01 00                                              │          │
  │   2  │ 42 42 40 01 42 42 42 00                            │ NUL 7    │
  │   3  │ 42 42 40 01 42 42 00                               │ NUL 6    │
  │   4  │ 42 42 40 01 42 00                                  │ NUL 5    │
  │   5  │ 42 42 40 01 00                                     │ NUL 4    │
  │   6  │ 42 00                                              │ NUL 1    │
  │   7  │ 00                                                 │ NUL 0    │
  └──────┴────────────────────────────────────────────────────┴──────────┘
```

The first 8 bytes of the entry evolve; the tail behind them is final after step 1:

```
  After step 1 : 42 42 40 01 42 42 42 42
  After step 2 : 42 42 40 01 42 42 42 00
  After step 3 : 42 42 40 01 42 42 00 00
  After step 4 : 42 42 40 01 42 00 00 00
  After step 5 : 42 42 40 01 00 00 00 00
  After step 6 : 42 00 40 01 00 00 00 00
  After step 7 : 00 00 40 01 00 00 00 00    the alias header, complete

  Final entry  : 00 00 40 01 00 00 00 00 41 41 41 41 41 41 41 41 01 00
```

The array keeps the partial header between waves: the candidate's handle stays open, and nothing else writes the entry between attempts.

Each step gets up to 3 wave attempts (`MAX_COPY_WAVES_PER_STEP`). A step passes when the wave qualifies (overlap shape, margin, dose, counters, trigger `0x2eec02`, pre-release cache held at least `0x600`, no blocking path) and the path-integrity checks find no unexpected changes. For each wave the host stages the step's scratch state, builds the group, runs the VM pool wave, analyzes the evidence and closes the group; a failed group build is retried before the wave, up to 5 times.

---

### The full sequence

```
  ┌─────────────────────────────────────────────────────────────────────┐
  │                                                                     │
  │  REGIME GATE (once per run, before any attempt)                     │
  │  ───────────────────────────────────────────────────────────────    │
  │  purge /NS2_REGIME  → recover files a crashed run left parked       │
  │  read counter 3     → the buffer-manager level                      │
  │  level ≤ 0x40000    → attempts run unaided, drain card unplayed     │
  │  above the target:                                                  │
  │      cache-mount pass, ≤ 8 cycles of 1 MiB, tree deleted            │
  │      write-park battery, ≤ 8 cycles of 7 MiB, kept on the save      │
  │  cap exhausted      → attempts run anyway, verdict on the log       │
  │  before a retry after an unconfirmed readback: the same pass again  │
  │      no purge, files named p<N>-drain*; blind/address retries skip  │
  │                                                                     │
  ├─────────────────────────────────────────────────────────────────────┤
  │                                                                     │
  │  ATTEMPT LOOP (3 attempts, 100 ms apart; +2 once on a hit replay)   │
  │  ───────────────────────────────────────────────────────────────    │
  │  session setup, warm-up on attempt 1, heap baseline, scratch tree   │
  │  freeze the game's threads                                          │
  │                                                                     │
  │  WORKERS AND VM                                                     │
  │  build packets, paths, guards; install the VM pool and series       │
  │  (10 worker frames + the resident interpreter core)                 │
  │                                                                     │
  │  PIN WAVE (raw workers)                                             │
  │  main thread  → create the 59-object group                          │
  │  W9           → open the pin, clear and read counters, free the 59  │
  │  W6           → canary span brackets the pin span                   │
  │  verify       → pin cost reads back 6,960 B (learned, then locked); │
  │                 counters restored within 192 B                      │
  │  result       → pin handle saved for every copy wave                │
  │                                                                     │
  │  ANCHOR AND CANDIDATE                                               │
  │  open the anchor group → open the absorber, prime offset 0          │
  │  carved absorber (state dropped) → close it before the candidate    │
  │  → open the candidate storage → close anchor                        │
  │  the anchor slab returns a three-page run below the array           │
  │  read control bytes, alias control bytes and the offset-0 prime     │
  │  prime readback slot 1; slot 0 keeps the offset-0 block             │
  │                                                                     │
  │  HELD PAGE                                                          │
  │  128 cmd-400 objects, one class-2 page, held through copy and       │
  │  neighbour openings, released after the promotion                   │
  │                                                                     │
  │  COPY WAVES (7 steps, up to 3 waves each)                           │
  │  stage the 7 payload steps (2 × 0x800 pieces each)                  │
  │  for each step:                                                     │
  │      VM series scratch → dirty write 3 MiB, reset gates and         │
  │                          packets, copy the step's pieces            │
  │      VM series group   → clone factory, ConvertToDomain,            │
  │                          counters, 59 cmd-1200, wrap, delta 0x2FF0  │
  │      VM pool wave      → W9 frees the 59 objects, guards hold their │
  │                          chunks, W12 trigger overflows the array    │
  │                          and copies up to the step's NUL            │
  │      analyze           → overlap, margin ≥ 300 µs, dose 4/4,        │
  │                          trigger 0x2eec02, cache held ≥ 0x600       │
  │      step passes       → next step                                  │
  │                                                                     │
  │  ALIAS READBACK                                                     │
  │  read 16 bytes at 0x1400000 and at 0x1404000 through the candidate  │
  │  slot 0 = prime bytes → aliased    (the alias is installed)         │
  │  slot 0 = old bytes  → original    (miss total or band)             │
  │  on original, cross-read the pin and the absorber at 0x1400000      │
  │  either one aliased → swap: the chain continues on that handle      │
  │  a primed slot moved → displaced   (stop, reboot)                   │
  │  read failed         → unavailable (stop, reboot)                   │
  │                                                                     │
  │  NEIGHBOUR OPENINGS (still frozen) → THAW                           │
  │  open up to 8 extra storages, prime 16 blocks of 0x4000 each        │
  │  then resume the game's threads                                     │
  │                                                                     │
  │  DISCOVERY (live game)                                              │
  │  snapshot the 512 KiB window, close neighbours one by one, diff     │
  │  changed block heads → pointer candidates                           │
  │  no candidates → up to 4 monitor re-reads → one blind re-sweep      │
  │                                                                     │
  │  ADDRESS QUALIFICATION                                              │
  │  rank strength-3 changed links, keep top 5                          │
  │  alias recheck, bucket period, address reads, metadata page         │
  │  root identity: clone count rises by 3 and returns to its value     │
  │                                                                     │
  │  RETAINED ENDPOINT                                                  │
  │  two cache entries: control at 0, data at 0x4000                    │
  │  retarget the pointer to reach any address in fsp-srv               │
  │  stop the owner's cache loop (iteration count 10 → 0)               │
  │                                                                     │
  │  PROMOTE                                                            │
  │  write PID 1 in root, NCA backend, save backend                     │
  │  verify every byte, test OpenContentStorageFileSystem(User)         │
  │  expose globalThis.fspSrv and globalThis.fsMemory                   │
  │  release the held class-2 page                                      │
  │                                                                     │
  │  TEARDOWN                                                           │
  │  clean up, verify the state                                         │
  │  content storages close pin → aux-storage → storage                 │
  │  return the gate's parked files to the save                         │
  │                                                                     │
  └─────────────────────────────────────────────────────────────────────┘
```

---

### What is deterministic vs. what is not

```
  ┌──────────────────────────────────┬────────┬──────────────────────────┐
  │ Aspect                           │ Determ │ Why                      │
  ├──────────────────────────────────┼────────┼──────────────────────────┤
  │ Aim                              │  YES   │ 0x670 from the two-page  │
  │                                  │        │ run and the guard dose   │
  ├──────────────────────────────────┼────────┼──────────────────────────┤
  │ Alias header content             │  YES   │ Fixed bytes for the      │
  │                                  │        │ target cache entry       │
  ├──────────────────────────────────┼────────┼──────────────────────────┤
  │ Server message ordering          │  YES   │ One pinned core, one     │
  │                                  │        │ priority per worker, the │
  │                                  │        │ commit blocks first      │
  ├──────────────────────────────────┼────────┼──────────────────────────┤
  │ Allocation order (pin, anchor,   │  YES   │ Enforced by code         │
  │ candidate, held page)            │        │ sequence                 │
  ├──────────────────────────────────┼────────┼──────────────────────────┤
  │ Class-2 page held per attempt    │  YES   │ One page, fixed by       │
  │                                  │        │ CLASS_PAGE_BURST_PAGES   │
  ├──────────────────────────────────┼────────┼──────────────────────────┤
  │ Run below the array              │  MOSTLY│ The anchor manufactures  │
  │                                  │        │ three pages, the held    │
  │                                  │        │ page cuts one; allocator │
  │                                  │        │ reuse can still differ   │
  ├──────────────────────────────────┼────────┼──────────────────────────┤
  │ Path buffer landing in the run   │   NO   │ Depends on heap state    │
  │                                  │        │ during the race          │
  ├──────────────────────────────────┼────────┼──────────────────────────┤
  │ Run integrity (no intruder)      │   NO   │ Another process could    │
  │                                  │        │ allocate in the run      │
  ├──────────────────────────────────┼────────┼──────────────────────────┤
  │ Buffer-manager level at arrival  │   NO   │ Drifts with the session  │
  │                                  │        │ history; the gate drains │
  │                                  │        │ it before the attempts   │
  └──────────────────────────────────┴────────┴──────────────────────────┘
```

The hit is measured per run. On the cleaned build, 5 of 5 validation runs aliased on attempt 1; on the earlier build of the same shot, 8 of 12 runs did, and the misses spent their whole attempt budget on clean readbacks. The frozen window holds the heap still during the race; the rest is allocator reuse.

---

### When a wave fails

A failed wave means the buffer landed at the wrong address. The alias header bytes wrote into an unknown heap location instead of the descriptor array.

```
  Successful wave:                      Failed wave:

  ┌──────────────────┬──────────┐       ┌──────────────────┬──────────┐
  │                  │          │       │                  │          │
  │   path buffer    │  desc    │       │   path buffer    │  desc    │
  │   in the run     │  array   │       │   (elsewhere)    │  array   │
  │                  │          │       │                  │          │
  │   filler......   │  HEADER  │       │   header bytes   │ (intact) │
  │   ...............│  writes  │       │   land in some   │          │
  │                  │  here    │       │   other heap     │          │
  └──────────────────┴──────────┘       └──────────────────┴──────────┘
```

A miss could hit free memory (no damage), inert data (no visible effect), or live object metadata (could crash `fsp-srv` later). The risk accumulates with retries. [BRICK_RISKS.md](BRICK_RISKS.md) lists the failure states and when to hard reboot.

The readback after the copy waves ([src/core/helpers/cache.mjs](src/core/helpers/cache.mjs)) inspects two descriptors and returns one of four verdicts:

- **`aliased`** (`miss=hit`): slot 0 reads the bytes primed at offset 0. The alias is installed; discovery begins.
- **`original`** (`miss=total` or `miss=band`): slot 0 still reads its old bytes. With `miss=total` no primed descriptor moved, so the write stopped below the array: a clean miss, and the next attempt fires the same shot. With `miss=band` a primed descriptor moved, so the copy landed inside the descriptor band.
- **`displaced`** (`miss=band`): a primed slot moved or reads the prime bytes. The alias exists on another descriptor, which the pipeline does not read. Stop and hard reboot.
- **`unavailable`**: the read failed or a baseline is missing. Stop and hard reboot.

The attempt loop decides from the verdict. A clean miss (`original`, `miss=total`, canary intact) allows the next attempt, 100 ms later. A moved primed descriptor, a displaced readback, an unavailable readback, or a canary that changed during a total miss stops the run instead of firing the same shot into a heap the readback no longer trusts. Those stops print the hard-reboot advice.

An `aliased` hit whose address stage finds no plan, or whose sweep is blind, earns extra attempts: the attempt budget grows from 3 to 5 once per run (`HIT_REPLAY_ATTEMPTS = 2`). The alias is the proof the shot was good, and the miss came after it. Moving on would spend the boot on a geometry that has not hit.

The exploit detects damage with post-wave checks:

```
  ┌──────────────────────────────────────────────────────────────────┐
  │  Post-wave safety checks                                         │
  ├──────────────────────────────────────────────────────────────────┤
  │  1. Canary (W6)       GetEntryType still responds correctly      │
  │  2. Path integrity    tracked FS paths still resolve             │
  │  3. Counter check     heap counters are still coherent           │
  │  4. Safety verdict    if checks fail, evaluate restart safety    │
  └──────────────────────────────────────────────────────────────────┘
```

A canary that changed its answer means the wave landed deeper than the aim: the run stops instead of firing again.

W12 also has abort guards. Before sending the trigger it copies three sampled words (`completedFlag`, `earlyHole` and `spacingDecision`) over the start of its trigger buffer as a byte count: a healthy wave samples zeros and copies nothing, while a set flag makes the trigger copy a NUL over `triggerBuf[0]`, which cancels the long-path copy at the source. Each sampled flag is also copied into the trigger buffer's first byte through a patched memcpy pair in the raw frame, or as a flag-valued memcpy length in the VM plan. The wave gate `no-abort` rejects any wave whose sampled words are not zero.

---

### Finding the target objects

After the alias is confirmed, the exploit reads 512 KiB at offset `0x1400000` (`CACHE_READ_SIZE`). The first 16 bytes match what was primed at offset 0. The rest is `fsp-srv` heap memory, visible through the aliased cache entry.

```
  IStorage::Read at 0x1400000 (512 KiB)
  ┌──────────────────────────────────────────────────────────────────────┐
  │                                                                      │
  │  ┌────────────────┐  ┌────────────────────────────────────────────┐  │
  │  │ 16 B block     │  │                                            │  │
  │  │ = prime bytes  │  │  heap memory beyond the cache block        │  │
  │  │ from offset 0  │  │  (allocator links, cache entries,          │  │
  │  │ (confirms the  │  │   FS objects, domain wrappers...)          │  │
  │  │  alias works)  │  │                                            │  │
  │  └────────────────┘  └────────────────────────────────────────────┘  │
  │                                                                      │
  └──────────────────────────────────────────────────────────────────────┘
```

#### Releasing cache entries to find pointers

The exploit opens up to 8 extra content storages under the freeze and primes each with 16 reads of `0x4000` bytes (`prepareReleaseNeighbors` in [src/core/steps/discovery.mjs](src/core/steps/discovery.mjs)). Those entries now live on the heap, visible through the alias. The game thaws, and the snapshot and sweep run on the live game.

```
  Step 1: open 8 storages, prime them → 8 cache arrays appear in the view
  Step 2: capture a 512 KiB baseline snapshot

  Step 3: close storage #3, read the view again, compare

  Baseline                          After closing #3
  ┌────────────────────────────┐    ┌────────────────────────────┐
  │ ....████████████....       │    │ ....░░░░░░░░░░░░....       │
  │     ▲                      │    │     ▲                      │
  │     storage #3's           │    │     freed, bytes changed   │
  │     cache entries          │    │                            │
  └────────────────────────────┘    └────────────────────────────┘

  Changed block head → pointer candidate for storage #3's cache structure
```

Each close frees one storage's cache data. The scan compares the previous 512 KiB read with the new one block by block (`0x4000` bytes): a block whose head word changed to a plausible aligned heap pointer (`>= 0x100000000`, below `2^39`, multiple of `0x4000`, low 24 bits nonzero) becomes a candidate. When the changed head sits in a block whose remaining bytes stayed identical, the candidate counts as a changed link (strength 3), the signal the address stage uses. Weaker shapes (strength 2 and 1) are recorded but not used as seeds. The exploit repeats this for each of the 8 storages.

When the sweep finds no candidates, the exploit waits in up to four monitor rounds (10 ms apart, re-reading the same window) for the live game's own allocations to move a candidate. If that still yields nothing, one blind re-sweep opens a fresh neighbourhood and releases it too (`BLIND_RESWEEP_ATTEMPTS = 1`). The alias is probed after the sweep: a run whose alias died skips the re-sweep. The log line says whether the re-sweep produced candidates; no counter can.

#### Qualifying addresses

A changed link is only a lead. For each strength-3 candidate (top 5, `MAX_ADDRESS_CANDIDATES`), the exploit walks a fixed sequence of checks in [src/core/steps/discovery.mjs](src/core/steps/discovery.mjs) and [src/core/helpers/metadata-discovery.mjs](src/core/helpers/metadata-discovery.mjs):

- A cache plan is built for the candidate target with the `0x28000` bucket period and its header encoding is checked.
- The alias is rechecked (slot 0 still returns the prime bytes) before any target read.
- The cache bucket period is qualified against the target's cache structure.
- Address read guards verify the target's read window and copy bounds.
- Metadata anchors are discovered: each seed's external links are checked until its pool is exhausted, under a budget of `MAX_METADATA_ANCHOR_CHECKS = 48` shared across the candidate plans of one attempt (7-8 checks per anchoring seed), and a metadata page read twice through the alias must return the same layout.
- A normal storage read at the same offset returns different bytes, confirming the view is heap memory, not file content.

#### Root object and backends

The exploit reads a `0x4D8000` window in 31 chunks of `0x28000` (`ROOT_CAPTURE_SIZE`, `ROOT_CAPTURE_CHUNKS`) and searches for domain wrappers, the cache array, and its owner. A fresh domain session provides a root object ID. The exploit checks the domain table, then looks up the ID.

```
  Root filesystem object
  ┌────────────────────────────────────────────────────────────┐
  │                                                            │
  │  domain wrapper → session object ID                        │
  │                                                            │
  │  +0x30: PID field (currently = game PID)                   │
  │                                                            │
  │  ───────────► NCA backend            ───────────► Save     │
  │               ┌──────────────┐        backend              │
  │               │ +0x20: PID   │        ┌──────────────┐     │
  │               └──────────────┘        │ +0x28: PID   │     │
  │                                       └──────────────┘     │
  └────────────────────────────────────────────────────────────┘
```

The exploit verifies the root by cloning it three times and checking that the reference count rises by exactly three. It then closes the clones and confirms the count returns to its original value. That increase and exact restoration confirm a live object and a correct reference-count field. The object sizes are `0x40` for the root, `0x60` for the NCA backend and `0x60` for the save backend. From the root, the exploit follows pointers to the NCA (Nintendo Content Archive) and save backends; each object's layout, links and PID field are checked with stable rereads.

---

### The retained endpoint

Discovery finds the objects. Promoting them requires exact reads and writes at their heap addresses. The exploit builds a **retained endpoint** through two cache entries in the candidate storage's array ([src/core/steps/promotion.mjs](src/core/steps/promotion.mjs)).

#### Control and data entries

```
  Candidate storage's cache array
  ┌───────────────────────────────────────────────────────────────┐
  │                                                               │
  │  entry at offset 0          entry at offset 0x4000            │
  │  (CONTROL)                  (DATA)                            │
  │  ┌───────────────────┐      ┌───────────────────┐             │
  │  │                   │      │                   │             │
  │  │  descriptor that  │      │  points to the    │             │
  │  │  says what the    ├─────►│  selected fsp-srv │             │
  │  │  data entry       │      │  memory address   │             │
  │  │  points to        │      │                   │             │
  │  └───────────────────┘      └─────────┬─────────┘             │
  │                                       │                       │
  └───────────────────────────────────────│───────────────────────┘
                                          │
                               IStorage   │  Read / Write
                               at 0x4000  │
                                          ▼
                               ┌─────────────────────┐
                               │  target object in   │
                               │  fsp-srv memory     │
                               │  (root, NCA, save)  │
                               └─────────────────────┘
```

A write to the control entry changes the pointer. An `IStorage::Read` or `IStorage::Write` at offset `0x4000` transfers bytes through the data entry. Each request transfers at most 16 KiB (`CONTROL_SIZE`).

Before using the endpoint, the exploit tests both directions on scratch bytes: read a known marker, write a second marker, verify the change through the control entry, then restore the original bytes. The bootstrap also zeroes the unused tail of the array and restores the canonical descriptor headers before the endpoint is declared ready.

#### Stopping the cache owner loop

`fsp-srv` runs a background loop that processes cache entries. This loop could invalidate the synthetic descriptors during a transfer. The exploit sets the owner's iteration count from 10 to 0 and verifies that the other fields stay unchanged. It repeats the scratch test after the loop stops.

---

### PID promotion

The exploit writes PID `1` into three objects: the root filesystem object, the NCA backend, and the save backend. Each has its own PID field that `fsp-srv` checks for filesystem permissions.

#### Write and verify each object

For each object, the exploit follows the same four checks:

```
  ┌──────────────────────────────────────────────────────────────────┐
  │                                                                  │
  │  1. CONFIRM      Reread the full object. Check it still matches  │
  │                  discovery. Reject overlapping ranges. Skip the  │
  │                  write if the PID is already 1.                  │
  │                                                                  │
  │  2. RETARGET     Point the data entry's descriptor to the PID    │
  │                  field address. Read the pointer back.           │
  │                                                                  │
  │  3. WRITE        Send PID 1 (little-endian 64-bit) through the   │
  │                  data entry.                                     │
  │                                                                  │
  │  4. VERIFY       Reread the whole object. Accept only if the     │
  │                  PID is 1 and every other byte matches.          │
  │                                                                  │
  └──────────────────────────────────────────────────────────────────┘
```

After all three writes, the exploit rereads all three objects. Every PID must be `1`, and every other byte must still match the expected snapshot.

```
  Root filesystem object     NCA backend          Save backend
  ┌────────────────────┐     ┌────────────────┐   ┌────────────────┐
  │  ...               │     │  ...           │   │  ...           │
  │  +0x30: 1          │     │  +0x20: 1      │   │  +0x28: 1      │
  │  ...               │     │  ...           │   │  ...           │
  └────────────────────┘     └────────────────┘   └────────────────┘
```

#### Prove access

A PID readback proves the write landed, not that the session can use the permissions. The exploit tests the promoted identity with two checks:

1. `OpenContentStorageFileSystem(User=1)` (command 110). The reply must contain exactly one filesystem object.
2. Clone that object and list `/`. The listing must succeed.

Both checks pass: the exploit assigns the domain session to **`globalThis.fspSrv`**. The temporary User handle closes. The promoted session stays open for follow-up payloads.

The exploit also publishes **`globalThis.fsMemory`**: the retained endpoint (candidate handle, storage size, array and owner addresses, descriptor offsets) and the verified domain layout. A follow-up payload passes it to `openFsMemory()` from [src/core/helpers/fs-memory.mjs](src/core/helpers/fs-memory.mjs), which checks it against live FS-server state before arming it; `readFsMemory(address, length)` then reads a bounded window of FS-server memory and `releaseFsMemory()` parks the descriptor. See [examples/fs-memory-read.mjs](examples/fs-memory-read.mjs).
