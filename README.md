<div align="center">

# CivSwitchFS-kaiHEN

**FS privilege escalation for the Nintendo Switch 2, chained into a full kaiHEN boot.**

[Install](#install) · [Save placement](#place-the-save-directly) · [Usage](#usage) · [Manual kaiHEN boot](#booting-kaihen-manually) · [Troubleshooting](#troubleshooting) · [How it works](#how-it-works) · [Updating](#updating-from-civswitchfs) · [Credits](#credits)

</div>

CivSwitchFS provides **access to FS privileges** through an elevated `fsp-srv` handle inside the **CivSwitch Remote JS Loader**. This fork chains it into a full **kaiHEN boot** (homebrew enabler). It is semi-untethered: RPC was removed, so it should behave consistently across hardware.

> [!WARNING]
> The FS vulnerability can corrupt your save or worse. Read [BRICK_RISKS](./BRICK_RISKS.md) before running it. This is early code shared as-is, not cleaned up; updates are manual.

---

### Install

#### Requirements

- Nintendo Switch 2 on firmware **23.0.1** (exFAT tested; FAT32 should work). Do not use on lower firmware.
- **Civilization VII 1.0.0**, physical cartridge, with the CivSwitch Remote JS Loader running ([CivSwitch instructions](https://github.com/Gezine/CivSwitch))
- Node.js **20 or later** and npm
- A microSD card formatted exFAT or FAT32 (non-Express cards work)
- A Switch 1 or 2 game, physical or digital (a demo works), for hbmenu
- kaiHEN **1.0.0** layout (20261201 and 20261201.1 also tested)

#### Persist the whole kaiHEN chain (recommended)

1. Start from a save file set up with CivSwitch. Delete and reinstall it from Data Management if needed; the [esp32 LDN approach](https://github.com/SeanHeuc/CivSwitch/tree/main/esp32-ldn-civ7) is recommended.
2. Copy a kaiHEN release to the microSD card. Use the latest official `kaihen_1_0_0.zip` from [ouncebrew/kaihen releases](https://github.com/ouncebrew/kaihen/releases/), or the CivSwitchFS-kaiHEN release for the split install (`--split`, adds `payload.js`). Copy the contents of the zip's `sdcard/` folder to the card root. `sdcard/` is inside the zip, not a folder on the card. Releases through 1.0.0 ship `bootstrap.bin` at the zip root only: copy it to `/kaihen/bootstrap.bin` by hand. If `sdcard/` already contains `kaihen/bootstrap.bin`, copying it to the card root lands it there directly. The loader also accepts the older `/kaihen/bin/bootstrap.bin` path. Insert the card **before** you start.
3. Set up network isolation that blocks Nintendo servers. If you do not know how to do this, stop here. With 90DNS, follow the [GitLab instructions](https://a.gitlab.io/90dns/) without skipping steps; a mistake can trigger the blacklist update that locks you out of Civ 7 until a reboot.
4. In Civilization VII, go to **Load Game** and wait for `Awaiting payload`.
5. From this repository, run the launcher with your console IP:

   ```sh
   npm run persist:chain -- <console-ip>
   ```

6. Wait about a minute while the save is installed.
7. Close Civilization VII normally. Every later launch acquires FS and runs kaiHEN; a successful chain closes the game cleanly once the HEN startup record is verified.
8. Hold R while opening a Switch 2 game. The first time, HEN records the game's signing policy and the game starts normally; the next R-held launch opens hbmenu. If it fails, restart the system and run Civ 7 again.
9. HEN lasts until the console restarts. After a restart, launch Civ 7 and load the save again.

**Tip:** Disable opening movies in Civ 7 settings -> Console.

#### Log relay (optional)

The persisted save can include a UDP log streamer: add `--relay` to the persist install and every boot from the save streams its log to your PC.

```sh
npm run persist:chain -- <console-ip> --relay <pc-ip>
```

Open a second terminal on the PC, in this repository, and start the receiver:

```sh
npm run relay
```

Leave it running before the game loads the save: a receiver started later only sees the rest of the run. It prints the address it listens on, the file it writes under `logs/`, and this machine's addresses. It will listen as long as it is open, no need to relaunch it between runs.

#### Check the SD card from the PC

`check:sd` verifies the same paths as the payload, so you can catch a missing file before booting the console. On Linux or macOS:

```sh
npm run check:sd -- /run/media/<user>/<card>
```

On Windows:

```powershell
npm run check:sd -- "E:\"
```

The command prints each path as required or optional with its size, exits 0 when every required file is present, and exits 1 with the missing paths and a copy hint otherwise. The older `/kaihen/bin/bootstrap.bin` path is accepted in place of `/kaihen/bootstrap.bin` and reported as legacy. Like the payload, it checks presence only, not sizes or release versions.

#### SD layout

The chain reads the official kaiHEN SD layout directly. After promotion it checks these files on the card:

- `/kaihen/bootstrap.bin` or the older `/kaihen/bin/bootstrap.bin`
- `/kaihen/bin/ro/main`
- `/kaihen/bin/hen/main`
- `/kaihen/bin/game/main`
- `/kaihen/bin/attach/subsdk`

If one is missing it lists the missing paths and stops before launching. Optional files (`/hbmenu.nro`, `/kaihen/lib/*`, `/kaihen/system.json`, `/kaihen/bin/creport/rtld`, `/switch/ounceshell/ounceshell.nro`, `/switch/hpak.nro`) only produce a warning. The old `/kaihen/kaihen-civswitch.json` and `/kaihen/civswitchfs-skipcheck` files are no longer read. The layout matches kaiHEN 1.0.0 as well as 20261201 and 20261201.1; older builds without `/kaihen/bin/attach/subsdk` stop with that path listed.

Our releases add `/kaihen/payload.js` for the split persistent install (`--split`); the embedded install (`--chain`) and `tools/kaihen.mjs` do not need it.

---

### Place the save directly

Use this to update without the network install, or to install manually when you can write Civ VII save data. Close Civilization VII first and keep a backup of the old save.

#### With Web File Manager

With [sw2-webfile-manager](https://github.com/ItsNerisma/sw2-webfile-manager#edit-a-game-save) running on the console, one command builds the save and uploads it:

```sh
npm run persist:upload -- <console-ip>
```

The tool builds the embedded chain (`--chain`) by default; add `--split` for the split install. It builds `dist/persist/XSTRIG.Civ7Save`, uploads it to the save, and Web File Manager commits the write. It accepts the same build options as `persist:build`, for example `--relay <pc-ip>`. Web File Manager listens on port 7777 by default; add `--port <port>` for another port. Add `--no-build` to upload the existing file without rebuilding.

#### Without Web File Manager

Build the save (`--chain` for the embedded install, `--split` for the split install):

```sh
npm run persist:build -- --chain
```

Then copy `dist/persist/XSTRIG.Civ7Save` to:

```text
save:/0100c3601518c000/1000927456ed54c2a06815f1fdc5629d/saves/Single/XSTRIG.Civ7Save
```

Any save manager that commits the savedata works. Inside the game save, that file is `save:/saves/Single/XSTRIG.Civ7Save`; save managers show the application ID and profile in front of it. The split install also needs `/kaihen/payload.js` from the release on the SD card.

#### After placement

Restart Civilization VII and load the save. Manual placement skips the installer's `AppOptions.txt` patch; disable intro cinematics in the game settings if needed.

---

### Demo

- CivSwitchFS: https://streamable.com/bhgobg
- CivSwitchFS booting kaiHEN: https://youtu.be/2pGN9HiXaZg (skip from 0:40 to 4:00)

---

### Usage

#### Controls

- **B**: stops after the current wave clean up
- **Y**: toggle between normal and verbose summaries

#### Status lines

- **`You just Civ Sevened your machine, congrats`**: the exploit succeeded and the elevated session is available as `globalThis.fspSrv` for follow-up payloads.
- **`Pin qualified before the candidate storage.`**: the direct path qualified its cache pin and is moving on to candidate setup and alias installation.
- **`Cache alias readback is original` or `displaced`**: the copy did not confirm an alias at the configured marker. A safe retry keeps the same marker and allocation order. Four consecutive unusable readbacks stop the run.
- **`STATE IS SAFE TO POWER OFF`**: cleanup verified that workers stopped, the candidate cache is safe or retired, `/hole` is gone, tracked allocations were released, all PID writes were restored, and no retained endpoint is active. Hold Power for 15 seconds and boot the console again before the next run.
- **`STATE IS UNSAFE`**: do not close the game or reboot normally. Hard reboot by holding the power button for 15 seconds. See [the hard reboot explanation](BRICK_RISKS.md#why-a-hard-reboot-is-the-safe-option-here).
- **`STATE IS UNKNOWN`**: cleanup could not be verified. Treat it as unsafe and hard reboot as described above.

#### Launch CivSwitchFS by itself (not for end users)

If you are not going for persistence, start the CivSwitch Remote JS Loader using your usual CivSwitch setup. Then send the payload:

```sh
npm run send -- <console-ip>
```

Wait for **`You just Civ Sevened your machine, congrats`**. The loader then shows `Awaiting payload at <ip>:9026` and you can send payloads.

---

### Booting kaiHEN manually

`tools/kaihen.mjs` chains the FS access into a full [kaiHEN](https://github.com/ouncebrew/kaihen) boot. Once kaiHEN runs, holding R while opening a game starts hbmenu instead of the game. kaiHEN normally starts from SmileBASIC (a Switch game with a built-in BASIC interpreter); this chain starts it from Civilization VII. It targets the **1.0.0** release layout as well as **20261201** and **20261201.1** on firmware 23.0.1.

On top of the usual setup you need:

- the official kaiHEN release unpacked on your computer (`sdcard/` and the root `bootstrap.bin` included)
- an SD card in the console: the first run copies the SD tree to it, later runs can pass `--no-stage`

Run the exploit first, wait for the success line, then run the launcher:

```sh
npm run send -- <console-ip>
node tools/kaihen.mjs <console-ip> --dir /path/to/kaiHEN-1.0.0
```

A successful run ends with (stage timings are printed on the `STAGES:` line):

```text
KH: STAGES: endpoint=...ms layout=...ms ... total=...ms
KH: === HEN IS RUNNING ===
KH: hold R while opening a Switch 1 or Switch 2 game twice.
KH: Closing Civilization VII cleanly; hold R while opening a Switch 1 or Switch 2 game twice.
KH: SDK clean exit ready: GetSelfController cache 0x...
KH: Calling nn::oe::ExitApplication (ISelfController Exit, clean close).
```

The clean exit goes through the game SDK's own `nn::oe::ExitApplication` and runs only after the HEN startup record verified (operation `Complete`, result 0, gate/channel restore success). The cache endpoint is deliberately left active: HEN adopts it as its FS-memory channel and keeps using it for layeredfs and game arming, so the chain does not retire it after bootstrap. If a stage fails before HEN starts, the failure cleanup may try the conditional endpoint retire and log `STATE IS UNSAFE` when it cannot prove the drop; the game is left open, so follow that line (hard reboot when told), then hold R while opening another game twice. The first R-held launch only records the game's signing policy and the game starts as usual; the second R-held launch opens hbmenu. kaiHEN keeps running until the console restarts.

The launcher stages the SD card, then runs the chain: it re-arms the endpoint (the fs write path), reads the domain layout (a table-first Loader-root lookup in the 0x4000 domain table, with the full capture scan kept as a fallback), copies the game's loader fs session, builds a donor (a stand-in code filesystem backed by `/main` and `/main.npdm` at the SD card root), performs the launch (the game's code filesystem is exchanged for kaiHEN's), and finally runs the bootstrap NRO, which talks to that loader session copy to start the HEN. Everything it prints goes to stdout; tee it if you want to keep it.

The chain opens the SD filesystem once and shares that session across the layout check, donor writes and the donor domain conversion; `bootstrap.bin` is read before the conversion. The donor pair (`/main` and `/main.npdm`) is written at the SD card root, not in the game's save, and retained there. The signed `main.npdm` captured from the RO title doubles as the policy cache: later boots read `/main.npdm`, skip the RO CodeFS open and capture, and reuse both donor files by content. Delete `/main.npdm` to force a fresh capture, for example after a firmware update. The donor stage still sends one bare save commit (no save files) to flush the chain's write-through entries before HEN starts, as described in [BRICK_RISKS.md](./BRICK_RISKS.md). The endpoint itself stays live for HEN.

Set `globalThis.__KH_NO_CLOSE = true` before the chain (or pass `--no-close` to the launcher) to leave the game open. For diagnostics, `__KH_PROOF_DUMP`, `__KH_HEALTH_PROBE` and `__KH_VERIFY_DONOR` re-enable the opt-in proofs; `__KH_LOG_PAUSE_MS` overrides the per-line log pause.

#### Options

| Option | Effect |
|---|---|
| `--dir DIR` | official kaiHEN release folder (default `../kaiHEN-1.0.0` from the repo root). The official layout (root `bootstrap.bin` + `sdcard/`) and an SD-root layout are auto-detected, including the older `kaihen/bin/bootstrap.bin` path. Plugins under `kaihen/plugins` are staged and checked |
| `--status-only` | report SD state and exit |
| `--force` | restage files even when their size already matches |
| `--no-hbmenu`, `--no-programs` | skip staging hbmenu, programs and hpak |
| `--no-stage` | skip the SD probe and staging entirely (files must already be on the card) |
| `--no-close` | leave Civilization VII open after a successful run (diagnostics; the chain normally closes it cleanly) |
| `--probes`, `--dx` | also run the debug diagnostics (TS/SR/SB probes / DX experiments; default skip list is `dx,probes`). Their sends close the loader session copy the bootstrap needs. |
| `--skip A,B` | explicit skip list, overrides the default `dx,probes` |

#### When it fails

- If the log says `required kaiHEN files missing on the SD card`, copy the listed paths from the release's `sdcard/` folder (and its root `bootstrap.bin` to `/kaihen/bootstrap.bin` or the older `/kaihen/bin/bootstrap.bin`), then restart the game.
- After a firmware update, delete `/main.npdm` from the SD card root so the chain captures the RO title's new signed policy instead of reusing the old donor file.
- If it fails or freezes, restart your console (only hard-restart by holding power for 15 seconds, don't close game normally outside of a success) and retry.
- One kaiHEN launch per console boot. After a run that reached `launch complete`, you cannot update or restart kaiHEN without a restart; the launcher refuses a second launch on the same boot.

---

### Troubleshooting

If runs keep failing or the success rate drops, reset your save fully and reinstall. This is recommended when updating, especially if you are moving to v2 or onwards (v2 was released 2026-11-18).

Make sure your kaiHEN files on SD are up to date; run `npm run check:sd -- <sd-root>` to verify the layout.

1. Delete your Civ7 save in **Settings -> Data Management**.
2. Remove your cartridge, press **+** on Civ 7, delete it too (to wipe the game cache, since it is a cartridge game you can plug it back in), then plug your cartridge back in.
3. Boot up Civ 7 and set up CivSwitch again (LDN is still the favorite). Make sure you have the most recent copy of this repo locally, then run `npm run persist:chain -- <console-ip>`.
4. Restart your console fully instead of just the game.
5. Boot up Civ 7 and let it boot kaiHEN.
6. All subsequent attempts to boot kaiHEN should be less painful.

A few more notes when runs keep failing:

- **Every attempt reports `original` while the console is online**: every failing log collected so far comes from a console with the network active. The same consoles succeeded right after switching to airplane mode. Enable airplane mode before launching Civilization VII, then load the save.
- **Saving the log of a network run**: `npm run send -- --save-logs <console-ip>` keeps every line in a timestamped file under `logs/` instead of scrolling it on screen. It prints the file path when the run ends and turns verbose summaries on.
- A persisted save installed with `--relay` streams its logs to the PC receiver (`npm run relay`), which is the easiest way to gather them.
- If it doesn't work for you three times, it most likely won't work until you change your heap state (airplane mode, fewer profiles or saves, etc).

---

### How it works

Read [HOW_IT_WORKS.md](HOW_IT_WORKS.md) for the exploit walkthrough. The worker configuration and bench mode are in the source.

---

### Updating from CivSwitchFS

The fork records the last synced CivSwitchFS commit in `.civswitchfs-sync.json`. To pull newer upstream changes into this workspace:

```sh
npm run sync:civswitchfs -- --dry-run
npm run sync:civswitchfs
npm run check
```

The script reads `../CivSwitchFS` by default. Pass `--upstream /path/to/CivSwitchFS` to use another checkout. Files the fork never touched are copied from upstream. Files with kaiHEN deltas go through a three-way merge against the last synced commit, so clean upstream edits merge automatically while the fork changes stay. Commit the fork changes before syncing.

If a conflict appears, resolve the markers in the listed files, then record the merged state:

```sh
npm run sync:civswitchfs -- --mark-synced
```

---

### Project structure

```text
src/core.js          # payload entry point and flow
src/core/            # steps, memory access, and FS communication
src/core/config.mjs  # the whole exploit conf, tweak it if you want
src/chain.mjs        # follow-up payload entry: the kaiHEN chain, sent after success
src/chain-sd.mjs     # split chain variant: the save carries the promotion, kaiHEN loads from SD
src/kaihen/          # the kaiHEN chain stages
examples/            # small payload usage examples
persist/             # persistence builder inputs, save codec, writer, and installer
tools/               # build, send, persist, kaiHEN launcher, and checks
```

---

### License

CivSwitchFS is MIT, ns2jb and kaiHEN are GPL v2.0, and so the code ported from those in this repo are under GPL v2.0.

See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for detailed notices.

---

### Credits

Thanks to [**Slapah**](https://github.com/byizmysh/IZCIVSwitch/blob/main/NOTICE.md#upstream) for the ns2jb filesystem port to CivSwitch and [**Kurumuz**](https://gitlab.com/kurumuz/ns2jb) for the improved fork of ns2jb from [**pepsipu**](https://gitlab.com/pepsipu/ns2jb), which laid the groundwork for this research. All kudos goes to them for the Civ FS port :heart:

- [Nerisma's CivSwitchFS](https://github.com/ItsNerisma/CivSwitchFS), which makes all this possible on-device. Amazing stuff.
- [Gezine](https://github.com/Gezine/CivSwitch) for CivSwitch, the Civ7 entrypoint.
- [civswitch-kit](https://gitee.com/mza1010/civswitch-kit), the original Civ7 FS kit, based on slapah/Hokage's work, which is itself based on ns2jb.
- [civ7-fs](https://github.com/HerXayah/civ7-fs), the Civ7 FS port this repository builds on.
- [kurumuz](https://github.com/kurumuz) for kaiHEN and his ns2jb fork.
- [pepsipu](https://gitlab.com/pepsipu/ns2jb) for discovering the ns2jb vuln and the ns2jb codebase.
- epiccsolar, who got kaihen booting ~13 hours before me; this repo doesn't use her code, but I want to acknowledge her work.
- LLMs were involved in the development of this. Please don't use it if you don't trust it.
