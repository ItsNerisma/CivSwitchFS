<div align="center">

# CivSwitchFS

**Filesystem privilege escalation for the Nintendo Switch 2, through the Civilization VII chat exploit.**

[Install](#install) · [Save placement](#place-the-save-directly) · [Usage](#usage) · [How it works](#how-it-works) · [Follow-up payloads](#follow-up-payloads) · [Troubleshooting](#troubleshooting) · [Credits](#credits)

</div>

CivSwitchFS races `fsp-srv` heap allocations to rewrite a content-storage cache entry, then walks the resulting memory window to find the root filesystem object and its backends. All three stored PIDs are promoted to `1`, and the elevated session is exposed as `globalThis.fspSrv` for follow-up payloads.

Semi-untethered: install the persistent payload once over the network, then every launch runs from the game save with no computer needed.

> [!NOTE]
> Looking for this repo with kaiHEN setup ? It's this branch [Ultima Fury KaiHEN](https://github.com/ItsNerisma/CivSwitchFS/tree/ultima-fury-kaihen) :)

> [!WARNING]
> A failed wave can write its path bytes at an unknown heap address. Abort guards, heap counters and post-wave checks reduce the risk, but it is not zero. Read [BRICK_RISKS.md](BRICK_RISKS.md) for the failure states and when to hard reboot.

---

### Install

- Nintendo Switch 2, firmware **23.0.1**
- **Civilization VII 1.0.0**, physical cartridge
- Node.js **20 or later** and npm
- CivSwitch Remote JS Loader running and reachable on the local network

Install dependencies once:

```bash
npm install
```

With the loader running, install the persistent payload:

```bash
npm run persist -- <console-ip>
```

Wait for `Installed. Restart the game, then Load a game.` before continuing. The installer does not back up the old save.

Restart Civilization VII and load the prepared save. Later launches start the exploit and payload from the save with no computer or network connection.

---

### Place the save directly

Use this to update without the network install, or to install manually when you can write Civ VII save data. Close Civilization VII first and keep a backup of the old save.

#### With Web File Manager

With [sw2-webfile-manager](https://github.com/ItsNerisma/sw2-webfile-manager#edit-a-game-save) running on the console, one command builds the save and uploads it:

```bash
npm run persist:upload -- <console-ip>
```

The tool builds `dist/persist/XSTRIG.Civ7Save`, uploads it to the save, and Web File Manager commits the write. It accepts the same build options as `persist:build`, for example `--relay <pc-ip>`. Web File Manager listens on port 7777 by default; add `--port <port>` for another port. Add `--no-build` to upload the existing file without rebuilding.

#### Without Web File Manager

Build the save:

```bash
npm run persist:build
```

Then copy `dist/persist/XSTRIG.Civ7Save` to:

```text
save:/0100c3601518c000/1000927456ed54c2a06815f1fdc5629d/saves/Single/XSTRIG.Civ7Save
```

Any save manager that commits the savedata works. Inside the game save, that file is `save:/saves/Single/XSTRIG.Civ7Save`; save managers show the application ID and profile in front of it.

#### After placement

Restart Civilization VII and load the save. Manual placement skips the installer's `AppOptions.txt` patch; disable intro cinematics in the game settings if needed.

---

### Demo

https://streamable.com/wtcdnk

---

### Usage

#### Send a run from the PC

The network send talks to the same loader the save starts. That loader must be waiting at its `Awaiting payload at <ip>:<port>` line before a send can connect. After loading the save, press **B**: the payload finishes the current wave, cleans up and stops, and the loader goes back to waiting.

With the loader waiting, send one run and keep its full log on the PC:

```bash
npm run send -- --save-logs <console-ip>
```

Every log line lands in a timestamped file under `logs/`, and the command prints the file path before the run starts. Verbose summaries turn on automatically. Without `--save-logs`, the same send scrolls the log in the terminal.

#### Controls

- **B** or **Cancel**: finish the current wave, clean up, then stop without starting more waves or attempts
- **Y**: toggle between normal and verbose summaries

These controls work while the exploit is running.

#### Log relay (optional)

The persisted save can include a UDP log streamer:

```bash
npm run persist -- <console-ip> --relay <pc-ip>
```

Open a second terminal on the PC, in this repository, and start the receiver:

```bash
npm run relay
```

Leave it running before the game loads the save: a receiver started later only sees the rest of the run. It prints the address it listens on, the file it writes under `logs/`, and this machine's addresses. It will listen as long as it is open, no need to relaunch it between runs.

---

### How it works

Read [HOW_IT_WORKS.md](HOW_IT_WORKS.md) for the exploit walkthrough, from the heap gate to cache-entry rewrite and PID promotion. The wave timing and all tunable constants are in [src/core/config.mjs](src/core/config.mjs).

---

### Follow-up payloads

After the exploit reports success, send follow-up payloads that use `globalThis.fspSrv` for filesystem operations. See [examples/user-storage.mjs](examples/user-storage.mjs):

```bash
npm run example:user-storage -- <console-ip>
```

---

### Troubleshooting

- **Sometimes you can just be unlucky**: typically maybe you won't alias, a reboot can help in that case
- **Hang on verifying the address**: that can happen, just hard reboot
- **Multiple failed attempts after restart**: that can happen too, just play with the heap: airplane mode on and off while in game, waiting a bit in the menu, stuff like that can help
- **`You just Civ Sevened your machine in 7.0 s, congrats!`**: the exploit succeeded and the elevated session is available as `globalThis.fspSrv` for follow-up payloads.
- **`The heap window sits N pages above the shot band`**: the gate is draining the level before the attempts, read-fill first, then committed write cycles. A cap that never comes down to the band still lets the attempts run, with the verdict on the log. If they all miss, relaunch the game: its next fresh boot starts in the band.
- **`Cache alias readback=original · miss=total`** (a short): the write stopped below the array, which proves the run is bigger than the entry assumed. The next attempt holds one more page. Six full shorts mean the run is past the attempt budget: relaunch the game for a fresh boot.
- **`replay=1/2` in the `ATTEMPT STATE` line**: the shot aliased but the address stage found no plan, so the same configuration is rebuilt instead of moving to the next schedule entry.
- You can use a persisted save with relay also to gather logs
- **`STATE IS SAFE TO RESTART`**: cleanup verified that workers stopped, the candidate cache is safe or retired, `/hole` is gone, tracked allocations were released, all PID writes were restored, and no retained endpoint is active. No known hazard forces a hard reboot before shutting down, but the hard reboot stays the lowest-risk exit, and the next run needs it anyway for a fresh heap.
- **`STATE IS UNSAFE`**: do not close the game or reboot normally. Hard reboot by holding the power button for 15 seconds. See [the hard reboot explanation](BRICK_RISKS.md#why-a-hard-reboot-is-the-safe-option-here).
- **`STATE IS UNKNOWN`**: cleanup could not be verified. Treat it as unsafe and hard reboot as described above.

#### Start from a clean save

If several runs stop at the same alias readback state or memory discovery cannot find an address, start from a fresh Civ VII save and software data:

1. Delete Civ VII save data in **System Settings > Data Management > Delete Save Data**. This also removes CivSwitchFS persistence stored in the game save.
2. For a physical cartridge, eject it, select Civilization VII on the HOME menu, press **+**, then choose **Data Management > Delete Software**. Reinsert the cartridge afterward.
3. Set up CivSwitch again, run `npm run persist -- <console-ip>` while its loader is reachable, then restart Civilization VII and load the prepared save.

Alternatively you can also try to play with the heap by setting airplane mode on and off while in the game.

---

### Credits

- **[Gezine/CivSwitch](https://github.com/Gezine/CivSwitch)**: userland exploit and persistent installer
- **[pepsipu/ns2jb](https://gitlab.com/pepsipu/ns2jb)**: original FS exploit
- **Slapah/CivSwitch**: first working ns2jb port for Civ VII. After his code was stolen, he chose to remove it.
- **[Kurumuz/ns2jb](https://gitlab.com/kurumuz/ns2jb)**: improved version of ns2jb
- **Alula**: improved FS acquisition advice
- **[so1anum/ns2jb](https://gitlab.com/so1anum/ns2jb)**: new heap grooming techniques
- **Ave**: listened to all of my shit for days

---

### License

The original code in this repository is distributed under the MIT license. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for detailed notices and credits.
