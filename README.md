# onn 4K Pro 2026 (`jarvis2`) — app-only unlock + Magisk root

> [!WARNING]
> **Security research proof of concept (PoC) — use at your own risk, on a device you own.**
> The unlock step **erases all data**, modifies verified-boot/TEE state, flashes
> `init_boot` over fastboot, and **may brick the device**. It voids warranty, may
> break OTA updates, and may break Widevine L1 / Netflix / DRM / Play
> certification. Not affiliated with onn., Walmart, Google, Amlogic, Magisk, or
> Sva Launcher. Read [`DISCLAIMER.md`](DISCLAIMER.md) before running anything.
> Original code is MIT licensed; no warranty of any kind.

Research proof-of-concept for the 2026 **onn. 4K Pro** (Amlogic S905X5M,
`jarvis2` / `jarvis2_row`), Android 14, build **15016191**.

Starting from **zero permissions** (any installed app, targetSdk >= 32), this
chains an unchecked-length stack leak/overflow in the vendor `ISystemControl`
HIDL service to root code execution in `systemcontrol`, then drives the
OP-TEE AVB TA to flip the verified-boot lock state, and finally flashes a
Magisk-patched `init_boot` for permanent root.

> **Just want to unlock and root your box?** Follow the step-by-step
> one-click guide in [`HOWTO.md`](HOWTO.md) — no compiler or build needed.
> Prefer a guided interface? Run `python3 ui.py` and use the local web UI.

Validated end-to-end on a clean, locked/green unit:

- locked/green (pre) -> TEE `READ_LOCK_STATE` = 1
- stage-6 ROP -> `TA_AVB_CMD_WRITE_LOCK_STATE` 1 -> 0 (verified via stage-5
  READ and a direct `read_state` probe: 0)
- reboot + factory reset -> `ro.boot.flash.locked=0`,
  `ro.boot.verifiedbootstate=orange`
- fastboot flash Magisk-patched `init_boot_a` -> reboot -> Magisk 31.1 root
  (`su -c id` -> uid 0, `u:r:magisk:s0`), SELinux Enforcing

## The chain

| # | Step | Where |
|---|---|---|
| 1 | Zero-permission app (targetSdk 34) calls `vendor.amlogic.hardware.systemcontrol@1.1::ISystemControl` | `poc/` stage 0-2 |
| 2 | `sysSSMWriteNTypes(0,16,...)` leaks stack canary + saved LR (systemcontrol PIE base); `sysSSMReadNTypes(0,<len>,0)` overflows a 4-byte stack local in `Cpq_SSMReadNTypes` | `poc/` stage 1-2 |
| 3 | ROP: `pop {r0..r6,pc}` -> `add r0,sp,#0x20 ; blx r3` -> `system@plt` — runs a shell command as uid 0 in `system_control` | `poc/` stage 3 |
| 4 | That domain can open `/dev/tee0`; ROP drives an OP-TEE session to the AVB TA (`023f8f1a-...`), `TA_AVB_CMD_WRITE_LOCK_STATE` = 0 | `poc/` stage 5-6 |
| 5 | Reboot -> `orange` unlocked (factory data reset required) | device UI |
| 6 | Patch stock `init_boot` with Magisk; `fastboot flash init_boot_a new-boot-31.1.img`; reboot; Magisk additional setup | `magisk/` |

Technical write-up: [`docs/EXPLOIT.md`](docs/EXPLOIT.md).
Full PoC runbook (ABI, payloads, stages 0-6): [`docs/RUNBOOK.md`](docs/RUNBOOK.md).

## One-click (no build)

Step-by-step end-user guide: [`HOWTO.md`](HOWTO.md) (setup, running the
script, what to do on the TV, troubleshooting, manual fallback).

Prefer a guided interface? Start the local single-file web UI instead of the
CLI (Python 3 stdlib only, binds `127.0.0.1`, opens your browser):

```bash
python3 ui.py
```

It shows the live device state (**LOCKED • NOT ROOTED** → **UNLOCKED • NOT
ROOTED** → **UNLOCKED + ROOTED**), walks through the TV-side steps, streams
the script output, and adds Continue/Cancel buttons. Cancel is cooperative and
never interrupts a fastboot flash.

### Bundled desktop app (macOS / Linux, no Python needed)

The `Package UI apps` GitHub Actions workflow builds self-contained bundles
(Python runtime, UI, `oneclick.sh`, `dist/` and platform-tools 37.0.3 all
inside): `ONN-4K-Pro-macOS-<arch>.zip` → **ONN 4K Pro.app**, and
`ONN-4K-Pro-Linux-x86_64.AppImage` / `.tar.gz`. See
[`packaging/README.md`](packaging/README.md) for build details. Windows is not
packaged (a fork can port the driver).

**macOS — allowing the unsigned app to run** (ad-hoc signed, not notarized;
first launch is blocked by Gatekeeper):

1. Unzip and right-click (Control-click) **ONN 4K Pro.app** → **Open** →
   confirm **Open** (only needed once), **or** remove the quarantine flag:

   ```bash
   xattr -dr com.apple.quarantine "/Applications/ONN 4K Pro.app"
   open "/Applications/ONN 4K Pro.app"
   ```

   (Use the real path if the app is in `~/Downloads` or elsewhere.) **or** on
   macOS 15+: try to open once, then **System Settings → Privacy & Security →
   Open Anyway**.

2. The app opens the local UI in your browser; use **Quit UI** in the page
   (or close the tab and wait for the idle timeout) to stop the server. Only
   bypass Gatekeeper for builds you trust.

**Linux:**

```bash
chmod +x ONN-4K-Pro-Linux-x86_64.AppImage
./ONN-4K-Pro-Linux-x86_64.AppImage
```

If FUSE is unavailable, use `--appimage-extract-and-run` or extract the
`.tar.gz` and run `./AppRun`.

### Optional: Sva Launcher

Install the latest [Sva Launcher](https://github.com/clay-36/Sva-launcher/releases)
release (third-party GPLv3 Android TV launcher) and optionally disable the
stock Google launcher:

```bash
./oneclick.sh launcher                           # latest release, verify digest, set as Home
./oneclick.sh --disable-stock-launcher launcher  # also disable the stock Google launcher
./oneclick.sh launcher-disable-stock             # disable stock later (Sva must be Home)
./oneclick.sh launcher-restore                   # re-enable stock launcher + make it Home
```

`launcher` queries the GitHub API for the latest release, verifies the APK
asset's SHA-256 digest, installs it over ADB, and sets `com.sva.launcher` as
the `android.app.role.HOME` holder. The stock launcher
(`com.google.android.apps.tv.launcherx` or older `com.google.android.tvlauncher`)
is disabled only after Sva is confirmed to be Home; it can be re-enabled with
`launcher-restore`. The bundled app's **Optional · Sva Launcher** card exposes
the same actions (including a “disable stock” checkbox). If an existing
`com.sva.launcher` is signed with a different key (e.g. a debug build), install
fails with `UPDATE_INCOMPATIBLE` — uninstall it first (this clears its settings).

### Optional: disable OTA updates

Keep the tested build from being patched or having root overwritten by an OTA:

```bash
./oneclick.sh ota-disable          # settings put global ota_disable_automatic_update 1
./oneclick.sh ota-enable           # set it back to 0
./oneclick.sh ota-status           # read the current value
./oneclick.sh --disable-ota root   # disable after a root/auto run
```

This sets Android's `ota_disable_automatic_update` preference (read back and
verified), which disables automatic **system-update scheduling**; manual system
updates remain available and app updates are a separate setting. It is
reversible. The guided UI has an **Optional · OTA updates** card with the same
toggle (state shown as enabled / disabled / default). A root fallback is used
if the shell cannot write the setting.

`dist/` ships the prebuilt artifacts so you do **not** need a compiler:

* `ssmpoc-teewrite-sdk34.apk` (stage 6 — the unlock write)
* `ssmpoc-tee-sdk34.apk` (stage 5 — lock-state read-back)
* `ssmpoc-leak-sdk34.apk`, `ssmpoc-info-sdk34.apk` (safe stage 1/0)
* `new-boot-31.1.img`, `new-boot-30.7.img` (Magisk-patched `init_boot`)
* `Magisk-v31.1.apk`

```bash
./oneclick.sh --net <device-ip>:5555 status    # read-only device state
./oneclick.sh --net <device-ip>:5555           # unlock if locked, then root
./oneclick.sh --net <device-ip>:5555 --variant 30.7 root
./oneclick.sh --force-root                     # reflash root even if already rooted
```

`./oneclick.sh` is idempotent on an already-unlocked/rooted device: it reports
the skipped steps and exits 0 without changing anything. Use
`./oneclick.sh --force-root` if you want to re-run the fastboot root flash on a
device where root is already present.

Requirements on the computer running it: `adb`, `fastboot` (Android
platform-tools) and a USB data cable for the fastboot flash step. The script
pauses for the two manual steps that cannot be scripted: choosing **factory
data reset** in recovery after the unlock reboot, and accepting the Magisk
superuser prompt / additional setup on the TV.

Don't have `adb`/`fastboot` installed? Fetch just the minimal official binaries
(pinned platform-tools 37.0.3, SHA-256 checked, ~17 MB macOS / ~10 MB Linux
download) into `./platform-tools`; `oneclick.sh` and `ui.py` pick them up
automatically:

```bash
curl -fsSL https://raw.githubusercontent.com/tlsnine/ONN-4K-Pro-Simple/main/packaging/fetch-platform-tools.sh | bash
```

Direct official archives: [macOS](https://dl.google.com/android/repository/platform-tools_r37.0.3-darwin.zip) ·
[Linux](https://dl.google.com/android/repository/platform-tools_r37.0.3-linux.zip).
See [`packaging/README.md`](packaging/README.md#minimal-adbfastboot-no-platform-tools-install-no-python-bundle).

## Repository layout

```
.
├── docs/
│   ├── EXPLOIT.md           # technical write-up of the vulnerability and chain
│   ├── RUNBOOK.md           # full PoC runbook: ABI, payloads, stages 0-6
│   └── FIX_VERIFICATION.md  # record of the stage-3 base fix
├── poc/
│   ├── build.sh / build_apk.sh
│   ├── src/                 # C++ client (all stages), JNI bridge, stage-5 payload builder
│   ├── tools/               # ABI/vtable decoder, payload parity check, verifiers
│   ├── reference/           # stage-5 ROP design + payload layout
│   ├── apk/                 # manifest template, debug keystore, visual UI Java
│   └── evidence/            # verification log, logcat captures, success screenshot
├── oneclick.sh              # one-click unlock + root driver (uses dist/)
├── DISCLAIMER.md            # PoC / own-device / no-warranty disclaimer (read first)
├── ui.py                    # optional local guided web UI wrapping oneclick.sh
├── packaging/               # PyInstaller app builds (macOS/Linux) + instructions
├── dist/                    # prebuilt APKs, patched init_boot images, Magisk APK
├── HOWTO.md                 # end-user guide for the one-click method
└── magisk/
    ├── patch.sh             # on-device boot_patch.sh wrapper
    ├── extract_magisk_tools.py
    └── README.md            # hashes, image build, fastboot steps
```

## Build

Requirements (Linux/macOS):

- Android NDK r27c sysroot + clang (NDK clang, or host clang cross-compiling
  to `armv7a-linux-androideabi34` with the NDK sysroot)
- `aapt2`, `zipalign`, `apksigner`, `javac`, `patchelf`, `curl`, `unzip`, `zip`
- extracted stock 15016191 vendor libraries (`trees/vendor/lib`) for linking

Exact setup is in `docs/RUNBOOK.md` §4. The build is driven from `poc/`:

```bash
cd poc
./build.sh
./build_apk.sh
```

Note: `build.sh` / `build_apk.sh` expect two sibling directories from the
original research workspace: `../poc_f01/` (the F-01 HIDL harness — AOSP
headers, NDK sysroot, and the `classes.dex`/`f01poc` base) and `../trees/`
(extracted stock 15016191 vendor libraries). Neither is included here.
`P1`, `F01_APK`, `SYSTEMCONTROL_LIB` and `SYSTEMCONTROL_BIN` environment
variables override the default paths.

The produced APKs (zero permissions, targetSdk 34, minSdk 30):

| APK | Purpose |
|---|---|
| `ssmpoc-info-sdk34.apk` | stage 0 — service / vtable resolution (read-only) |
| `ssmpoc-leak-sdk34.apk` | stage 1 — stack leak + restore (safe default) |
| `ssmpoc-overflow-canary-sdk34.apk` | stage 2 — canary-corrupt proof |
| `ssmpoc-overflow-lr-sdk34.apk` | stage 2 — LR-poison proof |
| `ssmpoc-rop-sdk34.apk` | stage 3 — ROP to `system(cmd)` as uid 0 |
| `ssmpoc-visual-sdk34.apk` | stage 3 with the green success screen |
| `ssmpoc-probe-sdk34.apk` | stage 4 — `/dev/tee0` + block reachability probe |
| `ssmpoc-tee-sdk34.apk` | stage 5 — AVB TA `READ_LOCK_STATE` |
| `ssmpoc-teewrite-sdk34.apk` | stage 6 — AVB TA `WRITE_LOCK_STATE` (locked unit only) |

## Usage (high level)

1. **Unlock** (from zero-permission app)
   - install `ssmpoc-teewrite-sdk34.apk` (stage 6) and launch its activity
   - verify lock state 0 (`ssmpoc-tee-sdk34.apk`, stage 5)
   - `adb reboot` -> on the recovery prompt choose **factory data reset**
   - finish setup; verify `ro.boot.verifiedbootstate=orange`
2. **Root**
   - use `new-boot-31.1.img` (or `new-boot-30.7.img`) — both built from the
     stock 15016191 `init_boot`
   - `adb reboot fastboot`; `fastboot getvar current-slot` (expect `a`);
     `fastboot flash init_boot_a new-boot-31.1.img`; `fastboot reboot`
   - install the Magisk app, accept the superuser prompt, finish additional
     setup

Safe stages (0/1) and every command are in `docs/RUNBOOK.md` §5.

## Bundle contents (`dist/`)

| File | Size | SHA-256 |
|---|---:|---|
| `ssmpoc-teewrite-sdk34.apk` (stage 6 unlock) | 972,267 | `dd290183bbde69291cd5c11e54397d711437a472c22e56d65e65e5dcaf0d88f3` |
| `ssmpoc-tee-sdk34.apk` (stage 5 read-back) | 972,267 | `1a1f9b4652ab9d6293f2f35f7bc77480fc7d4b080c2b93cca9a5634067f4c0c1` |
| `ssmpoc-leak-sdk34.apk` (stage 1 safe leak) | 935,403 | `c32c56405ae20207d912637c4732cc154872f66b77b184f3d2d9fa08c5988b3c` |
| `ssmpoc-info-sdk34.apk` (stage 0 info) | 939,499 | `5a797cae5994a6c0d45f96d73830e8d0a581c4b77020f77f9bc0dd5ffe0157d6` |
| `new-boot-31.1.img` (Magisk 31.1 patched init_boot) | 8,388,608 | `b36b76411ed68ac8b5b5484c752498648721ebbb2e302dfe47add5681b0a91fb` |
| `new-boot-30.7.img` (Magisk 30.7 patched init_boot) | 8,388,608 | `feccd746b9bc662535f78217c6e510f7ad6eae28e1183e90aef55e4e7f934acb` |
| `Magisk-v31.1.apk` | 10,679,283 | `89cefac0a318afa39fb3880c45c87b036c05bc1ebf02a7a715b7f8d7c26ac6e7` |

Not included: `stock-init_boot.img` (8,388,608; SHA-256
`070c7e2d1026a7f36320fdaab34c0eb07c8be550de3d2e388e5f26d7a6e6bce4`) must come
from your own device / OTA of build 15016191. `Magisk-v30.7.apk` (11,613,864;
`e0d32d2123532860f97123d927b1bb86c4e08e6fd8a48bfc6b5bee0afae9ebd5`) is from the
upstream Magisk release.

## Notes & caveats

- Tested on ROW `15016191` (`jarvis2_row`, bootloader `01.01.260304.134947`,
  slot `_a`). `systemcontrol`, `libpqcontrol` and the SELinux policy are
  byte-identical to `15640252` per the static review, but 15640252 was not
  live-tested.
- The unlock step wipes user data: after reboot the unit enters recovery
  ("Can't load Android system"); choose the factory data reset.
- Every ROP chain intentionally ends with a crash after the work is done
  (`init` restarts `systemcontrol` within ~1 s); the client restores
  `ssm_data` afterwards.
- Files left on a test device by the PoC: `/mnt/vendor/param/pq/{ssm_rop_proof,ssm_rop_proof_s4,tee_probe,tee_result}`
  and `/data/local/tmp/onn26-patch-*` (removable with root).

## References

- `onn-4k-pro-2026-unlock-root` (github.com/openensemble/onn-4k-pro-2026-unlock-root) —
  the validated unlock/root reference workflow.
- Magisk (github.com/topjohnwu/Magisk)

## License and disclaimer

Original code in this repository is **MIT licensed** — see [`LICENSE`](LICENSE).
Bundled or downloaded third-party software (`Magisk`, `Sva Launcher`, Android
platform-tools, vendor firmware images) remains under its own license and terms.
This is a **proof of concept for research on your own device, with no warranty**;
read [`DISCLAIMER.md`](DISCLAIMER.md) before use.