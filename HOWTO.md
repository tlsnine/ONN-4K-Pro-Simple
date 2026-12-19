# How to: unlock + root with `oneclick.sh`

This is the short guide for the one-click route. You do **not** need to compile
anything — everything prebuilt is in `dist/`.

Tested target: 2026 **onn 4K Pro** (`jarvis2` / `jarvis2_row`), Android 14,
build **15016191**, slot **`_a`**. Build `15640252` is also accepted by the
script's fingerprint check but was not live-tested. Other builds / models are
not supported.

> [!WARNING]
> **Proof-of-concept research tool — use at your own risk on a device you own.**
> The unlock step **erases all data** (Android asks for a factory data reset),
> can **brick the device**, voids warranty, may break OTA updates and
> Widevine/DRM/streaming apps, and has security side effects. Not affiliated
> with onn., Walmart, Google, Amlogic, Magisk, or Sva Launcher. No warranty —
> read [`DISCLAIMER.md`](DISCLAIMER.md) first. Only commit to this on hardware
> you can afford to lose, and turn off Network debugging after setup.

---

## 1. What you need

- the 2026 onn 4K Pro box, on build `15016191`, active slot `_a`
- a computer (macOS or Linux) with **Android platform-tools** (`adb`, `fastboot`)
  - no install needed: from the repo folder run
    `curl -fsSL https://raw.githubusercontent.com/tlsnine/ONN-4K-Pro-Simple/main/packaging/fetch-platform-tools.sh | bash`
    — it downloads the minimal pinned binaries (~17 MB macOS / ~10 MB Linux)
    into `./platform-tools`, which `oneclick.sh` and `ui.py` detect automatically
  - or macOS: `brew install --cask android-platform-tools`
  - or download: <https://developer.android.com/tools/releases/platform-tools>
- a **USB data cable** (A-to-A or as appropriate for the onn's data USB port) —
  the root step needs `fastboot` over USB
- network or USB ADB working on the box

## 2. Prepare the device

1. On the TV: **Settings → Device Preferences → About → Build** — click it 7×
   to enable Developer options.
2. **Settings → Device Preferences → Developer options**:
   - enable **USB debugging**
   - enable **Network debugging** (if you plan to run via Wi-Fi)
3. Connect the box:
   - USB: plug the data cable into the onn's data-capable USB port and your
     computer; accept the **"Allow USB debugging?"** prompt on the TV
     (tick "Always allow").
   - or network: note the box IP, then
     `adb connect <ip>:5555` and accept the prompt on the TV.
4. Keep the USB cable connected for later — the script will reboot to
   `fastboot` and flash the patched `init_boot`.

## 3. Run the script

Unzip the bundle (or clone the repo) and from its folder:

```bash
cd ONN-4K-Pro-Simple
chmod +x oneclick.sh

# optional: see what the script sees (read-only)
./oneclick.sh --net 192.168.0.144:5555 status

# go: unlock if needed, then root
./oneclick.sh --net 192.168.0.144:5555
```

- With a single USB-attached device you can omit `--net`.
- Pick Magisk 31.1 (default) or 30.7: add `--variant 30.7`. Only the 31.1 app
  APK is bundled; for 30.7 place `Magisk-v30.7.apk` (or set `MAGISK_APK=...`)
  next to the script before running.
- Running it again is safe: it skips the unlock if the box is already orange
  and skips the root step if Magisk is already active.

### Guided UI (optional)

If you prefer a browser wizard over the terminal, run from the repo folder:

```bash
python3 ui.py
```

It opens a local page (`127.0.0.1`, Python 3 stdlib only). The page shows the
device state as **LOCKED • NOT ROOTED**, **UNLOCKED • NOT ROOTED**, or
**UNLOCKED + ROOTED**, walks through the TV steps above, streams the script
output, and gives you **Continue** buttons for the two manual prompts. A
**Cancel** button stops at the next safe checkpoint — it never interrupts a
`fastboot` flash. You still perform the same on-TV actions (Developer options,
factory data reset, Magisk setup) described below.

Prefer no Python/terminal at all? Use the bundled desktop app from the
repo's release artifacts (`ONN-4K-Pro-macOS-<arch>.zip` or
`ONN-4K-Pro-Linux-x86_64.AppImage`) — see
[`packaging/README.md`](packaging/README.md). On macOS the unsigned build
needs a one-time Gatekeeper allow:

- right-click **ONN 4K Pro.app** → **Open** → **Open**, or
- `xattr -dr com.apple.quarantine "/Applications/ONN 4K Pro.app"` then open,
  or (macOS 15+) try opening, then **System Settings → Privacy & Security →
  Open Anyway**.

### Optional: Sva Launcher (third-party home app)

After the device is prepared you can install the latest
[Sva Launcher](https://github.com/clay-36/Sva-launcher/releases) release and
optionally disable the stock Google launcher. In the guided UI use the
**Optional · Sva Launcher** card (tick “also disable stock Google launcher” if
wanted). From the CLI:

```bash
./oneclick.sh launcher                           # latest release, verify SHA-256, set as Home
./oneclick.sh --disable-stock-launcher launcher  # also disable the stock Google launcher
./oneclick.sh launcher-disable-stock             # disable stock launcher later
./oneclick.sh launcher-restore                   # re-enable stock Google launcher
```

The script downloads `app-release.apk` from the **latest** GitHub release,
verifies the digest returned by the GitHub API, installs it, and makes Sva the
default Home app. The stock Google launcher
(`com.google.android.apps.tv.launcherx`) is only disabled after Sva is confirmed
as the Home app, so you do not lose the home screen; `launcher-restore` brings
it back and sets it as Home again.

### Optional: disable OTA updates

To stop Android's automatic system-update scheduling (so a future OTA does not
patch the exploit or replace the patched `init_boot`):

```bash
./oneclick.sh ota-disable    # sets ota_disable_automatic_update=1 (verified)
./oneclick.sh ota-enable     # back to 0
./oneclick.sh ota-status     # check current value
./oneclick.sh --disable-ota root   # or combine with root/auto
```

Manual system updates remain available; app updates are separate. The guided
UI has an **Optional · OTA updates** card with the same toggle. The setting can
be reverted at any time.

## 4. What happens, and what you do on the TV

The script prints its progress; you only have to do a few things on screen.

### Unlock (only if the box is still locked/green)

1. Script installs the stage-6 app, launches it, and waits for the ROP to write
   lock state `1 -> 0` (about 30 s).
2. It re-checks the lock state with the stage-5 app and prints
   `SSM_RESULT stage=5 tee=read state=0 ...`.
3. It asks: `Press Enter to reboot the device…` — press Enter.
4. The TV reboots to the recovery screen:
   **"Can't load Android system — factory data reset required"**
   → choose **Factory data reset** (this wipes data) and confirm.
5. The box reboots into the Android TV setup wizard. Complete it.
   - When the **"Allow USB debugging?"** prompt appears (or after you
     re-enable Developer options → USB debugging), accept it.
   - If you used `--net`, the Wi-Fi network-debugging setting is cleared by
     the reset. The script retries the network connection and, if a USB ADB
     device appears, switches to it automatically — so plugging in USB (with
     USB debugging accepted) is enough, or re-enable Network debugging on the
     same IP:port.
6. Script waits for boot, then checks `verifiedbootstate`:
   it should print `UNLOCK CONFIRMED — device is orange/unlocked.`

### Root

7. Script runs `adb reboot fastboot`, waits for the USB fastboot device, checks
   `current-slot` = `a`, then `fastboot flash init_boot_a new-boot-31.1.img`
   and `fastboot reboot`.
8. After Android boots, the script installs the Magisk app.
9. On the TV: open **Magisk**, accept the **superuser request for Shell**, and
   finish the app's **"additional setup"** (it may ask for one more reboot).
10. Back in the terminal, press Enter. The script runs `su -c id` and prints
    `ROOT CONFIRMED: uid=0(root) ... context=u:r:magisk:s0`.

Done — the box is unlocked and rooted.

## 5. Troubleshooting

| Symptom | Fix |
|---|---|
| `no adb device found` | connect via USB or `adb connect <ip>:5555`; check Developer options → USB/Network debugging |
| `unauthorized` printed repeatedly | accept the **"Allow USB debugging?"** prompt on the TV (if it never shows: Developer options → Revoke USB debugging authorizations, reconnect) |
| `unsupported build fingerprint` | this bundle only supports build `15016191` / `15640252`; your box is different |
| `stage-6 run did not report` | `adb logcat -s SSMPOC:I` to see where it stopped; make sure the screen is on and the app was launched |
| `lock state did not become 0` | the TEE write did not take (rare). Reboot and try again; share the `SSM_TEE*` log lines |
| after factory reset the script waits forever | complete the TV setup wizard, then accept the ADB debugging prompt / re-enable Developer options + USB debugging (or network debugging on the same IP:port) |
| `fastboot device not found` | check the USB data cable is in the data-capable port, `fastboot devices` works, platform-tools installed |
| `unexpected current-slot 'b'` | this bundle targets slot `_a`; the script stops before flashing |
| `root check failed` | open the Magisk app on the TV, allow **Shell** under Superuser, finish additional setup, then re-run: `./oneclick.sh --net <ip>:5555 root` |

The script is idempotent: re-running skips stages that are already done
(unlocked, rooted).

## 6. Optional cleanup (after root)

The PoC leaves a few small files on the device; remove them with root:

```bash
adb shell su -c 'rm -rf /mnt/vendor/param/pq/ssm_rop_proof /mnt/vendor/param/pq/ssm_rop_proof_s4 \
  /mnt/vendor/param/pq/tee_probe /mnt/vendor/param/pq/tee_result /data/local/tmp/onn26-patch-*'
```

The unlock state is stored in the TEE and persists through reboot and factory
reset. Magisk root lives in the patched `init_boot` (`init_boot_a`).

## Manual fallback (if the script cannot be used)

```bash
# unlock (locked unit)
adb install -r dist/ssmpoc-teewrite-sdk34.apk
adb shell am start -n com.ssmpoc.teewrite/com.f01.poc.MainActivity
adb logcat -d -s SSMPOC:I | grep 'SSM_RESULT stage=6'
adb install -r dist/ssmpoc-tee-sdk34.apk
adb shell am start -n com.ssmpoc.tee/com.f01.poc.MainActivity
adb logcat -d -s SSMPOC:I | grep 'SSM_RESULT stage=5'      # expect state=0
adb reboot                                                   # then Factory data reset on TV

# root (after unlock + setup)
adb reboot fastboot
fastboot devices
fastboot getvar current-slot                                 # expect: a
fastboot flash init_boot_a dist/new-boot-31.1.img
fastboot reboot
adb install -r dist/Magisk-v31.1.apk                         # then allow Shell + finish setup on TV
adb shell su -c id                                           # uid=0(root) … u:r:magisk:s0
```