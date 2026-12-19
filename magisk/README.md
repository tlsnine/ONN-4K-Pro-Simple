# Magisk-patched `init_boot` for build 15016191

Two patched images (8 MiB each, `init_boot_a`) are provided as separate files
so you can choose the Magisk version:

| File | Magisk | SHA-256 |
|---|---|---|
| `new-boot-31.1.img` | 31.1 (31100) | `b36b76411ed68ac8b5b5484c752498648721ebbb2e302dfe47add5681b0a91fb` |
| `new-boot-30.7.img` | 30.7 (30700) | `feccd746b9bc662535f78217c6e510f7ad6eae28e1183e90aef55e4e7f934acb` |

Both are built from the same stock image:

* `stock-init_boot.img` — stock 15016191 `init_boot` (8,388,608 bytes),
  SHA-256 `070c7e2d1026a7f36320fdaab34c0eb07c8be550de3d2e388e5f26d7a6e6bce4`

## How the images were built

1. Download the official Magisk APK (pinned hashes):
   - v31.1 `Magisk-v31.1.apk` — `89cefac0a318afa39fb3880c45c87b036c05bc1ebf02a7a715b7f8d7c26ac6e7`
   - v30.7 `Magisk-v30.7.apk` — `e0d32d2123532860f97123d927b1bb86c4e08e6fd8a48bfc6b5bee0afae9ebd5`
2. Extract the boot_patch tooling from the APK:
   ```bash
   python3 extract_magisk_tools.py Magisk-v31.1.apk tools-31.1
   ```
3. Push `tools-31.1`, `stock-init_boot.img` and `patch.sh` to a temp dir on the
   device (`/data/local/tmp/...`), then run:
   ```bash
   adb shell 'cd /data/local/tmp/<dir> && ASH_STANDALONE=1 ./busybox sh ./patch.sh'
   adb pull /data/local/tmp/<dir>/new-boot.img new-boot-31.1.img
   ```
4. Verify with `magiskboot` (in `tools-31.1`):
   ```
   magiskboot unpack new-boot.img
   magiskboot cpio ramdisk.cpio test          # rc=1 -> Magisk ramdisk
   magiskboot cpio ramdisk.cpio "extract .backup/.magisk config"
   ```
   Expected config: `KEEPVERITY=true`, `KEEPFORCEENCRYPT=true`,
   `RECOVERYMODE=false`, `VENDORBOOT=false`, `PREINITDEVICE=metadata`.

`patch.sh` runs:

```sh
#!/system/bin/sh
cd <remote> || exit 1
[ "$(id -u)" = 2000 ] || exit 2
export BOOTMODE=true
. ./util_functions.sh
TMPDIR=<remote>/work-tmp
mkdir "$TMPDIR" || exit 1
api_level_arch_detect
export SOURCEDMODE=true KEEPVERITY=true KEEPFORCEENCRYPT=true
export PATCHVBMETAFLAG=false RECOVERYMODE=false LEGACYSAR=false
. ./boot_patch.sh ./stock-init_boot.img
```

## Flashing

With the device unlocked (`ro.boot.verifiedbootstate=orange`) and connected via
USB data cable:

```bash
adb reboot fastboot
fastboot devices
fastboot getvar current-slot        # expect: a
fastboot flash init_boot_a new-boot-31.1.img
fastboot reboot
```

After boot: install the Magisk app (`Magisk-v31.1.apk`), accept the superuser
request for Shell, and finish the app's additional setup. Verify with:

```bash
adb shell su -c id        # uid=0(root) ... context=u:r:magisk:s0
```