# Bundled desktop apps (macOS + Linux) & minimal platform-tools

> **Proof-of-concept security research tool — use at your own risk on a device
> you own.** Unlocking erases all data, may brick the TV, voids warranty, and
> may break OTA/Widevine/DRM. Not affiliated with onn./Walmart/Google/Amlogic.
> Original code is MIT licensed with no warranty; see [`../DISCLAIMER.md`](../DISCLAIMER.md).
> Unsigned macOS builds require a one-time Gatekeeper bypass (below); only run
> artifacts you trust or built yourself.

## Minimal adb/fastboot (no platform-tools install, no Python bundle)

To use the CLI/UI from a clone without installing Android platform-tools, fetch
only the binaries into `./platform-tools`:

```bash
curl -fsSL https://raw.githubusercontent.com/tlsnine/ONN-4K-Pro-Simple/main/packaging/fetch-platform-tools.sh | bash
```

(or `bash packaging/fetch-platform-tools.sh` from the repo). It downloads the
pinned official platform-tools **37.0.3** archive (macOS ~17 MB, Linux ~10 MB),
verifies its SHA-256, and extracts only `adb`, `fastboot`, `lib64/` and
`NOTICE.txt` (~29 MB unpacked on macOS) into `./platform-tools`. `oneclick.sh`
and `ui.py` use `./platform-tools/adb` and `./platform-tools/fastboot`
automatically when present (explicit `ADB`/`FASTBOOT` env vars still win).

Direct official downloads (same pinned version):

- macOS: <https://dl.google.com/android/repository/platform-tools_r37.0.3-darwin.zip>
- Linux: <https://dl.google.com/android/repository/platform-tools_r37.0.3-linux.zip>

The self-contained apps below already include these minimal binaries (they add
about 12 MB compressed to the macOS zip); if you worry about size, use the
source/CLI route above instead of the bundled app.

## Bundled desktop apps (macOS + Linux)

The release artifacts are self-contained double-click apps built with
PyInstaller. They bundle **Python, the UI, `oneclick.sh`, `dist/`, and Android
platform-tools** (`adb`, `fastboot`, 37.0.3, with its `NOTICE.txt`), so the
user does not need Python or platform-tools installed. The app still uses the
system `bash` (present on macOS and Linux) to run `oneclick.sh`.

Windows is not packaged here; `oneclick.sh` depends on POSIX bash/awk/sed, so
a Windows port would need the driver rewritten (or WSL/Git Bash).

## Artifacts

| Platform | Artifact |
|---|---|
| macOS (arch of the build runner) | `ONN-4K-Pro-macOS-<arch>.zip` → `ONN 4K Pro.app` |
| Linux x86_64 | `ONN-4K-Pro-Linux-x86_64.AppImage` and `.tar.gz` |

Artifacts are produced by `.github/workflows/package.yml` (run it manually or
push a `v*` tag), or locally with:

```bash
python3 -m pip install pyinstaller
bash packaging/build.sh          # builds for the host OS
```

## macOS: allowing the unsigned app to run

These builds are **ad-hoc signed only** (no Apple Developer ID / notarization).
On first launch macOS Gatekeeper will block it with “Apple could not verify
‘ONN 4K Pro’ is free of malware” or “unidentified developer”. Allow it with
one of:

1. **Finder:** unzip, then right-click (Control-click) **ONN 4K Pro.app** →
   **Open** → confirm **Open** in the dialog. You only need to do this once.
2. **Terminal (remove quarantine):**

   ```bash
   xattr -dr com.apple.quarantine "/Applications/ONN 4K Pro.app"
   open "/Applications/ONN 4K Pro.app"
   ```

   (Adjust the path if the app is somewhere else, e.g. `~/Downloads/ONN 4K Pro.app`.)
3. **macOS 15+ System Settings:** try to open the app once, then go to
   **System Settings → Privacy & Security**, scroll to **Security**, click
   **Open Anyway** next to “ONN 4K Pro”, and authenticate.

Optional signature check:

```bash
codesign --verify --deep --strict "/Applications/ONN 4K Pro.app"
```

Only bypass Gatekeeper for a build you trust or built yourself. The app opens
the local UI in your default browser at `http://127.0.0.1:<random port>/`;
click **Quit UI** in the page (or close the browser tab and wait for the idle
timeout) to stop the local server.

## Linux

```bash
chmod +x ONN-4K-Pro-Linux-x86_64.AppImage
./ONN-4K-Pro-Linux-x86_64.AppImage
```

If FUSE is not available, either install `libfuse2` or run
`./ONN-4K-Pro-Linux-x86_64.AppImage --appimage-extract-and-run`, or extract the
`.tar.gz` and run `./AppRun`. Some file managers require enabling “Allow
executing text files” before double-clicking the AppImage.

## What gets bundled

- `ui.py` as a frozen executable (`sys._MEIPASS` resource resolution)
- `oneclick.sh`
- `dist/` (prebuilt APKs, patched `init_boot` images, Magisk APK)
- `platform-tools/{adb,fastboot,lib64,NOTICE.txt}` — preferred over PATH;
  override with `ADB` / `FASTBOOT` env vars if needed

`packaging/fetch-platform-tools.sh` verifies the downloaded zip against a
pinned SHA-256 before staging.
