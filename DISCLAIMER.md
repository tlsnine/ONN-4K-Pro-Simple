# Disclaimer / Proof of Concept

**This repository is a security research proof of concept (PoC).** It is
provided for educational and research purposes only, to document and reproduce
a vulnerability chain on hardware that **you own**.

## Use at your own risk

- **Own device only.** Only run this on a device you personally own and are
  willing to lose. Do not use it on rented, leased, borrowed, employer-owned, or
  shared hardware, or on any device you are not authorised to modify.
- **High risk of bricking.** This performs an exploit against a vendor HIDL
  service and TEE, writes verified-boot lock state, reboots to recovery, and
  flashes `init_boot` over fastboot. A wrong build, wrong slot, interrupted
  flash, bad cable, or lost power can leave the TV unbootable. There is no
  warranty, guarantee, or unbrick service.
- **All user data is erased.** The unlock step triggers a factory data reset.
  Back up anything you care about first.
- **Warranty and OTA.** Unlocking, rooting, or modifying the boot image will
  almost certainly void the manufacturer's warranty, may break or block OTA
  updates (or OTA updates may restore the stock boot image and remove root),
  and may break DRM / Widevine L1 / Netflix / Play certification or other
  apps that rely on verified boot.
- **Security side effects.** Rooting and leaving network/USB debugging enabled
  weakens the device's security model. Turn off Network debugging (and USB
  debugging when not needed) after setup, and only install software you trust.
  Magisk or other root components can be dangerous if granted to untrusted apps.
- **Software is provided “as is”.** No express or implied warranty, including
  fitness for a particular purpose or non-infringement. The authors are not
  liable for any damage, data loss, bricked hardware, voided warranty, account
  loss, or other harm arising from use or misuse of this project, to the
  maximum extent permitted by law.
- **Legal compliance is your responsibility.** Depending on where you live and
  what you do with it, modifying firmware, bypassing verified boot, or
  distributing such tooling may be restricted by laws (including
  anti-circumvention rules, export controls) or terms of service. This project
  is not legal advice; consult a lawyer if unsure. Do not use it to circumvent
  protections for commercial gain or on hardware you do not own.
- **Responsible disclosure.** This is an uncoordinated PoC publishing a working
  exploit chain. If you are a vendor reading this, or you plan to distribute
  or commercialise it, please handle disclosure and legal review responsibly.
- **Third-party components.** Third-party software included or fetched by the
  project — e.g. Magisk (GPLv3), Sva Launcher (GPLv3), Android platform-tools
  (`adb`/`fastboot`, Google SDK terms / `NOTICE.txt`), vendor firmware images —
  remain under their own licenses and terms. The repository's MIT license
  applies only to the original code in this repository and does not override
  those terms. Stock `init_boot` images are the property of their respective
  owners.
- **Not affiliated.** This project is an independent research effort and is not
  affiliated with, endorsed by, or supported by onn., Walmart, Google,
  Amlogic, the Magisk project, or the Sva Launcher project. All trademarks are
  the property of their respective owners.
- **No support.** Issues may be answered on a best-effort basis by volunteers.
  There is no promise of fixes, compatibility, or support for new firmware
  versions. Supported target builds are limited to those listed in the README.
