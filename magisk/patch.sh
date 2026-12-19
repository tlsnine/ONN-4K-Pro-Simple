#!/system/bin/sh
cd /data/local/tmp/onn26-patch-4729a3b2 || exit 1
[ "$(id -u)" = 2000 ] || exit 2
export BOOTMODE=true
. ./util_functions.sh
TMPDIR=/data/local/tmp/onn26-patch-4729a3b2/work-tmp
mkdir "$TMPDIR" || exit 1
api_level_arch_detect
export SOURCEDMODE=true KEEPVERITY=true KEEPFORCEENCRYPT=true
export PATCHVBMETAFLAG=false RECOVERYMODE=false LEGACYSAR=false
. ./boot_patch.sh ./stock-init_boot.img
