#!/bin/sh
# Build the isolated feasibility backend or direct-syscall probe in the pinned arm64 DDK.
set -eu
KMI=${1:?KMI required}
ACTION=${2:-module}
ROOT=${NA_FILE_VIEW_DDK_ROOT:?Pinned prepared DDK root required}
INPUT=$(cd "$(dirname "$0")" && pwd)
case "$KMI" in android12-5.10) ;; *) echo unverified_file_view_kmi; exit 1 ;; esac
case "$ACTION" in module|probe) ;; *) echo invalid_build_action; exit 1 ;; esac
test "$(readlink -f "$ROOT")" = "$ROOT"
SOURCE=$ROOT/opt/ddk/src/$KMI
KDIR=$ROOT/opt/ddk/kdir/$KMI
WORK=$ROOT/work/na-file-view
TOOLS=/opt/ddk/clang/clang-r416183b/bin:/usr/bin:/bin
test -x "$ROOT/opt/ddk/clang/clang-r416183b/bin/clang"
test -f "$KDIR/Module.symvers"
grep -q '^CONFIG_MODVERSIONS=y$' "$KDIR/.config"
grep -q '^CONFIG_CFI_CLANG=y$' "$KDIR/.config"
mkdir -p "$WORK" "$ROOT/proc" "$ROOT/dev"
mountpoint -q "$ROOT/proc" || mount -t proc proc "$ROOT/proc"
mountpoint -q "$ROOT/dev" || mount --bind /dev "$ROOT/dev"
for file in na_file_view.c na_file_view_protocol.h cpu-path.h gpu-mapping-paths.h gpu-maps-format.h gpu-device-metadata.h probe.c Makefile build.sh; do
    cmp -s "$INPUT/$file" "$WORK/$file" || cp "$INPUT/$file" "$WORK/$file"
done
if [ "$ACTION" = probe ]; then
    if [ ! -f "$WORK/uapi/include/linux/types.h" ]; then
        chroot "$ROOT" /usr/bin/make -C /opt/ddk/kdir/$KMI ARCH=arm64 \
            headers_install INSTALL_HDR_PATH=/work/na-file-view/uapi > "$WORK/uapi.log" 2>&1 || {
                tail -n 30 "$WORK/uapi.log"; exit 1;
            }
    fi
    chroot "$ROOT" /usr/bin/env PATH="$TOOLS" clang --target=aarch64-linux-gnu \
        -ffreestanding -fno-builtin -nostdlib -static -fuse-ld=lld -O2 -Wall -Wextra -Werror \
        -I/work/na-file-view/uapi/include /work/na-file-view/probe.c -o /work/na-file-view/probe
    echo "FILE_VIEW_PROBE=$WORK/probe"
    exit 0
fi
# Reject the upstream DDK's relaxed modpost, rather than silently omitting CRC/export validation.
grep -q '^[[:space:]]*check_exports(mod);' "$SOURCE/scripts/mod/modpost.c"
grep -q '^[[:space:]]*s->module = exp->module;' "$SOURCE/scripts/mod/modpost.c"
RELEASE=${NA_FILE_VIEW_RELEASE:?Exact verified trial kernel release required}
case "$RELEASE" in 5.10.*-android12-9-*) ;; *) echo unverified_file_view_release; exit 1 ;; esac
case "$RELEASE" in *[!a-zA-Z0-9_.+-]*) echo invalid_release; exit 1 ;; esac
chroot "$ROOT" /usr/bin/env PATH="$TOOLS" make -C /opt/ddk/kdir/$KMI \
    ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- CC=clang LLVM=1 LLVM_IAS=1 -j2 modules_prepare \
    > "$WORK/prepare.log" 2>&1 || { tail -n 30 "$WORK/prepare.log"; exit 1; }
cp "$KDIR/include/generated/utsrelease.h" "$WORK/utsrelease.before.h"
SOURCE_RELEASE=
if [ -f "$SOURCE/include/generated/utsrelease.h" ] &&
    [ "$(readlink -f "$SOURCE/include/generated/utsrelease.h")" != "$(readlink -f "$KDIR/include/generated/utsrelease.h")" ]; then
    SOURCE_RELEASE=$SOURCE/include/generated/utsrelease.h
    cp "$SOURCE_RELEASE" "$WORK/source-utsrelease.before.h"
fi
# Restore only this task DDK's header copies, even on an interrupted build.
restore_headers() {
    cp "$WORK/utsrelease.before.h" "$KDIR/include/generated/utsrelease.h"
    if [ -n "$SOURCE_RELEASE" ]; then cp "$WORK/source-utsrelease.before.h" "$SOURCE_RELEASE"; fi
}
trap restore_headers EXIT
trap 'exit 1' HUP INT TERM
printf '#define UTS_RELEASE "%s"\n' "$RELEASE" > "$KDIR/include/generated/utsrelease.h"
if [ -n "$SOURCE_RELEASE" ]; then cp "$KDIR/include/generated/utsrelease.h" "$SOURCE_RELEASE"; fi
chroot "$ROOT" /usr/bin/env PATH="$TOOLS" make -C /opt/ddk/kdir/$KMI \
    M=/work/na-file-view ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- CC=clang LLVM=1 LLVM_IAS=1 -j2 modules \
    > "$WORK/build.log" 2>&1 || { tail -n 60 "$WORK/build.log"; exit 1; }
sha256sum "$WORK/na_file_view.c" "$WORK/na_file_view_protocol.h" "$WORK/cpu-path.h" "$WORK/Makefile" \
    "$WORK/gpu-mapping-paths.h" "$WORK/gpu-maps-format.h" "$WORK/gpu-device-metadata.h" \
    "$WORK/build.sh" "$WORK/na_file_view.ko" "$KDIR/Module.symvers" "$KDIR/.config" \
    "$SOURCE/scripts/mod/modpost.c" > "$WORK/provenance.txt"
echo "FILE_VIEW_MODULE=$WORK/na_file_view.ko"
