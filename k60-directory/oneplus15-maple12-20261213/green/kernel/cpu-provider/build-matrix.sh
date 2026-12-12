#!/bin/sh
# Build one CPU provider in its original DDK with normal CRC and CFI checks.
set -eu
KMI=${1:?KMI required}
ROOT=${NA_CPU_DDK_ROOT:?Pinned prepared DDK root required}
INPUT=$(cd "$(dirname "$0")" && pwd)
case "$KMI" in
  android12-5.10) BRANCH=$KMI; CLANG=clang-r416183b; RUST= ;;
  android13-5.15) BRANCH=$KMI; CLANG=clang-r450784e; RUST= ;;
  android14-6.1) BRANCH=$KMI; CLANG=clang-r487747c; RUST= ;;
  android15-6.6) BRANCH=$KMI; CLANG=clang-r510928; RUST= ;;
  android16-6.12) BRANCH=$KMI; CLANG=clang-r536225; RUST=rust-1.82.0 ;;
  android16-6.12-6) BRANCH=android16-6.12; CLANG=clang-r536225; RUST=rust-1.82.0 ;;
  android17-6.18) BRANCH=$KMI; CLANG=clang-r584948c; RUST=rust-1.91.1.p3 ;;
  *) echo unsupported_file_view_kmi; exit 1 ;;
esac
test "$(readlink -f "$ROOT")" = "$ROOT"
WORK=$ROOT/work/na-matrix/$KMI
SOURCE=$ROOT/opt/ddk/src/$BRANCH
KDIR=$ROOT/opt/ddk/kdir/$BRANCH
MAKE_ARGS=
if [ "$KMI" = android16-6.12 ] || [ "$KMI" = android16-6.12-6 ]; then
    # Each generation retains its own pinned official GKI environment.
    SOURCE=$ROOT/work/na-matrix/$KMI/common
    KDIR=$ROOT/work/na-matrix/$KMI/out
    MAKE_ARGS="O=${KDIR#"$ROOT"} KCFLAGS=-D__ANDROID_COMMON_KERNEL__"
fi
test -f "$KDIR/.config" && test -f "$KDIR/Module.symvers"
test -x "$ROOT/opt/ddk/clang/$CLANG/bin/clang"
grep -q '^CONFIG_MODVERSIONS=y$' "$KDIR/.config"
grep -Eq '^CONFIG_CFI(_CLANG)?=y$' "$KDIR/.config"
grep -q '^[[:space:]]*check_exports(mod);' "$SOURCE/scripts/mod/modpost.c"
grep -q '^[[:space:]]*s->module = exp->module;' "$SOURCE/scripts/mod/modpost.c"
mkdir -p "$WORK/cpu-provider" "$ROOT/proc" "$ROOT/dev"
mountpoint -q "$ROOT/proc" || mount -t proc proc "$ROOT/proc"
mountpoint -q "$ROOT/dev" || mount --bind /dev "$ROOT/dev"
TOOLS=/opt/ddk/clang/$CLANG/bin
test -z "$RUST" || TOOLS="$TOOLS:/opt/ddk/rust/$RUST/bin"
TOOLS="$TOOLS:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
LIBDIR=/opt/ddk/clang/$CLANG/lib:/opt/ddk/clang/$CLANG/lib64
LIBCLANG_DIR=/opt/ddk/clang/$CLANG/lib
if [ ! -f "$ROOT$LIBCLANG_DIR/libclang.so" ]; then LIBCLANG_DIR=/opt/ddk/clang/$CLANG/lib64; fi
test -z "$RUST" || test -f "$ROOT$LIBCLANG_DIR/libclang.so"
mkdir -p "$WORK/cpu-provider"
for name in cpu-provider/na_cpu_provider.c cpu_provider_protocol.h cpu-provider/Makefile; do
    cmp -s "$INPUT/$name" "$WORK/$name" || cp "$INPUT/$name" "$WORK/$name"
done
cp "$INPUT/build-matrix.sh" "$WORK/cpu-provider/build-matrix.sh"
chroot "$ROOT" /opt/ddk/clang/$CLANG/bin/clang --version > "$WORK/compiler.txt"
MAKE_SOURCE=${SOURCE#"$ROOT"}
if [ -z "$MAKE_ARGS" ]; then MAKE_SOURCE=${KDIR#"$ROOT"}; fi
if [ "$KMI" = android16-6.12 ] || [ "$KMI" = android16-6.12-6 ]; then
    # The official bundle is already prepared for external modules; preserve its generated source/output headers.
    printf '%s\n' "Using pinned official GKI external-module environment for $KMI" > "$WORK/prepare.log"
else
    chroot "$ROOT" /usr/bin/env PATH="$TOOLS" LD_LIBRARY_PATH="$LIBDIR" LIBCLANG_PATH="$LIBCLANG_DIR" KBUILD_GENDWARFKSYMS_STABLE=1 \
        make -C "$MAKE_SOURCE" $MAKE_ARGS ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- CC=clang LLVM=1 LLVM_IAS=1 \
        -j2 modules_prepare > "$WORK/prepare.log" 2>&1 || { tail -n 40 "$WORK/prepare.log"; exit 1; }
fi
cp "$KDIR/include/generated/utsrelease.h" "$WORK/utsrelease.ddk.h"
SOURCE_RELEASE=
if [ -f "$SOURCE/include/generated/utsrelease.h" ] &&
   [ "$(readlink -f "$SOURCE/include/generated/utsrelease.h")" != "$(readlink -f "$KDIR/include/generated/utsrelease.h")" ]; then
    SOURCE_RELEASE=$SOURCE/include/generated/utsrelease.h
    cmp -s "$SOURCE_RELEASE" "$WORK/utsrelease.ddk.h"
fi
FAMILY=${BRANCH#*-}
PAD=$(printf '%0120d' 0 | tr 0 x)
cp "$WORK/utsrelease.ddk.h" "$WORK/utsrelease.h"
# Restore both generated copies even after a failed compile or signal.
restore_release_headers() {
    cp "$WORK/utsrelease.ddk.h" "$KDIR/include/generated/utsrelease.h"
    if [ -n "$SOURCE_RELEASE" ]; then cp "$WORK/utsrelease.ddk.h" "$SOURCE_RELEASE"; fi
}
trap restore_release_headers EXIT
trap 'exit 1' HUP INT TERM
cp "$WORK/utsrelease.h" "$KDIR/include/generated/utsrelease.h"
if [ -n "$SOURCE_RELEASE" ]; then cp "$WORK/utsrelease.h" "$SOURCE_RELEASE"; fi
chroot "$ROOT" /usr/bin/env PATH="$TOOLS" LD_LIBRARY_PATH="$LIBDIR" LIBCLANG_PATH="$LIBCLANG_DIR" KBUILD_GENDWARFKSYMS_STABLE=1 \
    make -C "$MAKE_SOURCE" $MAKE_ARGS M="${WORK#"$ROOT"}/cpu-provider" ARCH=arm64 \
    CROSS_COMPILE=aarch64-linux-gnu- CC=clang LLVM=1 LLVM_IAS=1 -j2 modules > "$WORK/build.log" 2>&1 || {
        tail -n 60 "$WORK/build.log"; exit 1;
    }
sha256sum "$WORK/cpu-provider/na_cpu_provider.c" "$WORK/cpu_provider_protocol.h" \
    "$WORK/cpu-provider/Makefile" "$WORK/cpu-provider/build-matrix.sh" "$WORK/cpu-provider/na_cpu_provider.ko" \
    "$KDIR/.config" "$KDIR/Module.symvers" "$SOURCE/scripts/mod/modpost.c" > "$WORK/provenance.txt"
OUTPUT=$ROOT/work/na-cpu-matrix/result/$KMI
mkdir -p "$OUTPUT"
cp "$WORK/cpu-provider/na_cpu_provider.ko" "$OUTPUT/"
cp "$WORK/cpu-provider/build-matrix.sh" "$OUTPUT/"
cp "$WORK/build.log" "$WORK/prepare.log" "$WORK/compiler.txt" "$WORK/provenance.txt" \
    "$WORK/utsrelease.h" "$WORK/utsrelease.ddk.h" "$OUTPUT/"
cp "$KDIR/.config" "$OUTPUT/kernel.config"
cp "$KDIR/Module.symvers" "$SOURCE/scripts/mod/modpost.c" "$OUTPUT/"
echo "CPU_RANDOM_MATRIX_BUILT=$KMI"
