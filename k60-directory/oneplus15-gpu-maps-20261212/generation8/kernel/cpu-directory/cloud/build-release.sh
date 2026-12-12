#!/bin/sh
# Build the three paired backends with each pinned DDK and its unchanged ABI/CFI inputs.
set -eu
INPUT=${NA_DIRECTORY_SOURCE:?Exact allowlisted source root required}
KMI=${NA_DIRECTORY_KMI:?Exact matrix entry required}
case "$KMI" in
  android12-5.10) BRANCH=$KMI; CLANG=clang-r416183b; RUST= ;;
  android13-5.15) BRANCH=$KMI; CLANG=clang-r450784e; RUST= ;;
  android14-6.1) BRANCH=$KMI; CLANG=clang-r487747c; RUST= ;;
  android15-6.6) BRANCH=$KMI; CLANG=clang-r510928; RUST= ;;
  android16-6.12|android16-6.12-6) BRANCH=android16-6.12; CLANG=clang-r536225; RUST=rust-1.82.0 ;;
  android17-6.18) BRANCH=$KMI; CLANG=clang-r584948c; RUST=rust-1.91.1.p3 ;;
  *) echo unsupported_release_kmi; exit 2 ;;
esac
SOURCE=/opt/ddk/src/$BRANCH
KDIR=/opt/ddk/kdir/$BRANCH
OFFICIAL=0
case "$KMI" in
  android16-6.12|android16-6.12-6)
    SOURCE=${NA_DIRECTORY_ENV:?Original official GKI environment required}/common
    KDIR=$NA_DIRECTORY_ENV/out
    OFFICIAL=1
    ;;
esac
WORK=/work/na-universal/$KMI
OUTPUT=$INPUT/artifacts/$KMI
TOOLS=/opt/ddk/clang/$CLANG/bin
PATH=$TOOLS:/usr/bin:/bin
if [ -n "$RUST" ]; then PATH=$PATH:/opt/ddk/rust/$RUST/bin; fi
LD_LIBRARY_PATH=/opt/ddk/clang/$CLANG/lib:/opt/ddk/clang/$CLANG/lib64
LIBCLANG_PATH=/opt/ddk/clang/$CLANG/lib
[ -f "$LIBCLANG_PATH/libclang.so" ] || LIBCLANG_PATH=/opt/ddk/clang/$CLANG/lib64
KBUILD_GENDWARFKSYMS_STABLE=1
export PATH LD_LIBRARY_PATH LIBCLANG_PATH KBUILD_GENDWARFKSYMS_STABLE
mkdir -p "$OUTPUT" "$WORK/cpu-directory/kernel" "$WORK/cpu-provider" "$WORK/file-view"
cd "$INPUT"
sha256sum -c source-inputs.sha256 > "$OUTPUT/source-verification.txt"
cmp "abi/$KMI/kernel.config" "$KDIR/.config"
cmp "abi/$KMI/Module.symvers" "$KDIR/Module.symvers"
# Restore the reviewed upstream modpost implementation, retaining export and symbol ownership checks.
cp "abi/$KMI/modpost.c" "$SOURCE/scripts/mod/modpost.c"
grep -q '^[[:space:]]*check_exports(mod);' "$SOURCE/scripts/mod/modpost.c"
grep -q '^[[:space:]]*s->module = exp->module;' "$SOURCE/scripts/mod/modpost.c"
grep -q '^CONFIG_MODVERSIONS=y$' "$KDIR/.config"
grep -Eq '^CONFIG_CFI(_CLANG)?=y$' "$KDIR/.config"
sha256sum "$KDIR/.config" "$KDIR/Module.symvers" "$SOURCE/scripts/mod/modpost.c" > "$OUTPUT/abi-before.sha256"
for NAME in model.h model.c transaction.h transaction.c model-protocol.h; do
    cp "cpu-directory/$NAME" "$WORK/cpu-directory/$NAME"
done
for NAME in Makefile control.c model-core.c transaction-core.c filesystem.h filesystem.c router.h router.c; do
    cp "cpu-directory/kernel/$NAME" "$WORK/cpu-directory/kernel/$NAME"
done
cp cpu_provider_protocol.h "$WORK/"
cp cpu-provider/na_cpu_provider.c cpu-provider/Makefile "$WORK/cpu-provider/"
cp file-view/na_file_view.c file-view/na_file_view_protocol.h file-view/cpu-path.h \
    file-view/gpu-mapping-paths.h file-view/gpu-maps-format.h file-view/gpu-device-metadata.h file-view/Makefile "$WORK/file-view/"
find "$WORK" -type f ! -name 'compiled-inputs.sha256' -exec sha256sum {} \; > "$OUTPUT/compiled-inputs.sha256"
clang --version > "$OUTPUT/compiler.txt"
if [ "$OFFICIAL" = 0 ]; then
    if ! make -C "$KDIR" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- CC=clang LLVM=1 LLVM_IAS=1 \
        -j2 modules_prepare > "$OUTPUT/prepare.log" 2>&1; then
        cat "$OUTPUT/prepare.log"; exit 1
    fi
else
    printf '%s\n' "Using the unchanged prepared official GKI environment for $KMI" > "$OUTPUT/prepare.log"
fi
cp "$KDIR/include/generated/utsrelease.h" "$OUTPUT/utsrelease.h"
for GROUP in cpu-directory file-view cpu-provider; do
    OUT=$OUTPUT/$GROUP
    mkdir -p "$OUT"
    BUILD=$WORK/$GROUP
    [ "$GROUP" != cpu-directory ] || BUILD=$BUILD/kernel
    if [ "$OFFICIAL" = 1 ]; then
        if ! make -C "$SOURCE" O="$KDIR" M="$BUILD" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
            CC=clang LLVM=1 LLVM_IAS=1 KCFLAGS=-D__ANDROID_COMMON_KERNEL__ -j2 modules > "$OUT/build.log" 2>&1; then
            cat "$OUT/build.log"; exit 1
        fi
    else
        if ! make -C "$KDIR" M="$BUILD" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
            CC=clang LLVM=1 LLVM_IAS=1 -j2 modules > "$OUT/build.log" 2>&1; then
            cat "$OUT/build.log"; exit 1
        fi
    fi
    case "$GROUP" in
      cpu-directory) MODULE=na_cpu_directory_model; OBJECTS='control model-core transaction-core filesystem router' ;;
      file-view) MODULE=na_file_view; OBJECTS=na_file_view ;;
      cpu-provider) MODULE=na_cpu_provider; OBJECTS=na_cpu_provider ;;
    esac
    for NAME in $OBJECTS; do
        grep -E -- '-fsanitize=(kcfi|cfi)' "$BUILD/.$NAME.o.cmd"
    done > "$OUT/cfi-commands.txt"
    cp "$BUILD/$MODULE.ko" "$OUT/"
    cp "$BUILD/$MODULE.mod.c" "$OUT/"
    cp "$KDIR/.config" "$OUT/kernel.config"
    cp "$KDIR/Module.symvers" "$SOURCE/scripts/mod/modpost.c" "$OUT/"
    cp "$OUTPUT/compiler.txt" "$OUTPUT/prepare.log" "$OUTPUT/utsrelease.h" "$OUT/"
    cp "$OUTPUT/utsrelease.h" "$OUT/utsrelease.ddk.h"
    llvm-readelf --sections --symbols "$OUT/$MODULE.ko" > "$OUT/elf.txt"
done
sha256sum -c "$OUTPUT/abi-before.sha256"
sha256sum -c "$OUTPUT/compiled-inputs.sha256"
cmp "$OUTPUT/utsrelease.h" "$KDIR/include/generated/utsrelease.h"
printf 'NA_UNIVERSAL_BACKENDS_COMPILED=%s\n' "$KMI"
