#!/bin/sh
set -eu
INPUT=${NA_FV_SOURCE:?Source root required}
ABI_ROOT=${NA_FV_ABI_ROOT:?ABI root required}
KMI=${NA_FV_KMI:?KMI required}
case "$KMI" in
  android12-5.10) BRANCH=$KMI; CLANG=clang-r416183b; RUST= ;;
  android13-5.15) BRANCH=$KMI; CLANG=clang-r450784e; RUST= ;;
  android14-6.1) BRANCH=$KMI; CLANG=clang-r487747c; RUST= ;;
  android15-6.6) BRANCH=$KMI; CLANG=clang-r510928; RUST= ;;
  android16-6.12|android16-6.12-6) BRANCH=android16-6.12; CLANG=clang-r536225; RUST=rust-1.82.0 ;;
  android17-6.18) BRANCH=$KMI; CLANG=clang-r584948c; RUST=rust-1.91.1.p3 ;;
  *) echo unsupported_kmi; exit 2 ;;
esac
SOURCE=/opt/ddk/src/$BRANCH
KDIR=/opt/ddk/kdir/$BRANCH
OFFICIAL=0
case "$KMI" in
  android16-6.12|android16-6.12-6)
    SOURCE=${NA_FV_ENV:?Official GKI env required}/common
    KDIR=$NA_FV_ENV/out
    OFFICIAL=1
    ;;
esac
WORK=/work/na-ko-0640/$KMI
OUTPUT=$INPUT/artifacts/$KMI
TOOLS=/opt/ddk/clang/$CLANG/bin
PATH=$TOOLS:/usr/bin:/bin
if [ -n "$RUST" ]; then PATH=$PATH:/opt/ddk/rust/$RUST/bin; fi
LD_LIBRARY_PATH=/opt/ddk/clang/$CLANG/lib:/opt/ddk/clang/$CLANG/lib64
LIBCLANG_PATH=/opt/ddk/clang/$CLANG/lib
[ -f "$LIBCLANG_PATH/libclang.so" ] || LIBCLANG_PATH=/opt/ddk/clang/$CLANG/lib64
KBUILD_GENDWARFKSYMS_STABLE=1
export PATH LD_LIBRARY_PATH LIBCLANG_PATH KBUILD_GENDWARFKSYMS_STABLE

mkdir -p "$OUTPUT/file-view" "$OUTPUT/cpu-directory" "$WORK/file-view" "$WORK/cpu-directory/kernel"
cd "$INPUT"
sha256sum -c source-inputs.sha256 > "$OUTPUT/source-verification.txt"
cmp "$ABI_ROOT/abi/$KMI/kernel.config" "$KDIR/.config"
cmp "$ABI_ROOT/abi/$KMI/Module.symvers" "$KDIR/Module.symvers"
cp "$ABI_ROOT/abi/$KMI/modpost.c" "$SOURCE/scripts/mod/modpost.c"
grep -q '^[[:space:]]*check_exports(mod);' "$SOURCE/scripts/mod/modpost.c"
grep -q '^[[:space:]]*s->module = exp->module;' "$SOURCE/scripts/mod/modpost.c"
grep -q '^CONFIG_MODVERSIONS=y$' "$KDIR/.config"
grep -Eq '^CONFIG_CFI(_CLANG)?=y$' "$KDIR/.config"

while read -r _hash rel; do
  [ -n "$rel" ] || continue
  mkdir -p "$(dirname "$WORK/$rel")"
  cp "$INPUT/$rel" "$WORK/$rel"
done < "$INPUT/source-inputs.sha256"

if [ "$OFFICIAL" = 0 ]; then
  make -C "$KDIR" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- CC=clang LLVM=1 LLVM_IAS=1 -j2 modules_prepare > "$OUTPUT/prepare.log" 2>&1
else
  printf '%s\n' "Using pinned official GKI environment for $KMI" > "$OUTPUT/prepare.log"
fi

# 1. Build na_file_view.ko
OUT_FV=$OUTPUT/file-view
BUILD_FV=$WORK/file-view
if [ "$OFFICIAL" = 1 ]; then
  make -C "$SOURCE" O="$KDIR" M="$BUILD_FV" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
    CC=clang LLVM=1 LLVM_IAS=1 KCFLAGS=-D__ANDROID_COMMON_KERNEL__ -j2 modules > "$OUT_FV/build.log" 2>&1 || { cat "$OUT_FV/build.log"; exit 1; }
else
  make -C "$KDIR" M="$BUILD_FV" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
    CC=clang LLVM=1 LLVM_IAS=1 -j2 modules > "$OUT_FV/build.log" 2>&1 || { cat "$OUT_FV/build.log"; exit 1; }
fi
grep -E -- '-fsanitize=(kcfi|cfi)' "$BUILD_FV/.na_file_view.o.cmd" > "$OUT_FV/cfi-commands.txt"
cp "$BUILD_FV/na_file_view.ko" "$OUT_FV/"
llvm-readelf --sections --symbols "$OUT_FV/na_file_view.ko" > "$OUT_FV/elf.txt"
grep -q 'genl_register_family' "$OUT_FV/elf.txt"
grep -q 'anon_inode_getfile' "$OUT_FV/elf.txt"
grep -q 'kobject_del' "$OUT_FV/elf.txt"
if grep -q 'misc_register' "$OUT_FV/elf.txt"; then echo "UNEXPECTED misc_register in fv"; exit 1; fi
echo "OK: na_file_view.ko on $KMI"

# 2. Build na_cpu_directory_model.ko
OUT_CD=$OUTPUT/cpu-directory
BUILD_CD=$WORK/cpu-directory/kernel
if [ "$OFFICIAL" = 1 ]; then
  make -C "$SOURCE" O="$KDIR" M="$BUILD_CD" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
    CC=clang LLVM=1 LLVM_IAS=1 KCFLAGS=-D__ANDROID_COMMON_KERNEL__ -j2 modules > "$OUT_CD/build.log" 2>&1 || { cat "$OUT_CD/build.log"; exit 1; }
else
  make -C "$KDIR" M="$BUILD_CD" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
    CC=clang LLVM=1 LLVM_IAS=1 -j2 modules > "$OUT_CD/build.log" 2>&1 || { cat "$OUT_CD/build.log"; exit 1; }
fi
grep -E -- '-fsanitize=(kcfi|cfi)' "$BUILD_CD/.router.o.cmd" > "$OUT_CD/cfi-commands.txt"
cp "$BUILD_CD/na_cpu_directory_model.ko" "$OUT_CD/"
llvm-readelf --sections --symbols "$OUT_CD/na_cpu_directory_model.ko" > "$OUT_CD/elf.txt"
grep -q 'genl_register_family' "$OUT_CD/elf.txt"
grep -q 'kobject_del' "$OUT_CD/elf.txt"
if grep -q 'misc_register' "$OUT_CD/elf.txt"; then echo "UNEXPECTED misc_register in cd"; exit 1; fi
echo "OK: na_cpu_directory_model.ko on $KMI"
