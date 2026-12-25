#!/bin/sh
# Build all four Generic Netlink NA kernel modules with each pinned DDK and unchanged ABI/CFI inputs.
set -eu
INPUT=${NA_GENL_SOURCE:?Source root required}
ABI_ROOT=${NA_GENL_ABI_ROOT:?ABI root required}
KMI=${NA_GENL_KMI:?KMI required}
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
    SOURCE=${NA_GENL_ENV:?Official GKI env required}/common
    KDIR=$NA_GENL_ENV/out
    OFFICIAL=1
    ;;
esac
WORK=/work/na-genl/$KMI
OUTPUT=$INPUT/artifacts/$KMI
TOOLS=/opt/ddk/clang/$CLANG/bin
PATH=$TOOLS:/usr/bin:/bin
if [ -n "$RUST" ]; then PATH=$PATH:/opt/ddk/rust/$RUST/bin; fi
LD_LIBRARY_PATH=/opt/ddk/clang/$CLANG/lib:/opt/ddk/clang/$CLANG/lib64
LIBCLANG_PATH=/opt/ddk/clang/$CLANG/lib
[ -f "$LIBCLANG_PATH/libclang.so" ] || LIBCLANG_PATH=/opt/ddk/clang/$CLANG/lib64
KBUILD_GENDWARFKSYMS_STABLE=1
export PATH LD_LIBRARY_PATH LIBCLANG_PATH KBUILD_GENDWARFKSYMS_STABLE

mkdir -p "$OUTPUT" "$WORK/file-view" "$WORK/namespace-verifier" "$WORK/cpu-provider" "$WORK/cpu-directory/kernel"
cd "$INPUT"
sha256sum -c source-inputs.sha256 > "$OUTPUT/source-verification.txt"
cmp "$ABI_ROOT/abi/$KMI/kernel.config" "$KDIR/.config"
cmp "$ABI_ROOT/abi/$KMI/Module.symvers" "$KDIR/Module.symvers"
cp "$ABI_ROOT/abi/$KMI/modpost.c" "$SOURCE/scripts/mod/modpost.c"
grep -q '^[[:space:]]*check_exports(mod);' "$SOURCE/scripts/mod/modpost.c"
grep -q '^[[:space:]]*s->module = exp->module;' "$SOURCE/scripts/mod/modpost.c"
grep -q '^CONFIG_MODVERSIONS=y$' "$KDIR/.config"
grep -Eq '^CONFIG_CFI(_CLANG)?=y$' "$KDIR/.config"
sha256sum "$KDIR/.config" "$KDIR/Module.symvers" "$SOURCE/scripts/mod/modpost.c" > "$OUTPUT/abi-before.sha256"

while read -r _hash rel; do
  [ -n "$rel" ] || continue
  mkdir -p "$(dirname "$WORK/$rel")"
  cp "$INPUT/$rel" "$WORK/$rel"
done < "$INPUT/source-inputs.sha256"

find "$WORK" -type f ! -name 'compiled-inputs.sha256' | sort | xargs sha256sum > "$OUTPUT/compiled-inputs.sha256"
clang --version > "$OUTPUT/compiler.txt"
if [ "$OFFICIAL" = 0 ]; then
  if ! make -C "$KDIR" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- CC=clang LLVM=1 LLVM_IAS=1 \
      -j2 modules_prepare > "$OUTPUT/prepare.log" 2>&1; then
    cat "$OUTPUT/prepare.log"; exit 1
  fi
else
  printf '%s\n' "Using pinned official GKI environment for $KMI" > "$OUTPUT/prepare.log"
fi
cp "$KDIR/include/generated/utsrelease.h" "$OUTPUT/utsrelease.h"

for GROUP in file-view namespace-verifier cpu-provider cpu-directory; do
  OUT=$OUTPUT/$GROUP
  mkdir -p "$OUT"
  BUILD=$WORK/$GROUP
  case "$GROUP" in
    file-view) MODULE=na_file_view; OBJECTS=na_file_view ;;
    namespace-verifier) MODULE=na_namespace_verifier; OBJECTS=na_namespace_verifier ;;
    cpu-provider) MODULE=na_cpu_provider; OBJECTS=na_cpu_provider ;;
    cpu-directory) MODULE=na_cpu_directory_model; BUILD=$BUILD/kernel; OBJECTS='control model-core transaction-core filesystem router' ;;
  esac
  if [ "$OFFICIAL" = 1 ]; then
    if ! make -C "$SOURCE" O="$KDIR" M="$BUILD" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
        CC=clang LLVM=1 LLVM_IAS=1 KCFLAGS=-D__ANDROID_COMMON_KERNEL__ -j2 modules > "$OUT/build.log" 2>&1; then
      echo "=== FAILED $GROUP ($KMI) ==="
      cat "$OUT/build.log"
      exit 1
    fi
  else
    if ! make -C "$KDIR" M="$BUILD" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
        CC=clang LLVM=1 LLVM_IAS=1 -j2 modules > "$OUT/build.log" 2>&1; then
      echo "=== FAILED $GROUP ($KMI) ==="
      cat "$OUT/build.log"
      exit 1
    fi
  fi
  for NAME in $OBJECTS; do
    grep -E -- '-fsanitize=(kcfi|cfi)' "$BUILD/.$NAME.o.cmd"
  done > "$OUT/cfi-commands.txt"
  cp "$BUILD/$MODULE.ko" "$OUT/"
  cp "$BUILD/$MODULE.mod.c" "$OUT/"
  cp "$OUTPUT/compiler.txt" "$OUTPUT/prepare.log" "$OUTPUT/utsrelease.h" "$OUT/"
  llvm-readelf --sections --symbols "$OUT/$MODULE.ko" > "$OUT/elf.txt"
  llvm-readobj --section-headers --needed-libs "$OUT/$MODULE.ko" > "$OUT/readobj.txt" 2>/dev/null || true
  # Check Generic Netlink + anon_inode + kobject_del symbols are present and misc_register is gone.
  grep -q 'genl_register_family' "$OUT/elf.txt"
  grep -q 'anon_inode_getfile' "$OUT/elf.txt"
  grep -q 'kobject_del' "$OUT/elf.txt"
  if grep -q 'misc_register' "$OUT/elf.txt"; then
    echo "UNEXPECTED misc_register in $MODULE ($KMI)"
    exit 1
  fi
  echo "OK: $GROUP ($MODULE.ko) on $KMI"
done
sha256sum -c "$OUTPUT/abi-before.sha256"
sha256sum -c "$OUTPUT/compiled-inputs.sha256"
cmp "$OUTPUT/utsrelease.h" "$KDIR/include/generated/utsrelease.h"
printf 'NA_GENL_ALL_FOUR_COMPILED=%s\n' "$KMI"
