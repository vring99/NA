#!/bin/sh
# Build only the scoped K60 candidate with the pinned 5.10 compiler and original ABI inputs.
set -eu
INPUT=${NA_DIRECTORY_SOURCE:?Allowlisted source root required}
SOURCE=/opt/ddk/src/android12-5.10
KDIR=/opt/ddk/kdir/android12-5.10
WORK=/work/na-directory-k60
OUTPUT=$INPUT/artifacts/android12-5.10
TOOLS=/opt/ddk/clang/clang-r416183b/bin
PATH=$TOOLS:/usr/bin:/bin
LD_LIBRARY_PATH=/opt/ddk/clang/clang-r416183b/lib:/opt/ddk/clang/clang-r416183b/lib64
export PATH LD_LIBRARY_PATH
mkdir -p "$OUTPUT" "$WORK/kernel"
cd "$INPUT"
sha256sum -c source-inputs.sha256 > "$OUTPUT/source-verification.txt"
cmp abi/kernel.config "$KDIR/.config"
cmp abi/Module.symvers "$KDIR/Module.symvers"
# Restore the original, checked-in modpost rather than use the DDK's relaxed export checks.
cp abi/modpost.c "$SOURCE/scripts/mod/modpost.c"
grep -q '^[[:space:]]*check_exports(mod);' "$SOURCE/scripts/mod/modpost.c"
grep -q '^[[:space:]]*s->module = exp->module;' "$SOURCE/scripts/mod/modpost.c"
grep -q '^CONFIG_MODVERSIONS=y$' "$KDIR/.config"
grep -q '^CONFIG_CFI_CLANG=y$' "$KDIR/.config"
grep -q '^CONFIG_LTO_CLANG_FULL=y$' "$KDIR/.config"
sha256sum "$KDIR/.config" "$KDIR/Module.symvers" "$SOURCE/scripts/mod/modpost.c" > "$OUTPUT/abi-before.sha256"
for NAME in model.h model.c transaction.h transaction.c model-protocol.h; do
    cp "cpu-directory/$NAME" "$WORK/$NAME"
done
for NAME in Makefile control.c model-core.c transaction-core.c filesystem.h filesystem.c router.h router.c; do
    cp "cpu-directory/kernel/$NAME" "$WORK/kernel/$NAME"
done
clang --version > "$OUTPUT/compiler.txt"
if ! make -C "$KDIR" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- CC=clang LLVM=1 LLVM_IAS=1 \
    -j2 modules_prepare > "$OUTPUT/prepare.log" 2>&1; then
    cat "$OUTPUT/prepare.log"
    exit 1
fi
cp "$KDIR/include/generated/utsrelease.h" "$OUTPUT/utsrelease.h"
if ! make -C "$KDIR" M="$WORK/kernel" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
    CC=clang LLVM=1 LLVM_IAS=1 -j2 modules > "$OUTPUT/build.log" 2>&1; then
    cat "$OUTPUT/build.log"
    exit 1
fi
sha256sum -c "$OUTPUT/abi-before.sha256"
cmp "$OUTPUT/utsrelease.h" "$KDIR/include/generated/utsrelease.h"
for NAME in control model-core transaction-core filesystem router; do
    grep -E -- '-fsanitize=(kcfi|cfi)' "$WORK/kernel/.$NAME.o.cmd"
done > "$OUTPUT/cfi-commands.txt"
cp "$WORK/kernel/na_cpu_directory_model.ko" "$OUTPUT/"
cp "$KDIR/.config" "$OUTPUT/kernel.config"
cp "$KDIR/Module.symvers" "$SOURCE/scripts/mod/modpost.c" "$OUTPUT/"
llvm-readelf --sections --symbols "$OUTPUT/na_cpu_directory_model.ko" > "$OUTPUT/elf.txt"
printf 'NA_K60_DIRECTORY_COMPILED=android12-5.10\n'
