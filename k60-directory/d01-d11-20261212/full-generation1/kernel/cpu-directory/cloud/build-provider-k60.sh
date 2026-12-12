#!/bin/sh
# Build the optional managed provider in the original K60 DDK without changing cpuinfo contents or ABI checks.
set -eu
INPUT=${NA_DIRECTORY_SOURCE:?Allowlisted source root required}
SOURCE=/opt/ddk/src/android12-5.10
KDIR=/opt/ddk/kdir/android12-5.10
WORK=/work/na-provider-k60
OUTPUT=$INPUT/artifacts/cpu-provider/android12-5.10
TOOLS=/opt/ddk/clang/clang-r416183b/bin
PATH=$TOOLS:/usr/bin:/bin
LD_LIBRARY_PATH=/opt/ddk/clang/clang-r416183b/lib:/opt/ddk/clang/clang-r416183b/lib64
export PATH LD_LIBRARY_PATH
mkdir -p "$WORK/cpu-provider" "$OUTPUT"
cd "$INPUT"
sha256sum -c source-inputs.sha256 > "$OUTPUT/source-verification.txt"
cmp abi/kernel.config "$KDIR/.config"
cmp abi/Module.symvers "$KDIR/Module.symvers"
cp abi/modpost.c "$SOURCE/scripts/mod/modpost.c"
grep -q '^[[:space:]]*check_exports(mod);' "$SOURCE/scripts/mod/modpost.c"
grep -q '^[[:space:]]*s->module = exp->module;' "$SOURCE/scripts/mod/modpost.c"
grep -q '^CONFIG_MODVERSIONS=y$' "$KDIR/.config"
grep -q '^CONFIG_CFI_CLANG=y$' "$KDIR/.config"
grep -q '^CONFIG_LTO_CLANG_FULL=y$' "$KDIR/.config"
sha256sum "$KDIR/.config" "$KDIR/Module.symvers" "$SOURCE/scripts/mod/modpost.c" > "$OUTPUT/abi-before.sha256"
cp cpu_provider_protocol.h "$WORK/"
for NAME in Makefile na_cpu_provider.c; do
    cp "cpu-provider/$NAME" "$WORK/cpu-provider/$NAME"
done
cp cpu-directory/cloud/build-provider-k60.sh "$WORK/cpu-provider/build-one.sh"
clang --version > "$OUTPUT/compiler.txt"
if ! make -C "$KDIR" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- CC=clang LLVM=1 LLVM_IAS=1 \
    -j2 modules_prepare > "$OUTPUT/prepare.log" 2>&1; then
    cat "$OUTPUT/prepare.log"
    exit 1
fi
cp "$KDIR/include/generated/utsrelease.h" "$OUTPUT/utsrelease.h"
cp "$OUTPUT/utsrelease.h" "$OUTPUT/utsrelease.ddk.h"
if ! make -C "$KDIR" M="$WORK/cpu-provider" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
    CC=clang LLVM=1 LLVM_IAS=1 -j2 modules > "$OUTPUT/build.log" 2>&1; then
    cat "$OUTPUT/build.log"
    exit 1
fi
sha256sum -c "$OUTPUT/abi-before.sha256"
cmp "$OUTPUT/utsrelease.h" "$KDIR/include/generated/utsrelease.h"
grep -E -- '-fsanitize=cfi' "$WORK/cpu-provider/.na_cpu_provider.o.cmd" > "$OUTPUT/cfi-commands.txt"
for NAME in Makefile na_cpu_provider.c build-one.sh na_cpu_provider.mod.c; do
    cp "$WORK/cpu-provider/$NAME" "$OUTPUT/$NAME"
done
cp "$WORK/cpu_provider_protocol.h" "$WORK/cpu-provider/na_cpu_provider.ko" "$OUTPUT/"
cp "$KDIR/.config" "$OUTPUT/kernel.config"
cp "$KDIR/Module.symvers" "$SOURCE/scripts/mod/modpost.c" "$OUTPUT/"
llvm-readelf --sections --symbols "$OUTPUT/na_cpu_provider.ko" > "$OUTPUT/elf.txt"
cd "$OUTPUT"
sha256sum Makefile na_cpu_provider.c cpu_provider_protocol.h build-one.sh na_cpu_provider.mod.c \
    kernel.config Module.symvers modpost.c utsrelease.h > compiled-inputs.sha256
printf 'NA_K60_CPU_PROVIDER_COMPILED=android12-5.10\n'
