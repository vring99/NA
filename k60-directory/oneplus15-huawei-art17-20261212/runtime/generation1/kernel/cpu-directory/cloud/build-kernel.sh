#!/bin/sh
# Compile the independent model using the original GKI config, symbol versions and CFI flags.
set -eu
NA_DIRECTORY_SOURCE=${NA_DIRECTORY_SOURCE:?Exact allowlisted source root required}
NA_DIRECTORY_KMI=${NA_DIRECTORY_KMI:?Exact KMI required}
NA_DIRECTORY_ENV=${NA_DIRECTORY_ENV:?Verified official environment required}
case "$NA_DIRECTORY_KMI" in android16-6.12|android16-6.12-6) ;; *) exit 2 ;; esac
NA_DIRECTORY_OUTPUT=$NA_DIRECTORY_SOURCE/artifacts/$NA_DIRECTORY_KMI
NA_DIRECTORY_WORK=/work/na-directory-model/$NA_DIRECTORY_KMI
mkdir -p "$NA_DIRECTORY_OUTPUT" "$NA_DIRECTORY_WORK/kernel"
cd "$NA_DIRECTORY_SOURCE"
sha256sum -c source-inputs.sha256 > "$NA_DIRECTORY_OUTPUT/source-verification.txt"
grep -q '^CONFIG_MODVERSIONS=y$' "$NA_DIRECTORY_ENV/out/.config"
grep -Eq '^CONFIG_CFI(_CLANG)?=y$' "$NA_DIRECTORY_ENV/out/.config"
grep -q '^[[:space:]]*check_exports(mod);' "$NA_DIRECTORY_ENV/common/scripts/mod/modpost.c"
grep -q '^[[:space:]]*s->module = exp->module;' "$NA_DIRECTORY_ENV/common/scripts/mod/modpost.c"
sha256sum "$NA_DIRECTORY_ENV/out/.config" "$NA_DIRECTORY_ENV/out/Module.symvers" \
    "$NA_DIRECTORY_ENV/common/scripts/mod/modpost.c" \
    "$NA_DIRECTORY_ENV/out/include/generated/utsrelease.h" > "$NA_DIRECTORY_OUTPUT/abi-before.sha256"
for NA_DIRECTORY_FILE in model.h model.c transaction.h transaction.c model-protocol.h; do
    cp "cpu-directory/$NA_DIRECTORY_FILE" "$NA_DIRECTORY_WORK/$NA_DIRECTORY_FILE"
done
for NA_DIRECTORY_FILE in Makefile control.c model-core.c transaction-core.c filesystem.h filesystem.c router.h router.c; do
    cp "cpu-directory/kernel/$NA_DIRECTORY_FILE" "$NA_DIRECTORY_WORK/kernel/$NA_DIRECTORY_FILE"
done
PATH=/opt/ddk/clang/clang-r536225/bin:/opt/ddk/rust/rust-1.82.0/bin:$PATH
LD_LIBRARY_PATH=/opt/ddk/clang/clang-r536225/lib:/opt/ddk/clang/clang-r536225/lib64
export PATH LD_LIBRARY_PATH
clang --version > "$NA_DIRECTORY_OUTPUT/compiler.txt"
if ! make -C "$NA_DIRECTORY_ENV/common" O="$NA_DIRECTORY_ENV/out" \
    M="$NA_DIRECTORY_WORK/kernel" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
    CC=clang LLVM=1 LLVM_IAS=1 KCFLAGS=-D__ANDROID_COMMON_KERNEL__ -j2 modules \
    > "$NA_DIRECTORY_OUTPUT/build.log" 2>&1; then
    cat "$NA_DIRECTORY_OUTPUT/build.log"
    exit 1
fi
sha256sum -c "$NA_DIRECTORY_OUTPUT/abi-before.sha256"
for NA_DIRECTORY_OBJECT in control model-core transaction-core filesystem router; do
    grep -E -- '-fsanitize=(kcfi|cfi)' "$NA_DIRECTORY_WORK/kernel/.$NA_DIRECTORY_OBJECT.o.cmd"
done > "$NA_DIRECTORY_OUTPUT/cfi-commands.txt"
cp "$NA_DIRECTORY_WORK/kernel/na_cpu_directory_model.ko" "$NA_DIRECTORY_OUTPUT/"
cp "$NA_DIRECTORY_ENV/out/.config" "$NA_DIRECTORY_OUTPUT/kernel.config"
cp "$NA_DIRECTORY_ENV/out/Module.symvers" "$NA_DIRECTORY_OUTPUT/Module.symvers"
cp "$NA_DIRECTORY_ENV/out/include/generated/utsrelease.h" "$NA_DIRECTORY_OUTPUT/utsrelease.h"
llvm-readelf --sections --symbols "$NA_DIRECTORY_OUTPUT/na_cpu_directory_model.ko" \
    > "$NA_DIRECTORY_OUTPUT/elf.txt"
printf 'NA_DIRECTORY_KERNEL_COMPILED=%s\n' "$NA_DIRECTORY_KMI"
