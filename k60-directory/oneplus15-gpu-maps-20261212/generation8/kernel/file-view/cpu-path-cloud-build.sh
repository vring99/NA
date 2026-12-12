#!/bin/sh
# Compile the actual file-view path extension against the unmodified official generation-6 environment.
set -eu
NA_CPU_PATH_SOURCE=${NA_CPU_PATH_SOURCE:?Allowlisted source root required}
NA_CPU_PATH_ENV=${NA_CPU_PATH_ENV:?Verified official module environment required}
NA_CPU_PATH_WORK=/work/na-cpu-path-candidate
NA_CPU_PATH_OUTPUT=$NA_CPU_PATH_SOURCE/artifacts
mkdir -p "$NA_CPU_PATH_WORK" "$NA_CPU_PATH_OUTPUT"
cd "$NA_CPU_PATH_SOURCE"
sha256sum -c source-inputs.sha256 > "$NA_CPU_PATH_OUTPUT/source-verification.txt"
grep -q '^CONFIG_MODVERSIONS=y$' "$NA_CPU_PATH_ENV/out/.config"
grep -q '^CONFIG_CFI_CLANG=y$' "$NA_CPU_PATH_ENV/out/.config"
grep -q '^[[:space:]]*check_exports(mod);' "$NA_CPU_PATH_ENV/common/scripts/mod/modpost.c"
grep -q '^[[:space:]]*s->module = exp->module;' "$NA_CPU_PATH_ENV/common/scripts/mod/modpost.c"
sha256sum "$NA_CPU_PATH_ENV/out/.config" "$NA_CPU_PATH_ENV/out/Module.symvers" \
    "$NA_CPU_PATH_ENV/common/scripts/mod/modpost.c" "$NA_CPU_PATH_ENV/out/include/generated/utsrelease.h" \
    > "$NA_CPU_PATH_OUTPUT/abi-before.sha256"
for NA_CPU_PATH_FILE in na_file_view.c na_file_view_protocol.h cpu-path.h gpu-mapping-paths.h gpu-maps-format.h gpu-device-metadata.h; do
    cp "file-view/$NA_CPU_PATH_FILE" "$NA_CPU_PATH_WORK/$NA_CPU_PATH_FILE"
done
cp file-view/cpu-path-candidate.Makefile "$NA_CPU_PATH_WORK/Makefile"
PATH=/opt/ddk/clang/clang-r536225/bin:/opt/ddk/rust/rust-1.82.0/bin:$PATH
LD_LIBRARY_PATH=/opt/ddk/clang/clang-r536225/lib:/opt/ddk/clang/clang-r536225/lib64
export PATH LD_LIBRARY_PATH
clang --version > "$NA_CPU_PATH_OUTPUT/compiler.txt"
if ! make -C "$NA_CPU_PATH_ENV/common" O="$NA_CPU_PATH_ENV/out" M="$NA_CPU_PATH_WORK" \
    ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- CC=clang LLVM=1 LLVM_IAS=1 \
    KCFLAGS=-D__ANDROID_COMMON_KERNEL__ -j2 modules > "$NA_CPU_PATH_OUTPUT/kernel-build.log" 2>&1; then
    cat "$NA_CPU_PATH_OUTPUT/kernel-build.log"
    exit 1
fi
sha256sum -c "$NA_CPU_PATH_OUTPUT/abi-before.sha256"
grep -E -- '-fsanitize=(kcfi|cfi)' "$NA_CPU_PATH_WORK/.na_file_view.o.cmd" > "$NA_CPU_PATH_OUTPUT/cfi-command.txt"
cp "$NA_CPU_PATH_WORK/na_cpu_path_candidate.ko" "$NA_CPU_PATH_OUTPUT/"
cp "$NA_CPU_PATH_ENV/out/.config" "$NA_CPU_PATH_OUTPUT/kernel.config"
cp "$NA_CPU_PATH_ENV/out/Module.symvers" "$NA_CPU_PATH_OUTPUT/Module.symvers"
cp "$NA_CPU_PATH_ENV/out/include/generated/utsrelease.h" "$NA_CPU_PATH_OUTPUT/utsrelease.h"
llvm-readelf --sections --symbols "$NA_CPU_PATH_OUTPUT/na_cpu_path_candidate.ko" > "$NA_CPU_PATH_OUTPUT/elf.txt"
printf 'NA_CPU_PATH_KERNEL_COMPILED\n'
