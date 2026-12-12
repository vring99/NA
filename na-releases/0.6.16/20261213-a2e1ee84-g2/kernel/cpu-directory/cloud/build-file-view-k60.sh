#!/bin/sh
# Rebuild the matching original-inode CPU stream backend with the same unmodified K60 DDK ABI and classic CFI.
set -eu
INPUT=${NA_DIRECTORY_SOURCE:?Allowlisted source root required}
SOURCE=/opt/ddk/src/android12-5.10
KDIR=/opt/ddk/kdir/android12-5.10
WORK=/work/na-file-view-k60
OUTPUT=$INPUT/artifacts/file-view/android12-5.10
TOOLS=/opt/ddk/clang/clang-r416183b/bin
PATH=$TOOLS:/usr/bin:/bin
LD_LIBRARY_PATH=/opt/ddk/clang/clang-r416183b/lib:/opt/ddk/clang/clang-r416183b/lib64
export PATH LD_LIBRARY_PATH
mkdir -p "$WORK" "$OUTPUT"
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
for NAME in Makefile na_file_view.c na_file_view_protocol.h cpu-path.h gpu-mapping-paths.h gpu-maps-format.h gpu-device-metadata.h; do
    cp "file-view/$NAME" "$WORK/$NAME"
done
cp cpu-directory/cloud/build-file-view-k60.sh "$WORK/build-one.sh"
clang --version > "$OUTPUT/compiler.txt"
if ! make -C "$KDIR" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- CC=clang LLVM=1 LLVM_IAS=1 \
    -j2 modules_prepare > "$OUTPUT/prepare.log" 2>&1; then
    cat "$OUTPUT/prepare.log"
    exit 1
fi
cp "$KDIR/include/generated/utsrelease.h" "$OUTPUT/utsrelease.h"
cp "$OUTPUT/utsrelease.h" "$OUTPUT/utsrelease.ddk.h"
if ! make -C "$KDIR" M="$WORK" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
    CC=clang LLVM=1 LLVM_IAS=1 -j2 modules > "$OUTPUT/build.log" 2>&1; then
    cat "$OUTPUT/build.log"
    exit 1
fi
sha256sum -c "$OUTPUT/abi-before.sha256"
cmp "$OUTPUT/utsrelease.h" "$KDIR/include/generated/utsrelease.h"
grep -E -- '-fsanitize=cfi' "$WORK/.na_file_view.o.cmd" > "$OUTPUT/cfi-commands.txt"
for NAME in Makefile na_file_view.c na_file_view_protocol.h cpu-path.h gpu-mapping-paths.h gpu-maps-format.h gpu-device-metadata.h build-one.sh na_file_view.mod.c; do
    cp "$WORK/$NAME" "$OUTPUT/$NAME"
done
cp "$WORK/na_file_view.ko" "$OUTPUT/"
cp "$KDIR/.config" "$OUTPUT/kernel.config"
cp "$KDIR/Module.symvers" "$SOURCE/scripts/mod/modpost.c" "$OUTPUT/"
llvm-readelf --sections --symbols "$OUTPUT/na_file_view.ko" > "$OUTPUT/elf.txt"
cd "$OUTPUT"
sha256sum Makefile na_file_view.c na_file_view_protocol.h cpu-path.h build-one.sh na_file_view.mod.c \
    gpu-mapping-paths.h gpu-maps-format.h gpu-device-metadata.h \
    kernel.config Module.symvers modpost.c utsrelease.h > compiled-inputs.sha256
printf 'NA_K60_FILE_VIEW_COMPILED=android12-5.10\n'
