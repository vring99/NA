#!/bin/sh
# Use the original NA matrix builders inside their pinned compiler image.
set -eu
cd /workspace
NA_KMI=android16-6.12-6
NA_RESULT=/workspace/artifacts
mkdir -p "$NA_RESULT"

# Preserve successful outputs and failure logs while keeping the caller's exit status.
collect_results() {
    for NA_KIND in cpu file-view; do
        if [ "$NA_KIND" = cpu ]; then
            NA_BUILD_WORK=/work/na-matrix/$NA_KMI
            NA_BUILD_RESULT=/work/na-cpu-matrix/result/$NA_KMI
        else
            NA_BUILD_WORK=/work/na-file-view-matrix/$NA_KMI
            NA_BUILD_RESULT=/work/na-file-view-matrix/result/$NA_KMI
        fi
        mkdir -p "$NA_RESULT/$NA_KIND"
        if [ -d "$NA_BUILD_RESULT" ]; then cp -a "$NA_BUILD_RESULT/." "$NA_RESULT/$NA_KIND/"; fi
        for NA_LOG in build.log prepare.log compiler.txt; do
            if [ -f "$NA_BUILD_WORK/$NA_LOG" ]; then cp "$NA_BUILD_WORK/$NA_LOG" "$NA_RESULT/$NA_KIND/"; fi
        done
    done
}
trap 'NA_BUILD_STATUS=$?; collect_results; exit "$NA_BUILD_STATUS"' EXIT
case "${NA_COMPONENT:?Build component required}" in
    both|cpu|file-view) ;;
    *) printf 'Unsupported component\n' >&2; exit 2 ;;
esac
sha256sum -c ci/source-inputs.sha256
sha256sum /work/na-matrix/$NA_KMI/out/.config /work/na-matrix/$NA_KMI/out/Module.symvers \
    /work/na-matrix/$NA_KMI/common/scripts/mod/modpost.c \
    /work/na-matrix/$NA_KMI/out/include/generated/utsrelease.h > "$NA_RESULT/abi-before.sha256"
if [ "$NA_COMPONENT" = both ] || [ "$NA_COMPONENT" = cpu ]; then
    NA_CPU_DDK_ROOT=/ sh /workspace/src/build-matrix.sh "$NA_KMI"
    grep -E -- '-fsanitize=(kcfi|cfi)' /work/na-matrix/$NA_KMI/cpu-provider/.na_cpu_provider.o.cmd \
        > "$NA_RESULT/cpu-cfi-command.txt"
fi
if [ "$NA_COMPONENT" = both ] || [ "$NA_COMPONENT" = file-view ]; then
    NA_FILE_VIEW_DDK_ROOT=/ sh /workspace/src/file-view/build-matrix.sh "$NA_KMI"
    grep -E -- '-fsanitize=(kcfi|cfi)' /work/na-file-view-matrix/$NA_KMI/file-view/.na_file_view.o.cmd \
        > "$NA_RESULT/file-view-cfi-command.txt"
fi
sha256sum -c "$NA_RESULT/abi-before.sha256"
collect_results
(cd "$NA_RESULT" && find cpu file-view -type f -name '*.ko' -exec sha256sum {} \;) > "$NA_RESULT/modules.sha256"
test -s "$NA_RESULT/modules.sha256"
printf 'NA_CLOUD_KERNEL_BUILD_VERIFIED\n'

