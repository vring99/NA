#!/system/bin/sh
# Read the one authenticated mapping through native code; this file never stores another copy.
# Load only validated data into known variables; shell evaluation is never used.
np_load_install_names() {
    case "$(uname -m)" in
        aarch64) NP_ID_STATUS="$MODDIR/bin/nativeprofile-status-arm64" ;;
        armv7l|armv8l) NP_ID_STATUS="$MODDIR/bin/nativeprofile-status-armv7" ;;
        *) return 1 ;;
    esac
    NP_ID_OUTPUT=$("$NP_ID_STATUS" --install-names "$MODDIR") || return 1
    NP_INSTALL_ID= NP_MODULE_FILE_VIEW= NP_MODULE_CPU= NP_MODULE_NAMESPACE= NP_MODULE_SUSFS=
    NP_DEVICE_FILE_VIEW= NP_DEVICE_NAMESPACE= NP_DEVICE_SUSFS= NP_CPU_CONTROL= NP_CPU_DATA_PREFIX=
    NP_MODULE_CPU_DIRECTORY= NP_DEVICE_CPU_DIRECTORY=
    NP_ID_FIELDS=0
    while IFS='=' read -r NP_ID_KEY NP_ID_VALUE; do
        case "$NP_ID_VALUE" in ''|*[!a-z0-9]*) return 1 ;; esac
        case "$NP_ID_KEY" in
            install_id) NP_INSTALL_ID=$NP_ID_VALUE ;;
            module_file_view) NP_MODULE_FILE_VIEW=$NP_ID_VALUE ;;
            module_cpu_provider) NP_MODULE_CPU=$NP_ID_VALUE ;;
            module_namespace_verifier) NP_MODULE_NAMESPACE=$NP_ID_VALUE ;;
            module_susfs) NP_MODULE_SUSFS=$NP_ID_VALUE ;;
            device_file_view) NP_DEVICE_FILE_VIEW=$NP_ID_VALUE ;;
            device_namespace_verifier) NP_DEVICE_NAMESPACE=$NP_ID_VALUE ;;
            device_susfs) NP_DEVICE_SUSFS=$NP_ID_VALUE ;;
            cpu_control) NP_CPU_CONTROL=$NP_ID_VALUE ;;
            cpu_data_prefix) NP_CPU_DATA_PREFIX=$NP_ID_VALUE ;;
            module_cpu_directory) NP_MODULE_CPU_DIRECTORY=$NP_ID_VALUE ;;
            device_cpu_directory) NP_DEVICE_CPU_DIRECTORY=$NP_ID_VALUE ;;
            *) return 1 ;;
        esac
        NP_ID_FIELDS=$((NP_ID_FIELDS + 1))
    done <<NP_INSTALL_NAMES
$NP_ID_OUTPUT
NP_INSTALL_NAMES
    case "$NP_ID_FIELDS" in
        10) [ -z "$NP_MODULE_CPU_DIRECTORY$NP_DEVICE_CPU_DIRECTORY" ] || return 1 ;;
        12) [ "${#NP_MODULE_CPU_DIRECTORY}" = 22 ] && [ "${#NP_DEVICE_CPU_DIRECTORY}" = 22 ] || return 1 ;;
        *) return 1 ;;
    esac
    [ "${#NP_INSTALL_ID}" = 32 ] &&
        [ "${#NP_MODULE_FILE_VIEW}" = 12 ] && [ "${#NP_MODULE_CPU}" = 15 ] &&
        [ "${#NP_MODULE_NAMESPACE}" = 21 ] && [ "${#NP_MODULE_SUSFS}" = 15 ] &&
        [ "${#NP_DEVICE_FILE_VIEW}" = 12 ] && [ "${#NP_DEVICE_NAMESPACE}" = 21 ] &&
        [ "${#NP_DEVICE_SUSFS}" = 12 ] && [ "${#NP_CPU_CONTROL}" = 32 ] &&
        [ "${#NP_CPU_DATA_PREFIX}" = 12 ]
}
