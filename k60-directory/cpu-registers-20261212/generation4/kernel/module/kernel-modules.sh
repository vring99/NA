#!/system/bin/sh
# Shared install/boot selection; kernel symbol CRCs remain the final ABI gate.

# Read only authenticated feature requirements; malformed or unavailable plans never authorize a KO load.
np_load_backend_plan() {
  NP_NEED_CPU=0 NP_NEED_GPU=0 NP_NEED_FILE_VIEW=0 NP_NEED_CPU_DIRECTORY=0 NP_PLAN_VERSION=
  NP_PLAN_OUTPUT=$("$NP_ID_STATUS" --boot-backends) || { echo backend_plan_unavailable; return 1; }
  NP_PLAN_SEEN=' '
  NP_PLAN_FIELDS=0
  while IFS='=' read -r NP_PLAN_KEY NP_PLAN_VALUE; do
    case "$NP_PLAN_SEEN" in *" $NP_PLAN_KEY "*) echo backend_plan_invalid; return 1 ;; esac
    case "$NP_PLAN_KEY=$NP_PLAN_VALUE" in
      backend_plan=1|backend_plan=2) NP_PLAN_VERSION=$NP_PLAN_VALUE ;;
      cpu=0|cpu=1) NP_NEED_CPU=$NP_PLAN_VALUE ;;
      gpu=0|gpu=1) NP_NEED_GPU=$NP_PLAN_VALUE ;;
      file_view=0|file_view=1) NP_NEED_FILE_VIEW=$NP_PLAN_VALUE ;;
      cpu_directory=0|cpu_directory=1) NP_NEED_CPU_DIRECTORY=$NP_PLAN_VALUE ;;
      *) echo backend_plan_invalid; return 1 ;;
    esac
    NP_PLAN_SEEN="$NP_PLAN_SEEN$NP_PLAN_KEY "
    NP_PLAN_FIELDS=$((NP_PLAN_FIELDS + 1))
  done <<EOF
$NP_PLAN_OUTPUT
EOF
  case "$NP_PLAN_VERSION:$NP_PLAN_FIELDS" in
    1:4) [ "$NP_NEED_CPU_DIRECTORY" = 0 ] || return 1 ;;
    2:5) ;;
    *) echo backend_plan_invalid; return 1 ;;
  esac
  [ "$NP_NEED_CPU_DIRECTORY" = 0 ] || [ "$NP_NEED_CPU" = 1 ] || { echo backend_plan_invalid; return 1; }
  [ "$NP_NEED_FILE_VIEW" = 1 ] || {
    [ "$NP_NEED_CPU" = 0 ] && [ "$NP_NEED_GPU" = 0 ] || { echo backend_plan_invalid; return 1; }
  }
  printf 'backend_plan cpu=%s gpu=%s file_view=%s cpu_directory=%s\n' "$NP_NEED_CPU" "$NP_NEED_GPU" "$NP_NEED_FILE_VIEW" "$NP_NEED_CPU_DIRECTORY"
}

# Initialize this boot's failure journal only from the owning boot entry, never during installation.
np_diagnostics_begin() (
  NP_LOGROOT=/data/nativeprofile-state/logs
  [ -d /data/nativeprofile-state ] && [ ! -L /data/nativeprofile-state ] && [ ! -L "$NP_LOGROOT" ] || return 0
  mkdir -p "$NP_LOGROOT" && chmod 0700 "$NP_LOGROOT" || return 0
  [ ! -L "$NP_LOGROOT/kernel-load-failures.log" ] || return 0
  : > "$NP_LOGROOT/kernel-load-failures.log"
)

# Record only final backend failures; a rejected candidate followed by a working ABI is not a failure.
np_diagnostics_failure() (
  NP_LOGROOT=/data/nativeprofile-state/logs
  [ -d "$NP_LOGROOT" ] && [ ! -L /data/nativeprofile-state ] && [ ! -L "$NP_LOGROOT" ] || return 0
  [ ! -L "$NP_LOGROOT/kernel-load-failures.log" ] || return 0
  NP_DIAG_BOOT=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null) || return 0
  printf '%s\tbackend=%s\treason=%s\n' "$NP_DIAG_BOOT" "$1" "$2" >> "$NP_LOGROOT/kernel-load-failures.log"
)

# Collect once after all boot attempts in the background; diagnostic errors never change backend exit codes.
np_diagnostics_finish() (
  NP_LOGROOT=/data/nativeprofile-state/logs
  [ -d "$NP_LOGROOT" ] && [ ! -L /data/nativeprofile-state ] && [ ! -L "$NP_LOGROOT" ] || return 0
  [ ! -L "$NP_LOGROOT/kernel-load-failures.log" ] && [ ! -L "$NP_LOGROOT/kernel-diagnostics.log" ] || return 0
  NP_DIAG_BOOT=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null) || return 0
  grep -F "$NP_DIAG_BOOT" "$NP_LOGROOT/kernel-load-failures.log" >/dev/null 2>&1 || return 0
  if [ ! -f "$MODDIR/kernel-diagnostics.sh" ] || [ -L "$MODDIR/kernel-diagnostics.sh" ]; then
    echo kernel_diagnostics_unavailable
    return 0
  fi
  echo 'kernel_diagnostics_scheduled=/data/nativeprofile-state/logs/kernel-load-failure.tar.gz'
  (timeout -k 5 240 sh "$MODDIR/kernel-diagnostics.sh" --on-boot > "$NP_LOGROOT/kernel-diagnostics.log" 2>&1) < /dev/null > /dev/null 2>&1 &
  return 0
)

# Select bundled candidates by kernel major/minor; optional Android metadata only refines known variants.
np_kernel_kmi() (
  NP_KERNEL=$(cat /proc/sys/kernel/osrelease) || return 1
  NP_KMI=
  if [ "$(uname -m)" = aarch64 ]; then
    case "$NP_KERNEL" in
      5.10.*-android13-*) NP_KMI=android13-5.10 ;;
      5.15.*-android14-*) NP_KMI=android14-5.15 ;;
      5.10|5.10.*|5.10-*|5.10+*) NP_KMI=android12-5.10 ;;
      5.15|5.15.*|5.15-*|5.15+*) NP_KMI=android13-5.15 ;;
      6.1|6.1.*|6.1-*|6.1+*) NP_KMI=android14-6.1 ;;
      6.6|6.6.*|6.6-*|6.6+*) NP_KMI=android15-6.6 ;;
      6.12|6.12.*|6.12-*|6.12+*) NP_KMI=android16-6.12 ;;
      6.18|6.18.*|6.18-*|6.18+*) NP_KMI=android17-6.18 ;;
    esac
  fi
  NP_GEN=
  case "$NP_KERNEL" in
    *-android[0-9]*-*)
      NP_REST=${NP_KERNEL#*-android}
      NP_ANDROID=${NP_REST%%-*}
      NP_GEN=${NP_REST#*-}
      NP_GEN=${NP_GEN%%-*}
      case "$NP_ANDROID" in ''|*[!0-9]*) NP_GEN= ;; esac
      case "$NP_GEN" in ''|*[!0-9]*) NP_GEN= ;; esac
      ;;
  esac
  printf '%s %s\n' "$NP_KMI" "$NP_GEN"
)

# List existing same-family artifacts once: reported generation, base build, then numeric alternatives.
np_backend_candidates() (
  NP_DIR=$1 NP_PREFIX=$2 NP_FAMILY=$3 NP_GENERATION=$4
  [ -n "$NP_FAMILY" ] || return 0
  NP_PREFERRED=
  if [ -n "$NP_GENERATION" ]; then
    NP_PREFERRED="$NP_DIR/$NP_PREFIX-$NP_FAMILY-$NP_GENERATION.ko"
    if [ -e "$NP_PREFERRED" ] || [ -L "$NP_PREFERRED" ]; then printf '%s\n' "$NP_PREFERRED"; fi
  fi
  NP_BASE="$NP_DIR/$NP_PREFIX-$NP_FAMILY.ko"
  if [ -e "$NP_BASE" ] || [ -L "$NP_BASE" ]; then printf '%s\n' "$NP_BASE"; fi
  for NP_CANDIDATE in "$NP_DIR/$NP_PREFIX-$NP_FAMILY-"*.ko; do
    [ -e "$NP_CANDIDATE" ] || [ -L "$NP_CANDIDATE" ] || continue
    [ "$NP_CANDIDATE" != "$NP_PREFERRED" ] || continue
    NP_SUFFIX=${NP_CANDIDATE#"$NP_DIR/$NP_PREFIX-$NP_FAMILY-"}
    NP_SUFFIX=${NP_SUFFIX%.ko}
    case "$NP_SUFFIX" in ''|*[!0-9]*) continue ;; esac
    printf '%s\n' "$NP_CANDIDATE"
  done
)

# Remove only other kernel families at install; no KO is loaded and authenticated checksum lists are kept.
np_prune_backend() (
  cd "$MODPATH" || return 1
  NP_DIR=$1 NP_PREFIX=$2
  [ -e "$NP_DIR" ] || return 0
  [ -d "$NP_DIR" ] && [ ! -L "$NP_DIR" ] || return 1
  NP_INFO=$(np_kernel_kmi) || { ui_print '无法读取当前内核，暂时保留内置 KO'; return 0; }
  NP_FAMILY=${NP_INFO%% *}
  NP_GENERATION=${NP_INFO#* }
  NP_KEEP=$(np_backend_candidates "$NP_DIR" "$NP_PREFIX" "$NP_FAMILY" "$NP_GENERATION")
  [ -n "$NP_FAMILY" ] || { ui_print "$NP_DIR 无法识别内核系列，保留内置 KO"; return 0; }
  [ -n "$NP_KEEP" ] || { ui_print "$NP_DIR 没有匹配候选，保留内置 KO"; return 0; }
  for NP_FILE in "$NP_DIR/$NP_PREFIX-"*.ko; do
    [ -e "$NP_FILE" ] || [ -L "$NP_FILE" ] || continue
    NP_RETAIN=0
    for NP_CANDIDATE in $NP_KEEP; do
      [ "$NP_FILE" != "$NP_CANDIDATE" ] || NP_RETAIN=1
    done
    if [ "$NP_RETAIN" = 1 ]; then
      [ -f "$NP_FILE" ] && [ ! -L "$NP_FILE" ] || return 1
    else
      rm -f -- "$NP_FILE" || return 1
    fi
  done
  ui_print "$NP_DIR 已保留 $NP_FAMILY 的兼容候选，开机由内核校验选择"
)

# Authenticate each candidate before loading; only ENOEXEC allows another same-family ABI attempt.
# On success NP_LOADED_KEY identifies the accepted artifact, not a claim that the backend is ready.
np_load_backend_impl() {
  NP_DIR=$1 NP_PREFIX=$2
  NP_LABEL=${NP_PREFIX#na_}
  NP_LOADED_KEY=
  [ -d "$NP_DIR" ] && [ ! -L "$NP_DIR" ] || return 2
  NP_INFO=$(np_kernel_kmi) || return 2
  NP_FAMILY=${NP_INFO%% *}
  NP_GENERATION=${NP_INFO#* }
  NP_CANDIDATES=$(np_backend_candidates "$NP_DIR" "$NP_PREFIX" "$NP_FAMILY" "$NP_GENERATION")
  [ -n "$NP_CANDIDATES" ] || { echo "${NP_LABEL}_unavailable"; return 2; }
  for NP_KO in $NP_CANDIDATES; do
    [ -f "$NP_KO" ] && [ ! -L "$NP_KO" ] || { echo "${NP_LABEL}_artifact_invalid"; return 3; }
    NP_RECORD=$(awk -v name="$NP_KO" '$2 == name { print; count++ } END { if (count != 1) exit 1 }' "ko/SHA256SUMS") || {
      echo "${NP_LABEL}_unsigned"
      return 3
    }
    printf '%s\n' "$NP_RECORD" | sha256sum -c - >/dev/null 2>&1 || { echo "${NP_LABEL}_hash_failed"; return 3; }
    printf 'kernel_backend_try=%s\n' "$NP_KO"
    case "$NP_PREFIX" in
      na_file_view) NP_REGISTERED_NAME=$NP_MODULE_FILE_VIEW; NP_PARAMETERS="device_name=$NP_DEVICE_FILE_VIEW" ;;
      na_namespace_verifier) NP_REGISTERED_NAME=$NP_MODULE_NAMESPACE; NP_PARAMETERS="device_name=$NP_DEVICE_NAMESPACE" ;;
      na_cpu_provider)
        NP_REGISTERED_NAME=$NP_MODULE_CPU; NP_PARAMETERS="control_name=$NP_CPU_CONTROL data_prefix=${NP_CPU_DATA_PREFIX}_"
        if "$NP_ID_STATUS" --cpu-content-view >/dev/null 2>&1; then
          NP_PARAMETERS="$NP_PARAMETERS managed_lifetime=1"
        fi ;;
      na_cpu_directory_model)
        [ -n "$NP_MODULE_CPU_DIRECTORY" ] && [ -n "$NP_DEVICE_CPU_DIRECTORY" ] || { echo installation_mapping_missing; return 3; }
        NP_REGISTERED_NAME=$NP_MODULE_CPU_DIRECTORY; NP_PARAMETERS="device_name=$NP_DEVICE_CPU_DIRECTORY" ;;
      *) echo backend_role_invalid; return 3 ;;
    esac
    [ -n "$NP_REGISTERED_NAME" ] || { echo installation_mapping_missing; return 3; }
    "$MODDIR/bin/na_insmod-arm64" --module-name "$NP_REGISTERED_NAME" --params "$NP_PARAMETERS" "$MODDIR/$NP_KO"
    NP_LOAD_EXIT=$?
    printf 'kernel_backend_exit=%s candidate=%s\n' "$NP_LOAD_EXIT" "$NP_KO"
    if [ "$NP_LOAD_EXIT" = 0 ]; then
      NP_LOADED_KEY=${NP_KO#"$NP_DIR/$NP_PREFIX-"}
      NP_LOADED_KEY=${NP_LOADED_KEY%.ko}
      return 0
    fi
    [ "$NP_LOAD_EXIT" = 8 ] || return "$NP_LOAD_EXIT"
  done
  echo "${NP_LABEL}_abi_unavailable"
  return 8
}

# Preserve the selector's original result and register final failures for the deferred read-only collector.
np_load_backend() {
  np_load_backend_impl "$@"
  NP_BACKEND_EXIT=$?
  case "$2" in
    na_cpu_provider) NP_FAILURE_GROUP=cpu-provider ;;
    na_file_view) NP_FAILURE_GROUP=file-view ;;
    na_namespace_verifier) NP_FAILURE_GROUP=namespace-verifier ;;
    na_cpu_directory_model) NP_FAILURE_GROUP=cpu-directory ;;
    *) NP_FAILURE_GROUP=$2 ;;
  esac
  [ "$NP_BACKEND_EXIT" = 0 ] || np_diagnostics_failure "$NP_FAILURE_GROUP" "load_exit=$NP_BACKEND_EXIT"
  return "$NP_BACKEND_EXIT"
}
