#!/system/bin/sh

# 保存有界同步结果，帮助区分版本读取失败与 TOML 更新失败；只写入阶段和退出码。
nativeprofile_omk_log() (
  umask 077
  NP_LOGDIR="$NP_STATE/logs"
  [ ! -L "$NP_LOGDIR" ] || return 0
  mkdir -p "$NP_LOGDIR" 2>/dev/null || return 0
  NP_LOG="$NP_LOGDIR/omk-sync.log"
  [ ! -L "$NP_LOG" ] || return 0
  if [ -f "$NP_LOG" ]; then
    NP_LOG_SIZE=$(wc -c < "$NP_LOG")
    if [ "$NP_LOG_SIZE" -ge 32768 ]; then mv -f "$NP_LOG" "$NP_LOG.1" 2>/dev/null || return 0; fi
  fi
  printf '%s %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$1" >> "$NP_LOG"
)

# 在开机阶段读取 SO 解密配置，并把目标安卓主版本同步到 OMK。
nativeprofile_sync_omk_at_boot() (
  NP_STATUS="$1"
  NP_OMK_MODULE="${2:-/data/adb/modules/oh_my_keymint}"
  NP_CONFIG="${3:-/data/misc/keystore/omk/config.toml}"
  NP_STATE="${4:-/data/nativeprofile-state}"
  NP_LOCK="$NP_STATE/.omk-sync.lock"

  [ -x "$NP_STATUS" ] && [ -d "$NP_OMK_MODULE" ] && [ -d "$NP_STATE" ] || return 0
  [ ! -e "$NP_OMK_MODULE/disable" ] && [ ! -e "$NP_OMK_MODULE/remove" ] || return 0
  mkdir "$NP_LOCK" 2>/dev/null || return 0
  trap 'rmdir "$NP_LOCK" 2>/dev/null' 0 1 2 3 15

  NP_ATTEMPT=0
  while [ "$NP_ATTEMPT" -lt 30 ] && [ ! -f "$NP_CONFIG" ]; do
    sleep 1
    NP_ATTEMPT=$((NP_ATTEMPT + 1))
  done
  [ -f "$NP_CONFIG" ] || { nativeprofile_omk_log 'config_unavailable'; return 0; }

  NP_OUTPUT="$("$NP_STATUS" --boot-omk-version 2>/dev/null)"
  NP_RESULT=$?
  if [ "$NP_RESULT" -ne 0 ]; then
    nativeprofile_omk_log "status_failed exit=$NP_RESULT"
    return 0
  fi
  NP_VERSION=
  while IFS= read -r NP_LINE; do
    case "$NP_LINE" in
      os_version=*) NP_VERSION=${NP_LINE#os_version=} ;;
    esac
  done <<EOF
$NP_OUTPUT
EOF
  case "$NP_VERSION" in
    auto) ;;
    ''|*[!0-9]*) nativeprofile_omk_log 'version_invalid'; return 0 ;;
  esac
  NP_VALUE="$NP_VERSION"
  [ "$NP_VERSION" = auto ] && NP_VALUE='"auto"'

  NP_BEFORE=$(sha256sum "$NP_CONFIG") || { nativeprofile_omk_log 'config_read_failed'; return 0; }
  NP_TMP=$(mktemp "$NP_CONFIG.tmp.XXXXXX") || { nativeprofile_omk_log 'config_stage_failed'; return 0; }
  trap 'rm -f "$NP_TMP" 2>/dev/null; rmdir "$NP_LOCK" 2>/dev/null' 0 1 2 3 15
  cp -p "$NP_CONFIG" "$NP_TMP" || { nativeprofile_omk_log 'config_copy_failed'; return 0; }
  NP_CONTEXT=$(ls -Zd "$NP_CONFIG" 2>/dev/null | awk '{print $1}')
  case "$NP_CONTEXT" in *:*:*) chcon "$NP_CONTEXT" "$NP_TMP" 2>/dev/null || { nativeprofile_omk_log 'config_context_failed'; return 0; } ;; esac
  awk -v value="$NP_VALUE" '
    /^[[:space:]]*\[/ {
      if (in_trust && !seen) print "os_version = " value
      in_trust = ($0 ~ /^[[:space:]]*\[trust\][[:space:]]*(#.*)?$/)
      if (in_trust && ++sections > 1) { bad = 1; exit 1 }
    }
    in_trust && /^[[:space:]]*os_version[[:space:]]*=/ {
      if (++seen > 1) { bad = 1; exit 1 }
      old = $0; sub(/^[^=]*=[[:space:]]*/, "", old)
      if (old !~ /^([0-9]+|"auto")[[:space:]]*(#.*)?$/) { bad = 1; exit 1 }
      comment = old; sub(/^[^#]*/, "", comment)
      if (comment != "") comment = " " comment
      prefix = $0; sub(/os_version.*/, "", prefix)
      print prefix "os_version = " value comment
      next
    }
    { print }
    END {
      if (bad || !sections) exit 1
      if (in_trust && !seen) print "os_version = " value
    }
  ' "$NP_CONFIG" > "$NP_TMP" || { nativeprofile_omk_log 'config_invalid'; return 0; }
  NP_AFTER=$(sha256sum "$NP_CONFIG") || { nativeprofile_omk_log 'config_read_failed'; return 0; }
  [ "$NP_BEFORE" = "$NP_AFTER" ] || { nativeprofile_omk_log 'config_changed_concurrently'; return 0; }
  if cmp -s "$NP_CONFIG" "$NP_TMP"; then nativeprofile_omk_log "already_current os_version=$NP_VERSION"; return 0; fi
  mv -f "$NP_TMP" "$NP_CONFIG" || { nativeprofile_omk_log 'config_publish_failed'; return 0; }
  NP_TMP=
  nativeprofile_omk_log "synced os_version=$NP_VERSION"
)

# Update only NA's marked RS rules; preserve manual entries and commit through a same-directory rename.
nativeprofile_sync_rs_at_boot() (
  NP_STATUS="$1"
  NP_RS_MODULE="${2:-/data/adb/modules/tricky_store}"
  NP_CONFIG="${3:-/data/adb/tricky_store/android_version.txt}"
  NP_STATE="${4:-/data/nativeprofile-state}"
  NP_MODE="${5:-sync}"
  [ -d "$NP_RS_MODULE" ] && [ -d "$NP_STATE" ] || return 0
  awk -F= '$1 == "name" { sub(/\r$/, "", $2); if ($2 == "TEESimulator-RS") found = 1 } END { exit !found }' \
    "$NP_RS_MODULE/module.prop" 2>/dev/null || return 0
  if [ -e "$NP_RS_MODULE/disable" ] || [ -e "$NP_RS_MODULE/remove" ]; then NP_MODE=clear; fi
  [ ! -L "$NP_CONFIG" ] && [ ! -L "${NP_CONFIG%/*}" ] || return 1
  [ -d "${NP_CONFIG%/*}" ] || return 0
  [ ! -e "$NP_CONFIG" ] || [ -f "$NP_CONFIG" ] || return 1
  NP_LOCK="$NP_STATE/.rs-version-sync.lock"
  NP_ATTEMPT=0
  until mkdir "$NP_LOCK" 2>/dev/null; do
    NP_ATTEMPT=$((NP_ATTEMPT + 1))
    [ "$NP_ATTEMPT" -lt 10 ] || return 1
    sleep 1
  done
  NP_TMP=
  trap 'rm -f "$NP_TMP" 2>/dev/null; rmdir "$NP_LOCK" 2>/dev/null' 0 1 2 3 15
  if [ "$NP_MODE" = clear ]; then
    NP_OUTPUT=rs_versions=1
  else
    [ -x "$NP_STATUS" ] || return 1
    NP_OUTPUT="$("$NP_STATUS" --boot-rs-versions)" || return 1
  fi
  NP_RULES=$(printf '%s\n' "$NP_OUTPUT" | awk '
    NR == 1 { if ($0 != "rs_versions=1") { bad = 1; exit 1 }; next }
    {
      if ($0 !~ /^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+=[1-9][0-9]?\.[0-9][0-9]?\.[0-9][0-9]?$/) { bad = 1; exit 1 }
      split($0, entry, "=")
      if (seen[entry[1]]++) { bad = 1; exit 1 }
      print
    }
    END { if (bad || !NR) exit 1 }
  ') || return 1
  NP_BEFORE=absent
  NP_SOURCE=/dev/null
  if [ -f "$NP_CONFIG" ]; then
    [ "$(wc -c < "$NP_CONFIG")" -le 65536 ] || return 1
    NP_BEFORE=$(sha256sum "$NP_CONFIG") || return 1
    NP_SOURCE="$NP_CONFIG"
  elif [ -z "$NP_RULES" ]; then
    return 0
  fi
  NP_TMP=$(mktemp "$NP_CONFIG.tmp.XXXXXX") || return 1
  if [ "$NP_BEFORE" != absent ]; then
    cp -p "$NP_CONFIG" "$NP_TMP" || return 1
    NP_CONTEXT=$(ls -Zd "$NP_CONFIG" 2>/dev/null | awk '{print $1}')
    case "$NP_CONTEXT" in *:*:*) chcon "$NP_CONTEXT" "$NP_TMP" 2>/dev/null || return 1 ;; esac
  else
    chmod 0644 "$NP_TMP" || return 1
  fi
  awk '
    { line = $0; sub(/\r$/, "", line) }
    line == "# BEGIN NativeProfile Android versions" {
      if (inside || blocks++) { bad = 1; exit 1 }
      inside = 1; next
    }
    line == "# END NativeProfile Android versions" {
      if (!inside) { bad = 1; exit 1 }
      inside = 0; next
    }
    !inside { print }
    END { if (bad || inside) exit 1 }
  ' "$NP_SOURCE" > "$NP_TMP" || return 1
  if [ -n "$NP_RULES" ]; then
    printf '%s\n%s\n%s\n' '# BEGIN NativeProfile Android versions' "$NP_RULES" \
      '# END NativeProfile Android versions' >> "$NP_TMP" || return 1
  fi
  [ "$(wc -c < "$NP_TMP")" -le 65536 ] || return 1
  [ ! -L "$NP_CONFIG" ] || return 1
  NP_AFTER=absent
  if [ -e "$NP_CONFIG" ]; then
    [ -f "$NP_CONFIG" ] || return 1
    NP_AFTER=$(sha256sum "$NP_CONFIG") || return 1
  fi
  [ "$NP_BEFORE" = "$NP_AFTER" ] || return 1
  if [ "$NP_BEFORE" != absent ] && cmp -s "$NP_CONFIG" "$NP_TMP"; then return 0; fi
  mv -f "$NP_TMP" "$NP_CONFIG" || return 1
  NP_TMP=
)

if [ "$1" = '--boot' ] || [ "$1" = '--clear-rs' ]; then
  NP_MODDIR=${0%/*}
  case "$(uname -m)" in
    aarch64) NP_STATUS="$NP_MODDIR/bin/nativeprofile-status-arm64" ;;
    armv7l|armv8l) NP_STATUS="$NP_MODDIR/bin/nativeprofile-status-armv7" ;;
    *) exit 0 ;;
  esac
  if [ "$1" = '--clear-rs' ]; then
    nativeprofile_sync_rs_at_boot "$NP_STATUS" /data/adb/modules/tricky_store \
      /data/adb/tricky_store/android_version.txt /data/nativeprofile-state clear
  else
    nativeprofile_sync_rs_at_boot "$NP_STATUS"
    NP_RS_RESULT=$?
    nativeprofile_sync_omk_at_boot "$NP_STATUS"
    exit "$NP_RS_RESULT"
  fi
fi
