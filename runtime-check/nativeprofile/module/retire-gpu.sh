#!/system/bin/sh
# Upgrade-only retirement. No APK install, library loading or system counter writes.
RETIRE_STATE=/data/nativeprofile-state/gpu-retirement
RETIRE_JOB=/data/adb/service.d/nativeprofile-gpu-runtime-cleanup.sh
RETIRE_PROC=/proc

# Accept only the historical content-addressed package namespace.
np_retire_package() {
  case "$1" in
    io.nativeprofile.gpu.runtime.h*) NP_ID=${1#io.nativeprofile.gpu.runtime.h} ;;
    io.nativeprofile.gpuredaction.runtime.h*) NP_ID=${1#io.nativeprofile.gpuredaction.runtime.h} ;;
    *) return 1 ;;
  esac
  [ "${#NP_ID}" = 20 ] || return 1
  case "$NP_ID" in *[!0-9a-f]*) return 1 ;; esac
}

# Validate a literal SHA-256 emitted by the signed Java verifier.
np_retire_hash() {
  [ "${#1}" = 64 ] || return 1
  case "$1" in *[!0-9a-f]*) return 1 ;; esac
}

# Only replace this module's known old or new deferred cleanup entry.
np_retire_job_owned() {
  [ ! -L "$RETIRE_JOB" ] || return 1
  [ -e "$RETIRE_JOB" ] || return 0
  [ -f "$RETIRE_JOB" ] || return 1
  grep -Eq '^exec sh /data/nativeprofile-state/gpu-runtime/cleanup.sh --prune-(uninstalled|auto)$|^exec sh /data/nativeprofile-state/gpu-retirement/cleanup.sh --boot /data/nativeprofile-state/gpu-retirement$' "$RETIRE_JOB"
}

# Keep retry assets in a private directory even if the main module is removed.
np_retire_schedule() {
  np_retire_job_owned || return 1
  [ ! -L "$RETIRE_STATE" ] && [ ! -L "$RETIRE_STATE/bin" ] || return 1
  (umask 077; mkdir -p "$RETIRE_STATE/bin") || return 1
  chown 0:0 "$RETIRE_STATE" "$RETIRE_STATE/bin" || return 1
  chmod 0700 "$RETIRE_STATE" "$RETIRE_STATE/bin" || return 1
  for NP_ASSET in cleanup.sh bin/nativeprofile-apps.dex; do
    NP_FROM=$0
    [ "$NP_ASSET" != bin/nativeprofile-apps.dex ] || NP_FROM="$RETIRE_MOD/bin/nativeprofile-apps.dex"
    NP_TO="$RETIRE_STATE/$NP_ASSET"
    [ ! -L "$NP_TO" ] && [ ! -e "$NP_TO.tmp.$$" ] && [ ! -L "$NP_TO.tmp.$$" ] || return 1
    (umask 077; cp "$NP_FROM" "$NP_TO.tmp.$$") || return 1
    chmod 0600 "$NP_TO.tmp.$$" && mv -f "$NP_TO.tmp.$$" "$NP_TO" || return 1
  done
  [ -d "${RETIRE_JOB%/*}" ] && [ ! -L "${RETIRE_JOB%/*}" ] || return 1
  [ ! -e "$RETIRE_JOB.tmp.$$" ] && [ ! -L "$RETIRE_JOB.tmp.$$" ] || return 1
  (umask 077; set -C; printf '%s\n' '#!/system/bin/sh' \
    'exec sh /data/nativeprofile-state/gpu-retirement/cleanup.sh --boot /data/nativeprofile-state/gpu-retirement' > "$RETIRE_JOB.tmp.$$") || return 1
  chmod 0700 "$RETIRE_JOB.tmp.$$" && mv -f "$RETIRE_JOB.tmp.$$" "$RETIRE_JOB"
}

# Locate the exact currently installed APK; reject split, missing and symlinked candidates.
np_retire_installed() {
  RETIRE_APK=$(pm path --user 0 "$1" 2>/dev/null | sed -n 's/^package://p')
  case "$RETIRE_APK" in /data/app/*/base.apk) ;; *) return 1 ;; esac
  case "$RETIRE_APK" in *'
'*) return 1 ;; esac
  [ -f "$RETIRE_APK" ] && [ ! -L "$RETIRE_APK" ]
}

# Return 0 only after complete inode-based checks find no live reader of the APK or its libraries.
np_retire_unused() (
  [ -d "$RETIRE_PROC/1" ] || return 2
  set -- "$RETIRE_APK"
  for NP_IMAGE in "${RETIRE_APK%/*}"/lib/*/*.so; do
    [ ! -e "$NP_IMAGE" ] || set -- "$@" "$NP_IMAGE"
  done
  NP_IDS=$(stat -c '%d %i' "$@") || return 2
  NP_IDS=$(printf '%s\n' "$NP_IDS" | tr '\n' ';') || return 2
  NP_UNREAD=$(awk -v ids="$NP_IDS" '
    BEGIN {
      n=split(ids,lines,";")
      for(i=1;i<=n;i++) {
        if(lines[i]=="") continue
        split(lines[i],k," "); d=k[1]
        major=int(d/256)%4096; minor=d%256+256*(int(d/1048576)%16777216)
        owned[sprintf("%02x:%02x",major,minor) "/" k[2]]=1
      }
      for(i=1;i<ARGC;i++) {
        if(ARGV[i] !~ /\/[1-9][0-9]*$/) continue
        path=ARGV[i] "/maps"
        while((rc=(getline row < path))>0) {
          split(row,f," ")
          if((tolower(f[4]) "/" f[5]) in owned) exit 1
        }
        close(path)
        if(rc<0) print ARGV[i]
      }
    }' "$RETIRE_PROC"/[0-9]*) || { [ "$?" = 1 ] && return 1; return 2; }
  for NP_PID in $NP_UNREAD; do [ ! -d "$NP_PID" ] || return 2; done
)

# Remove only the previous metadata helper's known job and receipt files after migration finishes.
np_retire_metadata_finish() {
  NP_OLD_JOB=/data/adb/service.d/nativeprofile-gpu-redaction-cleanup.sh
  NP_OLD_STATE=/data/nativeprofile-state/gpu-redaction
  [ ! -L "$NP_OLD_JOB" ] && [ ! -L "$NP_OLD_STATE" ] || return 1
  if [ -f "$NP_OLD_JOB" ]; then
    grep -Fxq 'exec sh /data/nativeprofile-state/gpu-redaction/cleanup.sh --prune' "$NP_OLD_JOB" || return 1
    rm -f -- "$NP_OLD_JOB" || return 1
  fi
  [ ! -e "$NP_OLD_STATE" ] || [ -d "$NP_OLD_STATE" ] || return 1
  [ ! -L "$NP_OLD_STATE/packages" ] && [ ! -L "$NP_OLD_STATE/cleanup.sh" ] || return 1
  for NP_OLD_RECORD in "$NP_OLD_STATE"/packages/*.conf; do
    [ -e "$NP_OLD_RECORD" ] || continue
    [ -f "$NP_OLD_RECORD" ] && [ ! -L "$NP_OLD_RECORD" ] || return 1
    NP_OLD_NAME=${NP_OLD_RECORD##*/}
    np_retire_package "${NP_OLD_NAME%.conf}" || return 1
    rm -f -- "$NP_OLD_RECORD" || return 1
  done
  [ ! -f "$NP_OLD_STATE/cleanup.sh" ] || rm -f -- "$NP_OLD_STATE/cleanup.sh" || return 1
  rmdir "$NP_OLD_STATE/packages" "$NP_OLD_STATE" 2>/dev/null || true
}

# Remove only this migration's known files after successful retirement.
np_retire_finish() {
  np_retire_metadata_finish || return 1
  np_retire_job_owned || return 1
  [ ! -e "$RETIRE_JOB" ] || rm -f -- "$RETIRE_JOB" || return 1
  for NP_ASSET in cleanup.sh bin/nativeprofile-apps.dex; do
    [ ! -L "$RETIRE_STATE/$NP_ASSET" ] || return 1
    [ ! -f "$RETIRE_STATE/$NP_ASSET" ] || rm -f -- "$RETIRE_STATE/$NP_ASSET" || return 1
  done
  rmdir "$RETIRE_STATE/bin" "$RETIRE_STATE" 2>/dev/null || true
}

# Authenticate both retired package families before PackageManager uninstall; never delete /data/app or alter Tango properties.
np_retire_main() {
  [ "$(id -u)" = 0 ] || return 1
  RETIRE_MOD=$2
  [ ! -L "$RETIRE_STATE" ] && [ ! -L "$RETIRE_STATE/bin" ] || return 1
  case "$1" in --migrate|--uninstall) ;; --boot)
    NP_ATTEMPT=0
    while [ -z "$(pm path android 2>/dev/null | sed -n 's/^package://p')" ]; do
      [ "$NP_ATTEMPT" -lt 30 ] || return 1
      NP_ATTEMPT=$((NP_ATTEMPT+1)); sleep 1
    done ;; *) return 2 ;;
  esac
  [ -f "$RETIRE_MOD/bin/nativeprofile-apps.dex" ] && [ ! -L "$RETIRE_MOD/bin/nativeprofile-apps.dex" ] || return 1
  np_retire_job_owned || return 1
  NP_CANDIDATES=$(pm list packages --user 0 io.nativeprofile.gpu 2>/dev/null) || {
    np_retire_schedule; return 1;
  }
  if [ -z "$NP_CANDIDATES" ]; then np_retire_finish; return $?; fi
  NP_VERIFIED=$(CLASSPATH="$RETIRE_MOD/bin/nativeprofile-apps.dex" /system/bin/app_process /system/bin \
    io.nativeprofile.apps.RetiredRuntimePackages) || { np_retire_schedule; return 1; }
  NP_REMOVED=0 NP_DEFERRED=0 NP_FAILED=0
  while read -r NP_PACKAGE NP_HASH NP_EXTRA; do
    [ -n "$NP_PACKAGE" ] || continue
    if ! np_retire_package "$NP_PACKAGE" || ! np_retire_hash "$NP_HASH" || [ -n "$NP_EXTRA" ]; then
      NP_FAILED=$((NP_FAILED+1)); continue
    fi
    if ! np_retire_installed "$NP_PACKAGE"; then NP_FAILED=$((NP_FAILED+1)); continue; fi
    if [ "$(sha256sum "$RETIRE_APK" | awk '{print $1}')" != "$NP_HASH" ]; then
      NP_FAILED=$((NP_FAILED+1)); continue
    fi
    if ! np_retire_unused; then NP_DEFERRED=$((NP_DEFERRED+1)); continue; fi
    # A final byte check binds uninstall to the same authenticated package after reader inspection.
    if [ "$(sha256sum "$RETIRE_APK" | awk '{print $1}')" != "$NP_HASH" ] ||
       ! pm uninstall "$NP_PACKAGE" >/dev/null; then
      NP_FAILED=$((NP_FAILED+1)); continue
    fi
    NP_LEFT=$(pm list packages --user 0 "$NP_PACKAGE" 2>/dev/null) || {
      NP_FAILED=$((NP_FAILED+1)); continue;
    }
    if printf '%s\n' "$NP_LEFT" | grep -Fxq "package:$NP_PACKAGE"; then
      NP_FAILED=$((NP_FAILED+1)); continue
    fi
    NP_REMOVED=$((NP_REMOVED+1))
  done <<NP_RETIRE_RECORDS
$NP_VERIFIED
NP_RETIRE_RECORDS
  printf 'legacy_gpu_retirement removed=%s deferred=%s errors=%s\n' "$NP_REMOVED" "$NP_DEFERRED" "$NP_FAILED"
  if [ "$NP_DEFERRED" -gt 0 ] || [ "$NP_FAILED" -gt 0 ]; then np_retire_schedule; return 1; fi
  np_retire_finish
}

[ "$#" = 2 ] || exit 2
np_retire_main "$@"
