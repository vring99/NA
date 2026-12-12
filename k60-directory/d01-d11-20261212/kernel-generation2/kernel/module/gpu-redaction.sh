#!/system/bin/sh
# The normal package manager owns callback images. No executable mappings are renamed or concealed.
NP_R_STATE=/data/nativeprofile-state/gpu-redaction
NP_R_JOB=/data/adb/service.d/nativeprofile-gpu-redaction-cleanup.sh
NP_R_PROC=/proc

# Accept only this component's exact content-addressed package namespace.
np_redaction_package() {
  case "$1" in io.nativeprofile.gpuredaction.runtime.h*) NP_R_ID=${1#io.nativeprofile.gpuredaction.runtime.h} ;; *) return 1 ;; esac
  [ "${#NP_R_ID}" = 20 ] || return 1
  case "$NP_R_ID" in *[!0-9a-f]*) return 1 ;; esac
}

# Accept a literal SHA-256 without interpreting any configuration as shell code.
np_redaction_hash() {
  [ "${#1}" = 64 ] || return 1
  case "$1" in *[!0-9a-f]*) return 1 ;; esac
}

# Read exactly four unique values from a bounded root-owned immutable record.
np_redaction_conf() {
  [ -f "$1" ] && [ ! -L "$1" ] || return 1
  [ "$(stat -c %u "$1")" = 0 ] && [ "$(stat -c %s "$1")" -lt 1024 ] || return 1
  NP_R_MODE=$(stat -c %a "$1") || return 1
  # Android mksh may parse leading-zero arithmetic as decimal; inspect the actual octal digits instead.
  case "$NP_R_MODE" in ''|*[!0-7]*|*[2367][0-7]|*[0-7][2367]) return 1 ;; esac
  NP_R_PACKAGE= NP_R_APK= NP_R_ARM64= NP_R_ARMV7= NP_R_COUNT=0
  while IFS='=' read -r NP_R_KEY NP_R_VALUE; do
    case "$NP_R_KEY" in
      REDACTION_PACKAGE) [ -z "$NP_R_PACKAGE" ] && np_redaction_package "$NP_R_VALUE" || return 1; NP_R_PACKAGE=$NP_R_VALUE ;;
      REDACTION_APK_SHA256) [ -z "$NP_R_APK" ] && np_redaction_hash "$NP_R_VALUE" || return 1; NP_R_APK=$NP_R_VALUE ;;
      REDACTION_ARM64_SHA256) [ -z "$NP_R_ARM64" ] && np_redaction_hash "$NP_R_VALUE" || return 1; NP_R_ARM64=$NP_R_VALUE ;;
      REDACTION_ARMV7_SHA256) [ -z "$NP_R_ARMV7" ] && np_redaction_hash "$NP_R_VALUE" || return 1; NP_R_ARMV7=$NP_R_VALUE ;;
      *) return 1 ;;
    esac
    NP_R_COUNT=$((NP_R_COUNT+1))
  done < "$1"
  [ "$NP_R_COUNT" = 4 ]
}

# Publish one owned file atomically; never follow an existing metadata link.
np_redaction_copy() {
  [ ! -L "$2" ] && [ ! -e "$2.tmp.$$" ] && [ ! -L "$2.tmp.$$" ] || return 1
  (umask 077; cp "$1" "$2.tmp.$$") && chown 0:0 "$2.tmp.$$" &&
    chmod 0600 "$2.tmp.$$" && mv -f "$2.tmp.$$" "$2"
}

# Retain exact authenticated receipts and this cleanup script beyond module removal.
np_redaction_register() {
  for NP_R_DIR in "$NP_R_STATE" "$NP_R_STATE/packages"; do
    [ ! -L "$NP_R_DIR" ] || return 1
    (umask 077; mkdir -p "$NP_R_DIR") && chown 0:0 "$NP_R_DIR" && chmod 0700 "$NP_R_DIR" || return 1
  done
  np_redaction_copy "$NP_R_MOD/bin/nativeprofile-gpu-redaction.conf" "$NP_R_STATE/packages/$NP_R_PACKAGE.conf" || return 1
  np_redaction_copy "$0" "$NP_R_STATE/cleanup.sh" || return 1
  [ -d "${NP_R_JOB%/*}" ] && [ ! -L "${NP_R_JOB%/*}" ] && [ ! -L "$NP_R_JOB" ] || return 1
  if [ -f "$NP_R_JOB" ]; then
    grep -Fxq 'exec sh /data/nativeprofile-state/gpu-redaction/cleanup.sh --prune' "$NP_R_JOB" || return 1
  fi
  [ ! -e "$NP_R_JOB.tmp.$$" ] && [ ! -L "$NP_R_JOB.tmp.$$" ] || return 1
  (umask 077; set -C; printf '%s\n' '#!/system/bin/sh' \
    'exec sh /data/nativeprofile-state/gpu-redaction/cleanup.sh --prune' > "$NP_R_JOB.tmp.$$") &&
    chmod 0700 "$NP_R_JOB.tmp.$$" && mv -f "$NP_R_JOB.tmp.$$" "$NP_R_JOB"
}

# Resolve one genuine unsplit PackageManager APK without accepting a caller-provided path.
np_redaction_installed() {
  NP_R_INSTALLED=$(pm path --user 0 "$NP_R_PACKAGE" 2>/dev/null | sed -n 's/^package://p')
  case "$NP_R_INSTALLED" in /data/app/*/base.apk) ;; *) return 1 ;; esac
  case "$NP_R_INSTALLED" in *'
'*) return 1 ;; esac
  [ -f "$NP_R_INSTALLED" ] && [ ! -L "$NP_R_INSTALLED" ]
}

# Authenticate before installing; a foreign package at the content-addressed name is never overwritten.
np_redaction_install() {
  case "$(uname -m)" in
    aarch64) NP_R_BOOT="$NP_R_MOD/bin/nativeprofile-boot-arm64" ;;
    armv7l|armv8l) NP_R_BOOT="$NP_R_MOD/bin/nativeprofile-boot-armv7" ;;
    *) return 1 ;;
  esac
  "$NP_R_BOOT" --verify-program >/dev/null || return 1
  np_redaction_conf "$NP_R_MOD/bin/nativeprofile-gpu-redaction.conf" || return 1
  [ "$(sha256sum "$NP_R_MOD/bin/nativeprofile-gpu-redaction.apk" | awk '{print $1}')" = "$NP_R_APK" ] || return 1
  NP_R_QUERY=$(pm list packages --user 0 "$NP_R_PACKAGE" 2>/dev/null) || return 1
  if printf '%s\n' "$NP_R_QUERY" | grep -Fxq "package:$NP_R_PACKAGE"; then
    np_redaction_installed || return 1
    [ "$(sha256sum "$NP_R_INSTALLED" | awk '{print $1}')" = "$NP_R_APK" ] || return 1
  else
    np_redaction_register || return 1
    if ! NP_R_INSTALL_RESULT=$(pm install --user 0 "$NP_R_MOD/bin/nativeprofile-gpu-redaction.apk" 2>&1); then
      printf 'gpu_redaction_package_install_failed\n%s\n' "$NP_R_INSTALL_RESULT" >&2
      return 1
    fi
    np_redaction_installed || return 1
    [ "$(sha256sum "$NP_R_INSTALLED" | awk '{print $1}')" = "$NP_R_APK" ] || return 1
  fi
  np_redaction_register || return 1
  for NP_R_ABI in arm64 armv7; do
    case "$NP_R_ABI" in arm64) NP_R_SUB=arm64; NP_R_EXPECTED=$NP_R_ARM64 ;; *) NP_R_SUB=arm; NP_R_EXPECTED=$NP_R_ARMV7 ;; esac
    NP_R_IMAGE="${NP_R_INSTALLED%/*}/lib/$NP_R_SUB/libnativeprofile_gpu_redaction.so"
    # A 32-bit-only device legitimately has no ARM64 extraction.
    [ -e "$NP_R_IMAGE" ] || { [ "$NP_R_ABI" = arm64 ] && [ "$(uname -m)" != aarch64 ] && continue; return 1; }
    [ -f "$NP_R_IMAGE" ] && [ ! -L "$NP_R_IMAGE" ] || return 1
    [ "$(sha256sum "$NP_R_IMAGE" | awk '{print $1}')" = "$NP_R_EXPECTED" ] || return 1
    NP_R_NOTE="$NP_R_MOD/bin/.gpu-redaction-$NP_R_ABI.path"
    [ ! -L "$NP_R_NOTE" ] && [ ! -e "$NP_R_NOTE.tmp.$$" ] && [ ! -L "$NP_R_NOTE.tmp.$$" ] || return 1
    (umask 077; set -C; printf '%s\n' "$NP_R_IMAGE" > "$NP_R_NOTE.tmp.$$") &&
      chown 0:0 "$NP_R_NOTE.tmp.$$" && chmod 0600 "$NP_R_NOTE.tmp.$$" &&
      mv -f "$NP_R_NOTE.tmp.$$" "$NP_R_NOTE" || return 1
  done
  printf 'gpu_redaction_runtime ready=%s\n' "$NP_R_PACKAGE"
}

# Return success only after a complete inode-based scan finds no live APK or library reader.
np_redaction_unused() (
  [ -d "$NP_R_PROC/1" ] || return 2
  set -- "$NP_R_INSTALLED"
  for NP_R_IMAGE in "${NP_R_INSTALLED%/*}"/lib/*/*.so; do
    [ ! -e "$NP_R_IMAGE" ] || set -- "$@" "$NP_R_IMAGE"
  done
  NP_R_IDS=$(stat -c '%d %i' "$@") || return 2
  # Android's awk rejects literal newlines in -v values; retain stat's failure before normalizing.
  NP_R_IDS=$(printf '%s\n' "$NP_R_IDS" | tr '\n' ';') || return 2
  NP_R_UNREAD=$(awk -v ids="$NP_R_IDS" '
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
    }' "$NP_R_PROC"/[0-9]*) || return 1
  for NP_R_PID in $NP_R_UNREAD; do [ ! -d "$NP_R_PID" ] || return 2; done
)

# Preserve an active or staged module's exact dependency, including when disabled for later re-enabling.
np_redaction_required() {
  for NP_R_DEP in /data/adb/modules/native_profile /data/adb/modules_update/native_profile; do
    [ "$NP_R_DEP" != "$NP_R_UNINSTALL" ] || continue
    [ ! -f "$NP_R_DEP/remove" ] || continue
    [ -f "$NP_R_DEP/bin/nativeprofile-gpu-redaction.conf" ] && [ ! -L "$NP_R_DEP/bin/nativeprofile-gpu-redaction.conf" ] || continue
    cmp -s "$NP_R_RECORD" "$NP_R_DEP/bin/nativeprofile-gpu-redaction.conf" && return 0
  done
  return 1
}

# Retire only receipt-authenticated idle packages through PackageManager; retain uncertain or mapped candidates.
np_redaction_prune() {
  [ -d "$NP_R_STATE/packages" ] && [ ! -L "$NP_R_STATE/packages" ] || return 0
  NP_R_LEFT=0
  for NP_R_RECORD in "$NP_R_STATE"/packages/*.conf; do
    [ -e "$NP_R_RECORD" ] || continue
    if ! np_redaction_conf "$NP_R_RECORD" || [ "${NP_R_RECORD##*/}" != "$NP_R_PACKAGE.conf" ]; then
      NP_R_LEFT=1; continue
    fi
    if np_redaction_required; then NP_R_LEFT=1; continue; fi
    NP_R_QUERY=$(pm list packages --user 0 "$NP_R_PACKAGE" 2>/dev/null) || { NP_R_LEFT=1; continue; }
    if printf '%s\n' "$NP_R_QUERY" | grep -Fxq "package:$NP_R_PACKAGE"; then
      if ! np_redaction_installed ||
         [ "$(sha256sum "$NP_R_INSTALLED" | awk '{print $1}')" != "$NP_R_APK" ] ||
         ! np_redaction_unused ||
         [ "$(sha256sum "$NP_R_INSTALLED" | awk '{print $1}')" != "$NP_R_APK" ] ||
         ! pm uninstall "$NP_R_PACKAGE" >/dev/null; then
        NP_R_LEFT=1; continue
      fi
      NP_R_QUERY=$(pm list packages --user 0 "$NP_R_PACKAGE" 2>/dev/null) || { NP_R_LEFT=1; continue; }
      if printf '%s\n' "$NP_R_QUERY" | grep -Fxq "package:$NP_R_PACKAGE"; then NP_R_LEFT=1; continue; fi
    fi
    rm -f -- "$NP_R_RECORD" || NP_R_LEFT=1
  done
  [ "$NP_R_LEFT" = 0 ] || return 0
  [ ! -L "$NP_R_JOB" ] || return 1
  if [ -f "$NP_R_JOB" ]; then
    grep -Fxq 'exec sh /data/nativeprofile-state/gpu-redaction/cleanup.sh --prune' "$NP_R_JOB" || return 1
    rm -f -- "$NP_R_JOB" || return 1
  fi
  [ ! -L "$NP_R_STATE/cleanup.sh" ] && rm -f -- "$NP_R_STATE/cleanup.sh" || return 1
  rmdir "$NP_R_STATE/packages" "$NP_R_STATE" 2>/dev/null || true
}

# Keep installation and cleanup operations explicit; no device restart or global policy change occurs here.
np_redaction_main() {
  [ "$(id -u)" = 0 ] || return 1
  NP_R_UNINSTALL=
  case "$1" in
    --install) [ "$#" = 2 ] || return 2; NP_R_MOD=$2; np_redaction_install ;;
    --uninstall) [ "$#" = 2 ] || return 2; NP_R_UNINSTALL=$2; np_redaction_prune ;;
    --prune)
      NP_R_ATTEMPT=0
      while [ -z "$(pm path android 2>/dev/null | sed -n 's/^package://p')" ]; do
        [ "$NP_R_ATTEMPT" -lt 30 ] || return 1
        NP_R_ATTEMPT=$((NP_R_ATTEMPT+1)); sleep 1
      done
      np_redaction_prune ;;
    *) return 2 ;;
  esac
}

np_redaction_main "$@"
