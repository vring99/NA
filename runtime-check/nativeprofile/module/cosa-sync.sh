#!/system/bin/sh
# Reconcile the real OPLUS application's enhancement switch at NA configuration boundaries.
MODDIR=${0%/*}
NP_STATE=/data/nativeprofile-state
NP_MODE=$1

# Only a genuine OPLUS host may contact COSA. A selected profile never expands this scope.
nativeprofile_cosa_host() {
  NP_BRAND=$(getprop ro.product.brand 2>/dev/null)
  [ -n "$NP_BRAND" ] || NP_BRAND=$(getprop ro.product.manufacturer 2>/dev/null)
  case "$(printf '%s' "$NP_BRAND" | tr '[:upper:]' '[:lower:]')" in
    oneplus|oplus|oppo|realme|一加|真我) return 0 ;;
    *) return 1 ;;
  esac
}

# Call the same per-user controller as Settings. The separate secure setting can be stale.
nativeprofile_cosa_call() {
  NP_METHOD=$1
  shift
  timeout 8 content call --user "$NP_USER" \
    --uri content://com.oplus.cosa.enhanceservice.switch_provider \
    --method "$NP_METHOD" --extra com.android.settings.keyhint:s:key_com_oplus_cosa "$@"
}

# Return only a definite provider value. Missing providers and ambiguous replies never authorize a write.
nativeprofile_cosa_read() {
  NP_REPLY=$(nativeprofile_cosa_call isChecked) || return 1
  case "$NP_REPLY" in
    'Result: Bundle[{checked_state=true}]') echo on ;;
    'Result: Bundle[{checked_state=false}]') echo off ;;
    *) return 1 ;;
  esac
}

# Resolve the result by readback even when the controller restarted during the request.
nativeprofile_cosa_change() {
  nativeprofile_cosa_call onCheckedChanged --extra "checked_state:b:$1" >/dev/null || :
  NP_AFTER=$(nativeprofile_cosa_read) || return 1
  [ "$NP_AFTER" = "$2" ]
}

# One marker covers every active cross-vendor target for this Android user, including across boots.
nativeprofile_cosa_user() {
  NP_USER=$1
  case "$NP_USER" in ''|*[!0-9]*) return 1 ;; esac
  [ "$NP_USER" -le 21474 ] || return 1
  NP_MARK="$NP_STATE/cosa-original.$NP_USER"
  [ ! -L "$NP_MARK" ] || return 1
  NP_PLAN=restore
  if [ "$NP_MODE" != --restore ] && [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ]; then
    NP_PLAN=$("$NP_STATUS" --cosa-plan "$NP_USER") || return 1
  fi
  if [ -e "$NP_MARK" ]; then
    [ -f "$NP_MARK" ] || return 1
    NP_ORIGINAL=$(cat "$NP_MARK") || return 1
    case "$NP_ORIGINAL" in on|off) ;; *) return 1 ;; esac
  else
    NP_ORIGINAL=
  fi
  case "$NP_PLAN" in
    pause)
      # Do not re-apply on every save or override a manual change made during an active group.
      [ -z "$NP_ORIGINAL" ] || return 0
      NP_ORIGINAL=$(nativeprofile_cosa_read) || return 1
      NP_TMP=$(mktemp "$NP_STATE/.cosa-original.XXXXXX") || return 1
      if ! printf '%s\n' "$NP_ORIGINAL" > "$NP_TMP" || ! mv -f "$NP_TMP" "$NP_MARK"; then
        rm -f "$NP_TMP"
        return 1
      fi
      [ "$NP_ORIGINAL" = on ] || return 0
      NP_AFTER=
      if ! nativeprofile_cosa_change false off; then
        # An observed failed write owns nothing. Unknown results retain the pre-write recovery record.
        [ "$NP_AFTER" != on ] || rm -f "$NP_MARK"
        return 1
      fi
      ;;
    restore)
      [ -n "$NP_ORIGINAL" ] || return 0
      if [ "$NP_ORIGINAL" = on ]; then
        NP_CURRENT=$(nativeprofile_cosa_read) || return 1
        [ "$NP_CURRENT" = on ] || nativeprofile_cosa_change true on || return 1
      fi
      rm -f "$NP_MARK" || return 1
      ;;
    *) return 1 ;;
  esac
}

case "$NP_MODE" in --boot|--sync|--restore) ;; *) exit 2 ;; esac
nativeprofile_cosa_host || exit 0
umask 077
case "$(uname -m)" in
  aarch64) NP_STATUS="$MODDIR/bin/nativeprofile-status-arm64" ;;
  armv7l|armv8l) NP_STATUS="$MODDIR/bin/nativeprofile-status-armv7" ;;
  *) exit 0 ;;
esac
if [ "$NP_MODE" = --boot ]; then
  NP_TRIES=0
  while [ "$(getprop sys.boot_completed)" != 1 ]; do
    NP_TRIES=$((NP_TRIES + 1))
    [ "$NP_TRIES" -lt 90 ] || exit 1
    sleep 2
  done
fi
[ -d "$NP_STATE" ] && [ ! -L "$NP_STATE" ] && [ ! -L "$NP_STATE/.cosa.lock" ] || exit 1
# Android mksh closes extra descriptors on exec. Stdin stays open for this entire script.
exec 0<>"$NP_STATE/.cosa.lock" || exit 1
flock -x 0 || exit 1
NP_RESULT=0
NP_ACTIVE=
if [ "$NP_MODE" != --restore ] && [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ]; then
  NP_ACTIVE=$(cmd activity get-current-user) || exit 1
  nativeprofile_cosa_user "$NP_ACTIVE" || NP_RESULT=1
fi
# Reconcile previously owned users too, without applying a new override to any inactive user.
for NP_FILE in "$NP_STATE"/cosa-original.*; do
  [ -f "$NP_FILE" ] || continue
  NP_OWNER=${NP_FILE##*.}
  [ "$NP_OWNER" != "$NP_ACTIVE" ] || continue
  nativeprofile_cosa_user "$NP_OWNER" || NP_RESULT=1
done
exit "$NP_RESULT"
