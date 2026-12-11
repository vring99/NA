#!/system/bin/sh
# Prepare only device-local notification definitions; configured Android versions are never rewritten.
set -eu
umask 077
NP_MODULE=${1:-${0%/*}}
NP_MODE=${2:-boot}
[ "$(id -u)" = 0 ] || exit 1
[ ! -f "$NP_MODULE/disable" ] && [ ! -f "$NP_MODULE/remove" ] || exit 0
[ "$(getprop ro.build.version.sdk)" = 35 ] || exit 0
case "$(uname -m)" in
  aarch64) NP_BOOT="$NP_MODULE/bin/nativeprofile-boot-arm64" ;;
  armv7l|armv8l) NP_BOOT="$NP_MODULE/bin/nativeprofile-boot-armv7" ;;
  *) exit 1 ;;
esac
# customize.sh calls this mode only after --install-init has authenticated its exact staging directory.
if [ "$NP_MODE" != installation-verified ]; then
  "$NP_BOOT" --verify-program >/dev/null || exit 1
fi
NP_STATE=/data/nativeprofile-state
[ -d "$NP_STATE" ] && [ ! -L "$NP_STATE" ] || exit 1
NP_CACHE="$NP_STATE/framework-notifications"
[ ! -L "$NP_CACHE" ] || exit 1
mkdir -p "$NP_CACHE"
chown 0:0 "$NP_CACHE"
chmod 0700 "$NP_CACHE"
NP_BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)
case "$NP_BOOT_ID" in ''|*[!0-9a-f-]*) exit 1 ;; esac
NP_LOCK="$NP_CACHE/.prepare.$NP_BOOT_ID.lock"
mkdir "$NP_LOCK" 2>/dev/null || exit 1
NP_WORK=
NP_AGENT_TMP=
# Remove only this invocation's temporary files and its private lock.
np_framework_cleanup() {
  if [ -n "$NP_AGENT_TMP" ]; then rm -f "$NP_AGENT_TMP"; fi
  if [ -n "$NP_WORK" ]; then
    rm -f "$NP_WORK/NotificationManager.dex" "$NP_WORK/NotificationBuilder.dex" "$NP_WORK/manifest.json"
    rmdir "$NP_WORK" 2>/dev/null || true
  fi
  rmdir "$NP_LOCK" 2>/dev/null || true
}
trap np_framework_cleanup EXIT
[ ! -L "$NP_CACHE/prepare.log" ] || exit 1
exec > "$NP_CACHE/prepare.log" 2>&1
NP_COMPILER="$NP_MODULE/bin/nativeprofile-framework-compiler.jar"
[ -f "$NP_COMPILER" ] && [ ! -L "$NP_COMPILER" ] || exit 1
NP_FRAMEWORK=/system/framework/framework.jar
NP_SOURCE_SHA=$(sha256sum "$NP_FRAMEWORK")
NP_SOURCE_SHA=${NP_SOURCE_SHA%% *}
NP_COMPILER_SHA=$(sha256sum "$NP_COMPILER")
NP_COMPILER_SHA=${NP_COMPILER_SHA%% *}

# Read a fixed generated SHA field; no property values or shell fragments are interpreted.
np_framework_hash() {
  sed -n "s/.*\"$1\":\"\([0-9a-f]\{64\}\)\".*/\1/p" "$NP_CACHE/manifest.json"
}

# Require the complete original framework, compiler and both definitions to match before marking this boot ready.
np_framework_current() {
  [ -f "$NP_CACHE/manifest.json" ] && [ ! -L "$NP_CACHE/manifest.json" ] || return 1
  [ "$(np_framework_hash source_sha256)" = "$NP_SOURCE_SHA" ] || return 1
  [ "$(np_framework_hash compiler_sha256)" = "$NP_COMPILER_SHA" ] || return 1
  for NP_FILE in NotificationManager.dex NotificationBuilder.dex; do
    [ -f "$NP_CACHE/$NP_FILE" ] && [ ! -L "$NP_CACHE/$NP_FILE" ] || return 1
    NP_HASH=$(sha256sum "$NP_CACHE/$NP_FILE") || return 1
    [ "${NP_HASH%% *}" = "$(np_framework_hash "$NP_FILE")" ] || return 1
  done
}

# Public cache contains only signed callback-free code; configuration and generated framework definitions stay private.
NP_PUBLIC=/data/nativeprofile-framework
[ ! -L "$NP_PUBLIC" ] || exit 1
if [ -e "$NP_PUBLIC" ]; then
  [ -d "$NP_PUBLIC" ] && [ "$(stat -c %u "$NP_PUBLIC")" = 0 ] || exit 1
else
  mkdir "$NP_PUBLIC"
fi
chown 0:0 "$NP_PUBLIC"
chmod 0755 "$NP_PUBLIC"
chcon u:object_r:system_file:s0 "$NP_PUBLIC" || exit 1
for NP_AGENT_ABI in arm64 armv7; do
  NP_AGENT_SOURCE="$NP_MODULE/bin/nativeprofile-framework-agent-$NP_AGENT_ABI.so"
  [ -f "$NP_AGENT_SOURCE" ] && [ ! -L "$NP_AGENT_SOURCE" ] || exit 1
  NP_AGENT_SHA=$(sha256sum "$NP_AGENT_SOURCE" | cut -d ' ' -f 1)
  NP_AGENT_DEST="$NP_PUBLIC/agent-$NP_AGENT_ABI-$NP_AGENT_SHA.so"
  [ ! -L "$NP_AGENT_DEST" ] || exit 1
  if [ ! -f "$NP_AGENT_DEST" ]; then
    NP_AGENT_TMP="$NP_PUBLIC/.agent-$NP_AGENT_ABI-$.tmp"
    cp "$NP_AGENT_SOURCE" "$NP_AGENT_TMP"
    chown 0:0 "$NP_AGENT_TMP"
    chmod 0644 "$NP_AGENT_TMP"
    chcon u:object_r:system_file:s0 "$NP_AGENT_TMP" || exit 1
    printf '%s  %s\n' "$NP_AGENT_SHA" "$NP_AGENT_TMP" | sha256sum -c - >/dev/null || exit 1
    mv -f "$NP_AGENT_TMP" "$NP_AGENT_DEST"
    NP_AGENT_TMP=
  fi
  printf '%s  %s\n' "$NP_AGENT_SHA" "$NP_AGENT_DEST" | sha256sum -c - >/dev/null || exit 1
  chown 0:0 "$NP_AGENT_DEST"
  chmod 0644 "$NP_AGENT_DEST"
  chcon u:object_r:system_file:s0 "$NP_AGENT_DEST" || exit 1
  if [ "$NP_AGENT_ABI" = arm64 ]; then NP_AGENT_ARM64="$NP_AGENT_SHA"; else NP_AGENT_ARMV7="$NP_AGENT_SHA"; fi
done
NP_AGENT_META="$NP_CACHE/.agents.$"
printf '{"arm64":"%s","armv7":"%s"}\n' "$NP_AGENT_ARM64" "$NP_AGENT_ARMV7" > "$NP_AGENT_META"
chmod 0600 "$NP_AGENT_META"
chcon u:object_r:nativeprofile_framework_file:s0 "$NP_AGENT_META" || exit 1
mv -f "$NP_AGENT_META" "$NP_CACHE/agents.json"

if ! np_framework_current; then
  rm -f "$NP_CACHE/ready.boot"
  NP_WORK="$NP_CACHE/.generate.$$"
  mkdir "$NP_WORK"
  chmod 0700 "$NP_WORK"
  CLASSPATH="$NP_COMPILER" timeout 15 /system/bin/app_process /system/bin \
    io.nativeprofile.framework.GenerateNotificationCompat "$NP_FRAMEWORK" "$NP_WORK" "$NP_COMPILER_SHA"
  for NP_FILE in NotificationManager.dex NotificationBuilder.dex manifest.json; do
    [ -f "$NP_WORK/$NP_FILE" ] && [ ! -L "$NP_WORK/$NP_FILE" ] || exit 1
    chmod 0600 "$NP_WORK/$NP_FILE"
    mv -f "$NP_WORK/$NP_FILE" "$NP_CACHE/$NP_FILE"
  done
  rmdir "$NP_WORK"
  NP_WORK=
  np_framework_current || exit 1
fi
# Only this generated-data label is readable by zygote; authorization keys and configuration keep their existing labels.
for NP_LABEL_TARGET in "$NP_CACHE" "$NP_CACHE/manifest.json" "$NP_CACHE/agents.json" "$NP_CACHE/NotificationManager.dex" "$NP_CACHE/NotificationBuilder.dex"; do
  chcon u:object_r:nativeprofile_framework_file:s0 "$NP_LABEL_TARGET" || exit 1
done
NP_READY="$NP_CACHE/.ready.$$"
printf '%s\n%s\n%s\n' "$NP_BOOT_ID" "$NP_SOURCE_SHA" "$NP_COMPILER_SHA" > "$NP_READY"
chmod 0600 "$NP_READY"
chcon u:object_r:nativeprofile_framework_file:s0 "$NP_READY" || exit 1
mv -f "$NP_READY" "$NP_CACHE/ready.boot"
echo framework_notifications_ready
