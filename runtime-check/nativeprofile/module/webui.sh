#!/system/bin/sh
# Dispatch fixed NativeProfile operations; user config arrives as Base64 on stdin.
MODDIR=${0%/*}

# 保存成功后同步一加应用增强。控制器故障不撤销已经提交的配置。
nativeprofile_sync_cosa() {
  sh "$MODDIR/cosa-sync.sh" --sync >/dev/null || echo 'cosa_sync_unavailable' >&2
}

# 通过 disable 标记切换状态，同步 OMK 并清理 NA 管理的 RS 版本规则。
nativeprofile_set_module_state() {
  case "$1" in
    enable)
      rm -f "$MODDIR/disable" || return 1
      nativeprofile_sync_cosa
      sh "$MODDIR/omk-sync.sh" --boot >/dev/null 2>&1 &
      printf '{"ok":true,"module_enabled":true,"message":"NativeProfile 已启用，重启后生效。"}\n'
      ;;
    disable)
      : > "$MODDIR/disable" || return 1
      nativeprofile_sync_cosa
      sh "$MODDIR/omk-sync.sh" --boot >/dev/null 2>&1 || return 1
      printf '{"ok":true,"module_enabled":false,"message":"NativeProfile 已停用，重启后生效。"}\n'
      ;;
    *)
      return 2
      ;;
  esac
  return 0
}

case "$1" in
  enable|disable)
    if ! nativeprofile_set_module_state "$1"; then
      printf '{"ok":false,"message":"NativeProfile 模块状态写入失败，请检查模块目录权限。"}\n'
      exit 1
    fi
    exit 0
    ;;
esac

case "$(uname -m)" in
  aarch64) TOOL="$MODDIR/bin/nativeprofile-status-arm64" ;;
  armv7l|armv8l) TOOL="$MODDIR/bin/nativeprofile-status-armv7" ;;
  *) echo '{"ok":false,"message":"当前 CPU 架构不受支持。"}'; exit 1 ;;
esac
case "$1" in
  read) exec "$TOOL" --web-read ;;
  health) exec "$TOOL" --web-health ;;
  users) exec /system/bin/pm list users ;;
  apps)
    case "$2" in
      all) ;;
      ''|*[!0-9]*) echo '{"ok":false,"message":"用户范围无效。"}'; exit 2 ;;
    esac
    CLASSPATH="$MODDIR/bin/nativeprofile-apps.dex" exec /system/bin/app_process /system/bin io.nativeprofile.apps.AppCatalog "$2"
    ;;
  app)
    case "$2" in
      all) ;;
      ''|*[!0-9]*) echo '{"ok":false,"message":"用户范围无效。"}'; exit 2 ;;
    esac
    case "$3" in
      ''|*[!A-Za-z0-9_.]*|.*|*.) echo '{"ok":false,"message":"包名格式无效。"}'; exit 2 ;;
    esac
    case "$3" in
      *.*) ;;
      *) echo '{"ok":false,"message":"包名格式无效。"}'; exit 2 ;;
    esac
    CLASSPATH="$MODDIR/bin/nativeprofile-apps.dex" exec /system/bin/app_process /system/bin io.nativeprofile.apps.AppCatalog "$2" "$3"
    ;;
  save)
    "$TOOL" --web-save
    NP_SAVE_RESULT=$?
    if [ "$NP_SAVE_RESULT" -eq 0 ]; then
      nativeprofile_sync_cosa
      sh "$MODDIR/omk-sync.sh" --boot >/dev/null 2>&1 &
    fi
    exit "$NP_SAVE_RESULT"
    ;;
  *) echo '{"ok":false,"message":"不支持的操作。"}'; exit 2 ;;
esac
