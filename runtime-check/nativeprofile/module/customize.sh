#!/system/bin/sh
ui_print "NativeProfile $(sed -n 's/^version=//p' "$MODPATH/module.prop")"
[ "$(getprop ro.build.version.sdk)" -ge 26 ] || abort '需要 Android 8.0 或更高版本'
case "$(uname -m)" in
  aarch64) STATUS="$MODPATH/bin/nativeprofile-status-arm64" ;;
  armv7l|armv8l) STATUS="$MODPATH/bin/nativeprofile-status-armv7" ;;
  *) abort '当前包支持 ARM / ARM64' ;;
esac

. "$MODPATH/kernel-modules.sh" || abort 'Missing kernel compatibility selector'

# Preserve this kernel family's SUSFS variants; keep the signed checksum list and helpers intact.
np_prune_lkm() (
  NP_LIB="$MODPATH/ko"
  [ -d "$NP_LIB" ] && [ ! -L "$NP_LIB" ] || return 1
  np_prune_backend ko susfs_guard_lkm
)

# Preserve all authenticated candidates in the current kernel family for boot-time ABI checks.
np_prune_cpu() (
  np_prune_backend ko na_cpu_provider
)

# Keep namespace alternatives under the same shared family-selection policy.
np_prune_namespace_verifier() (
  np_prune_backend ko na_namespace_verifier
)

# Keep file-view alternatives without guessing their ABI from the release generation alone.
np_prune_file_view() (
  np_prune_backend ko na_file_view
)

# Keep the directory backend under the same normal kernel-series and loader checks.
np_prune_cpu_directory() (
  np_prune_backend ko na_cpu_directory_model
)

set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$STATUS" 0 0 0755
for SCRIPT in action.sh service.sh webui.sh post-fs-data.sh uninstall.sh; do set_perm "$MODPATH/$SCRIPT" 0 0 0755; done
set_perm "$MODPATH/omk-sync.sh" 0 0 0755
set_perm "$MODPATH/bin/susfs_probe" 0 0 0755
set_perm "$MODPATH/bin/susfs_insmod" 0 0 0755
if [ -f "$MODPATH/collect-diagnostics.sh" ]; then set_perm "$MODPATH/collect-diagnostics.sh" 0 0 0755; fi
set_perm "$MODPATH/bin/nativeprofile-status-arm64" 0 0 0755
set_perm "$MODPATH/bin/na_insmod-arm64" 0 0 0755
set_perm "$MODPATH/bin/magiskpolicy-arm64" 0 0 0755
set_perm "$MODPATH/bin/na-policy-guard-arm64" 0 0 0755
set_perm "$MODPATH/bin/nativeprofile-status-armv7" 0 0 0755
set_perm "$MODPATH/bin/nativeprofile-boot-arm64" 0 0 0755
set_perm "$MODPATH/bin/nativeprofile-boot-armv7" 0 0 0755
# A manager may extract over an existing directory; restore privacy before rotating that install's mapping.
if [ -e "$MODPATH/.install-names.json" ] || [ -L "$MODPATH/.install-names.json" ]; then
    [ -f "$MODPATH/.install-names.json" ] && [ ! -L "$MODPATH/.install-names.json" ] || abort '安装名称文件无效'
    set_perm "$MODPATH/.install-names.json" 0 0 0600
fi
"$STATUS" --install-init "$MODPATH" >/dev/null || abort '安装状态初始化失败'
"$STATUS" --install-names "$MODPATH" >/dev/null || abort '安装名称校验失败'
# Generate from the actual framework only after the staging payload has passed the existing signed installation checks.
if sh "$MODPATH/framework-compat.sh" "$MODPATH" installation-verified; then
    ui_print '版本兼容支持已准备'
else
    ui_print '版本兼容支持暂未就绪，开机后会重试'
fi
# Retire authenticated legacy identity containers through PackageManager.
if sh "$MODPATH/retire-gpu.sh" --migrate "$MODPATH"; then
    ui_print '旧 GPU 辅助包清理已完成'
else
    ui_print '旧 GPU 辅助包仍在使用或暂不可核验，已保留安全清理任务'
fi
# Extracting over an old directory must not preserve its installer or loader metadata.
for NP_RETIRED_GPU in gpu-runtime.sh bin/nativeprofile-gpu-runtime.apk bin/nativeprofile-gpu-runtime.conf bin/.gpu-runtime-arm64.path bin/.gpu-runtime-armv7.path; do
    rm -f -- "$MODPATH/$NP_RETIRED_GPU" || abort '旧 GPU 资源清理失败'
done
# A separate authenticated native-only package owns optional metadata callbacks.
if sh "$MODPATH/gpu-redaction.sh" --install "$MODPATH"; then
    ui_print 'GPU 字段屏蔽运行库已就绪'
else
    ui_print 'GPU 字段屏蔽运行库将在系统服务就绪后重试安装'
fi
np_prune_lkm || abort '内置 KO 精简失败，请重新安装完整模块包'
np_prune_cpu || abort '内置 CPU KO 精简失败，请重新安装完整模块包'
np_prune_namespace_verifier || abort '可选 namespace KO 精简失败，请重新安装完整模块包'
np_prune_file_view || abort '文件视图 KO 精简失败，请重新安装完整模块包'
np_prune_cpu_directory || abort 'CPU 目录 KO 精简失败，请重新安装完整模块包'
# Remove only the four retired backend payload directories after the new installation is verified.
for NP_RETIRED in cpu-provider namespace-verifier file-view susfs-lkm; do
  [ ! -L "$MODPATH/$NP_RETIRED" ] || abort '旧后端目录无效'
  [ ! -e "$MODPATH/$NP_RETIRED" ] || rm -rf -- "$MODPATH/$NP_RETIRED" || abort '旧后端目录清理失败'
done
rm -f "$MODPATH/.auth_boot.json" "$MODPATH/.auth_status.json" "$MODPATH/.auth_worker.lock"
ui_print '安装状态已就绪；机型、CPU 与包名配置由主模块安装流程下发'
ui_print 'CPU 读取接管当前需要 KernelSU + SUSFS open_redirect'
ui_print 'Na 开机自动补充受支持的 SUSFS 后端；已有 SUSFS 时跳过'
ui_print '安装完成后重启；配置变化在每个新进程中读取'
