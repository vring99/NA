#!/system/bin/sh
MODDIR=${0%/*}
case "$(uname -m)" in
  aarch64) STATUS="$MODDIR/bin/nativeprofile-status-arm64" ;;
  *) STATUS="$MODDIR/bin/nativeprofile-status-armv7" ;;
esac
echo '=== NativeProfile 运行状态 ==='
printf 'version=%s\n' "$(head -n 1 "$MODDIR/.version")"
if [ -f "$MODDIR/disable" ]; then echo '模块：已停用，重启后生效'; else echo '模块：启用'; fi
"$STATUS" --cache-summary
echo '安装标识与名称映射：'
"$STATUS" --install-identity || true
echo '配置状态：'
"$STATUS" --auth-status
echo 'CPU 后端：'
"$STATUS" --backend || echo '不可用；CPU 保留真实读取，机型属性仍可独立工作'
echo '最近实际应用初始化记录：cpu_verified=1 表示该进程读到配置 CPU'
logcat -d -s NATIVEPROFILE:I -v brief | tail -20
echo '系统当前机型与 CPU（用于核对隔离范围）：'
getprop ro.product.model
grep -e '^CPU implementer' -e '^Hardware' /proc/cpuinfo | head -3
echo 'WebUI 可独立编辑包名与机型；已运行的应用需要重新启动。'
if grep -qx 'buildType=debug' "$MODDIR/.version"; then
  echo 'Debug 日志：/data/nativeprofile-state/logs/nativeprofile.log（自动轮转）'
  echo "采集报告：su -c 'sh $MODDIR/collect-diagnostics.sh'"
fi
