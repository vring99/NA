# 可选的品牌启动时序

目标记录可显式设置 `"defer_brand": true`。缺省或设置为 `false` 时，仍按原流程立即同步 Java 品牌字段。

此选项仅作用于所选 Android 用户的 `com.eltavine.duckdetector` 主进程。启动阶段暂缓写入 `Build.BRAND` 和 `Build.MANUFACTURER`，保留该进程最初的值；观察到启动准备页之后的内容，再在同一 VM 中写回方案值并回读验证。这是暂缓两项覆盖，不会真正删除 Java 类的字段。

15 秒未观察到后续界面时仍尝试恢复方案值，但日志记为 `reason=timeout`，不能算启动兼容验证通过。主 Activity 重建时重新开启同样的窗口；销毁时也会恢复。其他应用、子进程、隔离 UID、系统 UID、Root、child Zygote 以及关闭机型功能的目标不进入此流程。

Java 代码和生成的 DEX 同时进入运行库源码门禁，所有延迟回调及 DEX 缓冲都由 Java 持有，NA 主运行库仍正常卸载。Native 属性和 CPU/SYS 策略沿用原配置。

界面观察使用 Android 14 起提供的公开自进程节点查询接口，遍历当前 Activity 实际窗口的节点树，每轮最多读取 128 个节点、用时预算为 12 毫秒。按真实接口是否存在决定能否启用，不使用已配置的 SDK 数字推断系统能力。接口缺失时保留原来的立即写入流程。

回归入口：

- `python brand-startup/build-dex.py`：生成与公开 Java 源码绑定的 DEX。
- `python test-deferred-brand.py`：验证真实选择器、UID 边界和 DEX 源码绑定。
- `python test-build-identity.py`：验证真实 JNI setter 的暂缓与正常写入路径。

这些主机检查不代替原版应用的实机时序验证。即便启动成功，也不能把启动窗口内的原始品牌读取称为全过程的身份一致性通过。
