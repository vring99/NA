# NA 补齐 `Build.*_FOR_ATTESTATION` 与 `ro.product.*_for_attestation` 字段对齐方案

## 1. 背景与问题

在 Android 12+（API 31+）设备上，`android.os.Build` 提供了一组与设备基础标识配对的 `*_FOR_ATTESTATION` 静态字段及其对应的只读属性 `ro.product.*_for_attestation`：

- `Build.MANUFACTURER_FOR_ATTESTATION` ↔ `ro.product.manufacturer_for_attestation`
- `Build.BRAND_FOR_ATTESTATION` ↔ `ro.product.brand_for_attestation`
- `Build.DEVICE_FOR_ATTESTATION` ↔ `ro.product.device_for_attestation`
- `Build.MODEL_FOR_ATTESTATION` ↔ `ro.product.model_for_attestation`
- `Build.PRODUCT_FOR_ATTESTATION` ↔ `ro.product.name_for_attestation`

当前 `moudule-lib/nativeprofile/` 已经对齐了常规的 `ro.product.*` 与 `Build.{MANUFACTURER,BRAND,DEVICE,MODEL,PRODUCT}`，但尚未同步这 5 组 `*_FOR_ATTESTATION` 字段与属性。导致应用在选中设备配置方案后，同一进程内读取到的 `ro.product.manufacturer` / `Build.MANUFACTURER` 与 `Build.MANUFACTURER_FOR_ATTESTATION` 出现不一致（例如一加 15 应用 `vivo` 方案后，`ro.product.manufacturer` 为 `vivo`，而 `Build.MANUFACTURER_FOR_ATTESTATION` 仍保留 `zygote` 初始化时的原值 `OnePlus`）。

---

## 2. 对齐规则（遵循 AOSP `Build.java` 语义）

在 AOSP `android.os.Build` 中，每个 `*_FOR_ATTESTATION` 字段优先读取对应的 `ro.product.*_for_attestation` 属性，若为空则回退读取对应的 `ro.product.*` 属性。建议一次性补齐全部 5 组：

| Java `android.os.Build` 静态字段 | 优先属性 | 默认回退属性 |
| --- | --- | --- |
| `MANUFACTURER_FOR_ATTESTATION` | `ro.product.manufacturer_for_attestation` | `ro.product.manufacturer` |
| `BRAND_FOR_ATTESTATION` | `ro.product.brand_for_attestation` | `ro.product.brand` |
| `DEVICE_FOR_ATTESTATION` | `ro.product.device_for_attestation` | `ro.product.device` |
| `MODEL_FOR_ATTESTATION` | `ro.product.model_for_attestation` | `ro.product.model` |
| `PRODUCT_FOR_ATTESTATION` | `ro.product.name_for_attestation` | `ro.product.name` |

**兼容约束**：
- 不改动已签名配置 `res/nativeprofile/config.json` 的必填 schema；若方案未单独提供 `*_for_attestation` 字段，自动从方案已有的 `MANUFACTURER` / `BRAND` / `DEVICE` / `MODEL` / `PRODUCT` 推导。
- `follow_device=true` 场景保持原样不动。

---

## 3. 具体改动点

### 3.1 属性映射层：`moudule-lib/nativeprofile/profile.hpp`（约 L656–L695）
- 在方案解析生成 `result.properties` 时，支持上述 5 个 `ro.product.*_for_attestation` 属性：
  - 若方案显式配置了该属性则优先使用显式值；
  - 未显式配置时，自动跟随方案对应的 `ro.product.{manufacturer,brand,device,model,name}`。
- 遵循 NA 既有属性存在性原则：
  - 设备原本存在对应 `ro.product.*_for_attestation` 属性时，在命中应用的私有属性视图中对齐为目标值；
  - 设备原本不存在该属性时，不凭空新增属性节点，仅在 Java `Build` 层同步字段值。

### 3.2 Java `android.os.Build` 静态字段层
涉及文件：
- `moudule-lib/nativeprofile/runtime/runtime_tail.inc`（约 L1357–L1412）
- `moudule-lib/nativeprofile/build_identity.hpp`（约 L160–L184）

改动内容：
- 在 `set_build_strings("android/os/Build", ...)` 或 `nativeprofile::build_identity::apply()` 中，同步写入上述 5 个 `*_FOR_ATTESTATION` 静态字段：
  - 优先读取对应 `ro.product.*_for_attestation` 的方案值，不存在时回退读取对应 `ro.product.{manufacturer,brand,device,model,name}` 的方案值；
  - 通过 `env->GetStaticFieldID(cls, field_name, "Ljava/lang/String;")` 探测字段是否存在；Android 11 及以下不存在该字段时调用 `env->ExceptionClear()` 安全跳过，不计为失败。
- 修改落地在现役的 `runtime/runtime_tail.inc`，并按仓库既有脚本（`runtime_baseline.py` 等）同步更新构建产物与基线校验。

### 3.3 延迟品牌启动兼容（`defer_brand`）
涉及文件：
- `moudule-lib/nativeprofile/runtime/runtime_tail.inc`（约 L1402–L1403）
- `moudule-lib/nativeprofile/brand-startup/src/io/nativeprofile/startup/DeferredBrand.java`（约 L45–L57）

改动内容：
- 当 `brand_deferred_` 启用时：
  - `set_build_strings` 同步跳过 `BRAND_FOR_ATTESTATION` 与 `MANUFACTURER_FOR_ATTESTATION` 的即时写入；
  - `DeferredBrand` 反射可选获取 `BRAND_FOR_ATTESTATION` 与 `MANUFACTURER_FOR_ATTESTATION`（低版本 `NoSuchFieldException` 忽略），在延后回写阶段与 `BRAND`、`MANUFACTURER` 一并写回，确保启动过程字段一致。

---

## 4. 测试与验收

### 4.1 主机回归测试
更新或补充以下测试：
- `moudule-lib/nativeprofile/probe/build-identity-host.cpp`（约 L115–L116）
- `moudule-lib/nativeprofile/profile_tests.cpp`
- `moudule-lib/nativeprofile/test-build-identity.py`

覆盖用例：
1. 未显式配置 `*_for_attestation` 时，5 个 `Build.*_FOR_ATTESTATION` 自动与 `MANUFACTURER` / `BRAND` / `DEVICE` / `MODEL` / `PRODUCT` 保持一致；
2. 显式配置时优先使用显式值；
3. 低版本 Android 缺少 `*_FOR_ATTESTATION` 字段时安全跳过，无 JNI 异常残留，不计失败；
4. 设备原本缺少 `ro.product.*_for_attestation` 属性时不凭空新增系统属性；
5. `defer_brand` 开启/关闭与 `follow_device=true` 回归全部通过。

### 4.2 实机验收（Android 12+，如一加 15 Android 17）
命中目标配置方案（如 `vivo`）的应用进程内：
- `Build.MANUFACTURER`、`Build.MANUFACTURER_FOR_ATTESTATION` 与 `ro.product.manufacturer`（以及设备存在的 `ro.product.manufacturer_for_attestation`）全部一致为 `vivo`；
- 其余 4 组 `BRAND` / `DEVICE` / `MODEL` / `PRODUCT` 与各自 `*_FOR_ATTESTATION` 字段保持一致；
- 未命中应用和系统全局属性保持设备原值不变。
