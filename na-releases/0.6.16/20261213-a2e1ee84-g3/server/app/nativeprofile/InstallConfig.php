<?php
namespace app\nativeprofile;

use RuntimeException;
use stdClass;

/** Encrypt device-bound configuration after the existing installation authorization gates. */
final class InstallConfig
{
    public const LIMIT = 393216;
    public const CONFIG_LIMIT = 98304;

    /** Read a bounded server resource; no request parameter can select its path. */
    private static function read(string $path, int $limit): string
    {
        if (!is_file($path) || is_link($path) || filesize($path) > $limit) throw new RuntimeException('Invalid NativeProfile resource');
        $bytes = file_get_contents($path);
        if ($bytes === false || $bytes === '' || strlen($bytes) > $limit) throw new RuntimeException('Unreadable NativeProfile resource');
        return $bytes;
    }

    /** Restrict snapshots to CPU topology, frequency and two identification registers, retaining bounded CPU IDs. */
    private static function cpuSysfsPath(string $path): bool
    {
        if (strlen($path) > 128) return false;
        if (in_array($path, ['possible','present','online','offline','kernel_max'], true)) return true;
        $frequency = '(?:affected_cpus|related_cpus|cpuinfo_cur_freq|cpuinfo_min_freq|cpuinfo_max_freq|scaling_cur_freq|scaling_min_freq|scaling_max_freq|scaling_governor|scaling_driver|scaling_available_frequencies|scaling_available_governors)';
        if (preg_match('~\Acpufreq/policy(0|[1-9][0-9]{0,2})/' . $frequency . '\z~', $path, $match)) return (int)$match[1] <= 255;
        return preg_match('~\Acpu(0|[1-9][0-9]{0,2})/(?:online|cpu_capacity|topology/(?:core_id|physical_package_id|cluster_id|thread_siblings_list|core_siblings_list)|regs/identification/(?:midr_el1|revidr_el1)|cpufreq/' . $frequency . ')\z~', $path, $match) && (int)$match[1] <= 255;
    }

    /** Accept only captured missing SoC and GPU leaves alongside an explicit CPU snapshot. */
    private static function validateCpuSysfsAbsentPaths($paths, stdClass $profile): void
    {
        if (!is_array($paths) || count($paths) > 32 || !isset($profile->cpu_sysfs)
            || !is_string($profile->cpu ?? null) || $profile->cpu === '') {
            throw new RuntimeException('Invalid absent sysfs paths');
        }
        $allowed = [
            '/sys/devices/soc0/soc_id', '/sys/devices/soc0/family',
            '/sys/devices/soc0/machine', '/sys/devices/soc0/revision',
            '/sys/devices/system/soc/soc0/soc_id', '/sys/devices/system/soc/soc0/family',
            '/sys/devices/system/soc/soc0/machine', '/sys/devices/system/soc/soc0/revision',
            '/sys/class/kgsl/kgsl-3d0/gpu_model', '/sys/class/kgsl/kgsl-3d0/gpu_available_frequencies',
            '/sys/class/kgsl/kgsl-3d0/max_gpuclk', '/sys/class/kgsl/kgsl-3d0/min_gpuclk',
            '/sys/class/kgsl/kgsl-3d0/gpuclk', '/sys/class/kgsl/kgsl-3d0/gpubusy',
            '/sys/class/misc/mali0/device/gpuinfo', '/sys/class/misc/mali0/device/modalias',
            '/sys/class/misc/mali0/device/uevent',
        ];
        $seen = [];
        foreach ($paths as $path) {
            if (!is_string($path) || !in_array($path, $allowed, true) || isset($seen[$path])) {
                throw new RuntimeException('Invalid absent sysfs path');
            }
            $seen[$path] = true;
        }
    }

    /** Carry the resource's shared sibling catalog into the existing config payload sent to the device. */
    private static function devicePayload(stdClass $payload): stdClass
    {
        if (!property_exists($payload, 'property_removal_groups')) return $payload;
        if (count(get_object_vars($payload)) !== 3 || !(($payload->config ?? null) instanceof stdClass)
            || property_exists($payload->config, 'property_removal_groups')) {
            throw new RuntimeException('Conflicting property removal catalogs');
        }
        $result = clone $payload;
        $result->config = clone $payload->config;
        $result->config->property_removal_groups = $payload->property_removal_groups;
        unset($result->property_removal_groups);
        return $result;
    }

    /** Validate exact property names and terminal dot-descendant patterns shared by profiles and groups. */
    private static function validateRemovalPatterns($patterns): void
    {
        if (!is_array($patterns) || count($patterns) > 512) throw new RuntimeException('Invalid property removals');
        foreach ($patterns as $pattern) {
            if (!is_string($pattern) || strlen($pattern) > 1024) throw new RuntimeException('Invalid property removal rule');
            $literal = substr($pattern, -2) === '.*' ? substr($pattern, 0, -2) : $pattern;
            if (!preg_match('/\A[A-Za-z0-9_@:\-]+(?:\.[A-Za-z0-9_@:\-]+)*\z/', $literal)) {
                throw new RuntimeException('Invalid property removal rule');
            }
        }
    }

    /** Validate bounded literal strings used by configurable keywords and exact vendor aliases. */
    private static function validateRemovalKeywords($keywords): void
    {
        if (!is_array($keywords) || count($keywords) > 64) throw new RuntimeException('Invalid property removal keywords');
        foreach ($keywords as $keyword) {
            if (!is_string($keyword) || $keyword === '' || strlen($keyword) > 128
                || trim($keyword) !== $keyword || preg_match('/[\x00-\x1F\x7F]/', $keyword)) {
                throw new RuntimeException('Invalid property removal keyword');
            }
        }
    }

    /** Validate shared group definitions without assigning meaning to their freely configurable names. */
    private static function validateRemovalGroups($groups): void
    {
        if (!$groups instanceof stdClass || count(get_object_vars($groups)) > 16) {
            throw new RuntimeException('Invalid property removal groups');
        }
        foreach ($groups as $name => $group) {
            if (!preg_match('/\A[A-Za-z0-9_]{1,64}\z/', $name) || !$group instanceof stdClass
                || !property_exists($group, 'brands')) throw new RuntimeException('Invalid property removal group');
            foreach ($group as $field => $value) {
                if (!in_array($field, ['brands', 'keywords', 'properties'], true)) {
                    throw new RuntimeException('Unknown property removal group field');
                }
            }
            self::validateRemovalKeywords($group->brands);
            if (property_exists($group, 'keywords')) self::validateRemovalKeywords($group->keywords);
            if (property_exists($group, 'properties')) self::validateRemovalPatterns($group->properties);
        }
    }

    /** Validate explicit captured Huawei framework metadata without deriving values from the selected brand. @param mixed $value */
    private static function validateHuaweiFramework($value): void
    {
        if (!$value instanceof stdClass || count(get_object_vars($value)) !== 3
            || !is_string($value->os_brand ?? null)
            || !preg_match('/\A[a-z0-9_-]{1,32}\z/', $value->os_brand)) {
            throw new RuntimeException('Invalid Huawei framework metadata');
        }
        foreach (['emui_sdk', 'emui_sub_sdk'] as $field) {
            if (!is_int($value->$field ?? null) || $value->$field < 0 || $value->$field > 1024) {
                throw new RuntimeException('Invalid Huawei framework SDK');
            }
        }
    }

    /** Validate the four explicit captured GLES strings; runtime capabilities remain independent. @param mixed $value */
    private static function validateGpuMetadata($value): void
    {
        if (!$value instanceof stdClass || count(get_object_vars($value)) !== 4) {
            throw new RuntimeException('Invalid captured GPU metadata');
        }
        foreach (['vendor', 'renderer', 'version', 'shading_language_version'] as $field) {
            $text = $value->$field ?? null;
            if (!is_string($text) || $text === '' || strlen($text) > 255 || preg_match('/[\x00-\x1f\x7f]/', $text)) {
                throw new RuntimeException('Invalid captured GPU string');
            }
        }
    }

    /** Validate a bounded 96 KiB configuration and original CPU text while retaining CPU catalog limits. */
    public static function validate(stdClass $payload): void
    {
        $payload = self::devicePayload($payload);
        $config = $payload->config ?? null;
        $cpu = $payload->cpu ?? null;
        if (count(get_object_vars($payload)) !== 2 || !$config instanceof stdClass || !$cpu instanceof stdClass
            || ($config->schema ?? null) !== 1 || !is_bool($config->enabled ?? null)
            || (property_exists($config, 'model_enabled') && !is_bool($config->model_enabled))
            || (property_exists($config, 'cpu_enabled') && !is_bool($config->cpu_enabled))
            || (property_exists($config, 'sys_enabled') && !is_bool($config->sys_enabled))
            || (property_exists($config, 'gpu_enabled') && !is_bool($config->gpu_enabled))
            || !(($config->profiles ?? null) instanceof stdClass) || !is_array($config->targets ?? null)
            || count(get_object_vars($config->profiles)) > 64 || count($config->targets) > 512 || count(get_object_vars($cpu)) > 64
            || strlen(json_encode($config, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR)) > self::CONFIG_LIMIT
            || strlen(json_encode($cpu, JSON_THROW_ON_ERROR)) > 262144) {
            throw new RuntimeException('Invalid NativeProfile catalog');
        }
        $groups = property_exists($config, 'property_removal_groups') ? $config->property_removal_groups : new stdClass();
        self::validateRemovalGroups($groups);
        $fields = ['MODEL','BRAND','MANUFACTURER','DEVICE','BOARD','HARDWARE','PLATFORM','PRODUCT','FINGERPRINT',
            'SOC_MANUFACTURER','SOC_MODEL','GPU_MODEL','GPU_VENDOR','TYPE','TAGS','DISPLAY','ID','BOOTLOADER','INCREMENTAL','SECURITY_PATCH','ANDROID_VERSION','CODENAME',
            'VENDOR_BRAND','VENDOR_DEVICE','VENDOR_MANUFACTURER','VENDOR_MODEL','VENDOR_NAME','VENDOR_FINGERPRINT',
            'ODM_BRAND','ODM_DEVICE','ODM_MANUFACTURER','ODM_MODEL','ODM_NAME','ODM_FINGERPRINT',
            'PRODUCT_BRAND','PRODUCT_DEVICE','PRODUCT_MANUFACTURER','PRODUCT_MODEL','PRODUCT_NAME','PRODUCT_FINGERPRINT',
            'SYSTEM_BRAND','SYSTEM_DEVICE','SYSTEM_MANUFACTURER','SYSTEM_MODEL','SYSTEM_NAME','SYSTEM_FINGERPRINT',
            'SYSTEM_EXT_BRAND','SYSTEM_EXT_DEVICE','SYSTEM_EXT_MANUFACTURER','SYSTEM_EXT_MODEL','SYSTEM_EXT_NAME','SYSTEM_EXT_FINGERPRINT'];
        foreach ($cpu as $name => $text) {
            if (!preg_match('/\A[A-Za-z0-9_]{1,64}\z/', $name) || !is_string($text) || strlen($text) < 128 || strlen($text) > 65536
                || strpos($text, "\0") !== false || strpos($text, "processor\t: 0") === false || strpos($text, 'CPU architecture: 8') === false
                || strpos($text, "CPU implementer\t: 0x") === false) throw new RuntimeException('Invalid CPU catalog');
        }
        foreach ($config->profiles as $name => $profile) {
            if (!preg_match('/\A[A-Za-z0-9_]{1,64}\z/', $name) || !$profile instanceof stdClass
                || (property_exists($profile, 'label') && (!is_string($profile->label) || strlen($profile->label) > 160))
                || (property_exists($profile, 'cpu') && (!is_string($profile->cpu) || ($profile->cpu !== '' && !property_exists($cpu, $profile->cpu))))) {
                throw new RuntimeException('Invalid device profile');
            }
            foreach (['cpu_enabled', 'gpu_enabled'] as $feature) {
                if (property_exists($profile, $feature) && !is_bool($profile->$feature)) {
                    throw new RuntimeException('Invalid profile feature flag');
                }
            }
            if (property_exists($profile, 'gpu_metadata')) {
                self::validateGpuMetadata($profile->gpu_metadata);
            }
            if (property_exists($profile, 'huawei_framework')) {
                self::validateHuaweiFramework($profile->huawei_framework);
            }
            if (property_exists($profile, 'java_build')) {
                if (!$profile->java_build instanceof stdClass || count(get_object_vars($profile->java_build)) > 4) {
                    throw new RuntimeException('Invalid Java Build metadata');
                }
                foreach ($profile->java_build as $field => $value) {
                    if (!in_array($field, ['SKU', 'ODM_SKU', 'HWFINGERPRINT', 'FINGERPRINTEX'], true)
                        || !is_string($value) || strlen($value) > 4096 || preg_match('/[\x00\r\n]/', $value)) {
                        throw new RuntimeException('Invalid Java Build string');
                    }
                }
            }
            if (property_exists($profile, 'cpu_sysfs')) {
                if (!$profile->cpu_sysfs instanceof stdClass || count(get_object_vars($profile->cpu_sysfs)) < 1
                    || count(get_object_vars($profile->cpu_sysfs)) > 512 || !is_string($profile->cpu ?? null) || $profile->cpu === '') throw new RuntimeException('Invalid CPU snapshot');
                $bytes = 0;
                foreach ($profile->cpu_sysfs as $path => $value) {
                    if (!self::cpuSysfsPath($path)) throw new RuntimeException('Invalid CPU snapshot path');
                    if ($value === null || $value === false) continue;
                    if (!is_string($value) || strlen($value) > 8192 || strpos($value, "\0") !== false) throw new RuntimeException('Invalid CPU snapshot value');
                    $bytes += strlen($value);
                    if ($bytes > 32768) throw new RuntimeException('CPU snapshot too large');
                }
            }
            if (property_exists($profile, 'cpu_sysfs_absent_paths')) {
                self::validateCpuSysfsAbsentPaths($profile->cpu_sysfs_absent_paths, $profile);
            }
            if (property_exists($profile, 'remove_properties')) {
                self::validateRemovalPatterns($profile->remove_properties);
            }
            if (property_exists($profile, 'remove_property_keywords')) {
                self::validateRemovalKeywords($profile->remove_property_keywords);
            }
            if (property_exists($profile, 'remove_property_groups')) {
                if (!is_array($profile->remove_property_groups) || count($profile->remove_property_groups) > 16) {
                    throw new RuntimeException('Invalid profile removal groups');
                }
                foreach ($profile->remove_property_groups as $name) {
                    if (!is_string($name) || !preg_match('/\A[A-Za-z0-9_]{1,64}\z/', $name)
                        || !property_exists($groups, $name)) throw new RuntimeException('Unknown profile removal group');
                }
            }
            if (property_exists($profile, 'properties')) {
                if (!$profile->properties instanceof stdClass || count(get_object_vars($profile->properties)) > 512) throw new RuntimeException('Invalid profile properties');
                foreach ($profile->properties as $key => $value) {
                    if (!is_string($key) || strlen($key) > 1024 || !preg_match('/\A[A-Za-z0-9_@:\-]+(?:\.[A-Za-z0-9_@:\-]+)*\z/', $key)
                        || !is_string($value) || strlen($value) >= 92 || preg_match('/[\x00\r\n]/', $value)) throw new RuntimeException('Invalid profile property');
                    if (substr($key, -12) === '.fingerprint' && $value !== '') {
                        $checked = str_replace('${ANDROID_VERSION}', '1', $value);
                        if (strlen($checked) >= 92 || strpos($checked, '${') !== false
                            || !preg_match('~\A[^/:\s]+/[^/:\s]+/[^/:\s]+:[^/:\s]+/[^/:\s]+/[^/:\s]+:[^/:\s]+/[^/:\s]+\z~', $checked)) throw new RuntimeException('Invalid fingerprint');
                    }
                }
            }
            if (property_exists($profile, 'long_properties')) {
                $short = property_exists($profile, 'properties') ? get_object_vars($profile->properties) : [];
                if (!$profile->long_properties instanceof stdClass || count(get_object_vars($profile->long_properties)) > 64
                    || count($short) + count(get_object_vars($profile->long_properties)) > 512) throw new RuntimeException('Invalid long profile properties');
                foreach ($profile->long_properties as $key => $value) {
                    if (!is_string($key) || strlen($key) > 1024 || !preg_match('/\Aro\.[A-Za-z0-9_@:\-]+(?:\.[A-Za-z0-9_@:\-]+)*\z/', $key)
                        || array_key_exists($key, $short) || !is_string($value) || strlen($value) > 4096
                        || preg_match('/[\x00\r\n]/', $value) || strpos($value, '${') !== false) throw new RuntimeException('Invalid long profile property');
                    if (substr($key, -12) === '.fingerprint' && $value !== ''
                        && !preg_match('~\A[^/:\s]+/[^/:\s]+/[^/:\s]+:[^/:\s]+/[^/:\s]+/[^/:\s]+:[^/:\s]+/[^/:\s]+\z~', $value)) throw new RuntimeException('Invalid fingerprint');
                }
            }
            if (property_exists($profile, 'gpu')) {
                if (!$profile->gpu instanceof stdClass) throw new RuntimeException('Invalid profile GPU');
                foreach ($profile->gpu as $field => $value) {
                    if (!in_array($field, ['model', 'vendor'], true) || !is_string($value)
                        || strlen($value) >= 92 || preg_match('/[\x00\r\n]/', $value)) throw new RuntimeException('Invalid profile GPU field');
                }
            }
            if (property_exists($profile, 'device')) {
                if (!$profile->device instanceof stdClass) throw new RuntimeException('Invalid device fields');
                foreach ($profile->device as $field => $value) {
                    if (!in_array($field, $fields, true) || !is_string($value) || preg_match('/[\x00\r\n]/', $value)) throw new RuntimeException('Invalid device field');
                    $isFingerprint = $field === 'FINGERPRINT' || substr($field, -12) === '_FINGERPRINT';
                    $checked = $isFingerprint ? str_replace('${ANDROID_VERSION}', '1', $value) : $value;
                    if (strlen($checked) >= 92) throw new RuntimeException('Invalid device field');
                    if ($isFingerprint && $checked !== '' && (strpos($checked, '${') !== false || !preg_match('~\A[^/:\s]+/[^/:\s]+/[^/:\s]+:[^/:\s]+/[^/:\s]+/[^/:\s]+:[^/:\s]+/[^/:\s]+\z~', $checked))) throw new RuntimeException('Invalid fingerprint');
                }
            }
        }
        $scopes = [];
        foreach ($config->targets as $target) {
            if (!$target instanceof stdClass || !is_string($target->package ?? null) || strlen($target->package) > 255
                || !preg_match('/\A[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+\z/', $target->package)
                || !is_string($target->profile ?? null) || !property_exists($config->profiles, $target->profile)) throw new RuntimeException('Invalid target');
            $user = property_exists($target, 'user') ? $target->user : 'all';
            if (($user !== 'all' && (!is_int($user) || $user < 0 || $user > 21474))
                || (property_exists($target, 'enabled') && !is_bool($target->enabled)) || (property_exists($target, 'cpu') && !is_bool($target->cpu))
                || (property_exists($target, 'hide_gpu_info') && !is_bool($target->hide_gpu_info))
                || (property_exists($target, 'defer_brand') && !is_bool($target->defer_brand))) throw new RuntimeException('Invalid target scope');
            $scope = $target->package . '|' . json_encode($user);
            if (isset($scopes[$scope])) throw new RuntimeException('Duplicate target scope');
            $scopes[$scope] = true;
        }
    }

    /** Resolve sibling group declarations, then encrypt the bound payload and sign exact ciphertext claims. */
    public static function seal(stdClass $payload, string $cpuid, string $key, string $secret): string
    {
        $payload = self::devicePayload($payload);
        self::validate($payload);
        $device = AuthService::deviceHash($cpuid);
        if ($device === '' || strlen($key) !== 32 || strlen($secret) !== 64) throw new RuntimeException('Invalid config binding/key');
        $salt = random_bytes(32);
        $nonce = random_bytes(24);
        $context = "nativeprofile.install.v1\nnative_profile\n" . $device;
        $derived = hash_hmac('sha256', "nativeprofile.install.key.v1\n" . $device . "\n" . bin2hex($salt), $key, true);
        $plain = json_encode(['device_hash' => $device, 'payload' => $payload], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        if (strlen($plain) > self::LIMIT) throw new RuntimeException('Configuration too large');
        $encrypted = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($plain, $context, $nonce, $derived);
        $sealed = 'NPC1' . $nonce . substr($encrypted, -16) . substr($encrypted, 0, -16);
        $claims = json_encode(['protocol' => 'nativeprofile.install.v1', 'module' => 'native_profile', 'device_hash' => $device,
            'salt' => bin2hex($salt), 'sealed' => base64_encode($sealed)], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        return json_encode(['payload' => base64_encode($claims), 'signature' => base64_encode(sodium_crypto_sign_detached($claims, $secret))], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    }

    /** Reuse existing device-field validation and ROOT paths after install.php authorizes this request. */
    public static function forDevice(array $request): string
    {
        if (!\validateDeviceReportFields($request, \getDeviceStringColumnLimits())) throw new RuntimeException('Invalid install identity');
        $directory = ROOT . 'res/nativeprofile/';
        $payload = json_decode(self::read($directory . 'config.json', self::LIMIT), false, 32, JSON_THROW_ON_ERROR);
        $keys = json_decode(self::read($directory . 'config-key.json', 4096), true, 8, JSON_THROW_ON_ERROR);
        $key = isset($keys['key']) && is_string($keys['key']) ? base64_decode($keys['key'], true) : false;
        $secret = AuthService::loadSecretKey($directory . 'auth-signing-key.json');
        if (!$payload instanceof stdClass || !is_string($key)) throw new RuntimeException('Invalid install resources');
        return self::seal($payload, $request['cpuid'], $key, $secret);
    }
}
