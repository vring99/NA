<?php
require dirname(__DIR__) . '/app/nativeprofile/InstallConfig.php';

/** Verify captured registers, bounded paths, feature flag types and both sides of the 96 KiB config budget. */
function testNativeProfileCpuRegisters(): void
{
    $source = json_decode(file_get_contents(dirname(__DIR__) . '/res/nativeprofile/config.json'), false, 32, JSON_THROW_ON_ERROR);
    $source->config->property_removal_groups = $source->property_removal_groups;
    unset($source->property_removal_groups);
    app\nativeprofile\InstallConfig::validate($source);
    $nodes = $source->config->profiles->huawei_bra_al00_mate60_android12->cpu_sysfs;
    if ($nodes->{'cpu0/regs/identification/midr_el1'} !== "0x00000000411fd461\n"
        || $nodes->{'cpu4/regs/identification/midr_el1'} !== "0x00000000482fd422\n"
        || $nodes->{'cpu7/regs/identification/revidr_el1'} !== "0x0000000000000000\n") {
        throw new RuntimeException('Captured identification bytes changed');
    }
    $valid = unserialize(serialize($source));
    $valid->config->profiles->huawei_bra_al00_mate60_android12->cpu_sysfs->{'cpu255/regs/identification/midr_el1'} = "0x00000000411fd461\n";
    app\nativeprofile\InstallConfig::validate($valid);
    foreach ([
        'cpu256/regs/identification/midr_el1', 'cpu00/regs/identification/revidr_el1',
        'cpu0/regs/identification/midr_EL1', 'cpu0/regs/identification/unknown',
        'cpu0/regs/../identification/midr_el1', 'cpufreq/policy0/regs/identification/midr_el1',
        '/sys/devices/system/cpu/cpu0/regs/identification/midr_el1',
    ] as $path) {
        $invalid = unserialize(serialize($source));
        $invalid->config->profiles->huawei_bra_al00_mate60_android12->cpu_sysfs->$path = "0x0\n";
        $rejected = false;
        try {
            app\nativeprofile\InstallConfig::validate($invalid);
        } catch (RuntimeException $error) {
            $rejected = true;
        }
        if (!$rejected) throw new RuntimeException('Unsafe identification path accepted: ' . $path);
    }
    foreach (['hide_gpu_info', 'defer_brand'] as $flag) {
        $invalid = unserialize(serialize($source));
        $invalid->config->targets[0]->$flag = 'true';
        $rejected = false;
        try {
            app\nativeprofile\InstallConfig::validate($invalid);
        } catch (RuntimeException $error) {
            $rejected = true;
        }
        if (!$rejected) throw new RuntimeException('Wrong target flag type accepted: ' . $flag);
    }
    $paths = $source->config->profiles->huawei_bra_al00_mate60_android12->cpu_sysfs_absent_paths ?? null;
    if (!is_array($paths) || count($paths) !== 17) throw new RuntimeException('Captured missing-leaf catalog incomplete');
    foreach ([
        null, ['/proc/cpuinfo'], ['/sys/devices/soc0/uevent'], ['/sys/devices/soc0/../soc0/soc_id'],
        ['/sys/class/kgsl/kgsl-3d0/gpuclk/child'], [1],
        ['/sys/devices/soc0/soc_id', '/sys/devices/soc0/soc_id'],
        array_fill(0, 33, '/sys/devices/soc0/soc_id'),
    ] as $paths) {
        $invalid = unserialize(serialize($source));
        $invalid->config->profiles->huawei_bra_al00_mate60_android12->cpu_sysfs_absent_paths = $paths;
        $rejected = false;
        try {
            app\nativeprofile\InstallConfig::validate($invalid);
        } catch (RuntimeException $error) {
            $rejected = true;
        }
        if (!$rejected) throw new RuntimeException('Invalid external missing-leaf selection accepted');
    }
    $invalid = unserialize(serialize($source));
    unset($invalid->config->profiles->huawei_bra_al00_mate60_android12->cpu_sysfs);
    $rejected = false;
    try {
        app\nativeprofile\InstallConfig::validate($invalid);
    } catch (RuntimeException $error) {
        $rejected = true;
    }
    if (!$rejected) throw new RuntimeException('External missing leaves accepted without explicit CPU snapshot');
    $legacy = unserialize(serialize($source));
    unset($legacy->config->profiles->huawei_bra_al00_mate60_android12->cpu_sysfs_absent_paths);
    app\nativeprofile\InstallConfig::validate($legacy);
    $budget = unserialize(serialize($source));
    $sample = serialize($source->config->profiles->huawei_bra_al00_mate60_android12);
    $number = 0;
    while (strlen(json_encode($budget->config, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)) <= 65536) {
        $budget->config->profiles->{'budget_' . $number++} = unserialize($sample);
    }
    app\nativeprofile\InstallConfig::validate($budget);
    while (strlen(json_encode($budget->config, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)) <= app\nativeprofile\InstallConfig::CONFIG_LIMIT) {
        $budget->config->profiles->{'budget_' . $number++} = unserialize($sample);
    }
    $rejected = false;
    try {
        app\nativeprofile\InstallConfig::validate($budget);
    } catch (RuntimeException $error) {
        $rejected = true;
    }
    if (!$rejected) throw new RuntimeException('Oversized configuration accepted');
}

testNativeProfileCpuRegisters();
echo "PASS captured registers, path and flag rejection, retained-profile capacity and oversized-config rejection\n";
