<?php
require dirname(__DIR__) . '/app/nativeprofile/InstallConfig.php';

/** Verify the real payload validator accepts captured registers and rejects neighboring unsafe paths and wrong flag types. */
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
}

testNativeProfileCpuRegisters();
echo "PASS captured identification bytes, bounded register paths, GPU/startup flag types and complete catalog\n";
