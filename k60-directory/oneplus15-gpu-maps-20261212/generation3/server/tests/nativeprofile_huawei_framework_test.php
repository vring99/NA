<?php
require dirname(__DIR__) . '/app/nativeprofile/InstallConfig.php';

/** Verify explicit captured framework metadata and reject malformed blocks without changing legacy catalog behavior. */
function testNativeProfileHuaweiFramework(): void
{
    $source = json_decode(file_get_contents(dirname(__DIR__) . '/res/nativeprofile/config.json'), false, 32, JSON_THROW_ON_ERROR);
    $source->config->property_removal_groups = $source->property_removal_groups;
    unset($source->property_removal_groups);
    app\nativeprofile\InstallConfig::validate($source);
    $profile = $source->config->profiles->huawei_bra_al00_mate60_android12;
    if (($profile->huawei_framework->os_brand ?? null) !== 'harmony'
        || ($profile->huawei_framework->emui_sdk ?? null) !== 31
        || ($profile->huawei_framework->emui_sub_sdk ?? null) !== 15) {
        throw new RuntimeException('Captured Huawei framework metadata changed');
    }
    $legacy = unserialize(serialize($source));
    unset($legacy->config->profiles->huawei_bra_al00_mate60_android12->huawei_framework);
    app\nativeprofile\InstallConfig::validate($legacy);
    foreach ([
        null, true, 'harmony', [], new stdClass(),
        (object) ['os_brand' => 'harmony', 'emui_sdk' => '31', 'emui_sub_sdk' => 15],
        (object) ['os_brand' => 'harmony', 'emui_sdk' => true, 'emui_sub_sdk' => 15],
        (object) ['os_brand' => 'harmony', 'emui_sdk' => -1, 'emui_sub_sdk' => 15],
        (object) ['os_brand' => 'harmony', 'emui_sdk' => 31, 'emui_sub_sdk' => 1025],
        (object) ['os_brand' => "harmony\n", 'emui_sdk' => 31, 'emui_sub_sdk' => 15],
        (object) ['os_brand' => '', 'emui_sdk' => 31, 'emui_sub_sdk' => 15],
        (object) ['os_brand' => 'harmony', 'emui_sdk' => 31, 'emui_sub_sdk' => 15, 'unexpected' => 1],
    ] as $invalid) {
        $broken = unserialize(serialize($source));
        $broken->config->profiles->huawei_bra_al00_mate60_android12->huawei_framework = $invalid;
        $rejected = false;
        try {
            app\nativeprofile\InstallConfig::validate($broken);
        } catch (RuntimeException $error) {
            $rejected = true;
        }
        if (!$rejected) throw new RuntimeException('Malformed Huawei framework metadata accepted');
    }
}

testNativeProfileHuaweiFramework();
echo "PASS captured Huawei metadata, legacy compatibility and malformed-value rejection\n";
