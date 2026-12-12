<?php
/** Exercise captured GPU metadata validation through the production catalog validator. */
require dirname(__DIR__, 3) . '/app/nativeprofile/InstallConfig.php';

$checks = 0;
$failures = 0;

/** Require the production validator to accept or reject one independently described catalog. */
function naCapturedGpuCheck(stdClass $payload, bool $expected, string $label): void
{
    global $checks, $failures;
    ++$checks;
    $valid = true;
    try {
        \app\nativeprofile\InstallConfig::validate($payload);
    } catch (RuntimeException $error) {
        $valid = false;
    }
    if ($valid !== $expected) {
        ++$failures;
        echo 'FAIL ', $label, PHP_EOL;
    }
}

$catalog = json_decode(file_get_contents($argv[1] ?? dirname(__DIR__, 3) . '/res/nativeprofile/config.json'), false, 512, JSON_THROW_ON_ERROR);
naCapturedGpuCheck($catalog, true, 'actual catalog with imported capture');
$gpu = $catalog->config->profiles->huawei_bra_al00_mate60_android12->gpu_metadata;
$base = (object)['config' => (object)['schema' => 1, 'enabled' => true,
    'profiles' => (object)['p' => (object)['gpu_metadata' => $gpu]],
    'targets' => [(object)['package' => 'io.nativeprofile.fixture', 'profile' => 'p', 'user' => 'all', 'hide_gpu_info' => true]]], 'cpu' => new stdClass()];
naCapturedGpuCheck($base, true, 'minimal captured profile');
foreach ([null, false, 1, 'capture', [], new stdClass(), (object)['vendor' => 'HUAWEI']] as $invalid) {
    $payload = unserialize(serialize($base));
    $payload->config->profiles->p->gpu_metadata = $invalid;
    naCapturedGpuCheck($payload, false, 'invalid metadata shape');
}
foreach (['', str_repeat('x', 256), "line\nbreak", "nul\0byte", 7, null] as $invalid) {
    $payload = unserialize(serialize($base));
    $payload->config->profiles->p->gpu_metadata->renderer = $invalid;
    naCapturedGpuCheck($payload, false, 'invalid captured string');
}
$payload = unserialize(serialize($base));
$payload->config->profiles->p->gpu_metadata->renderer = str_repeat('x', 255);
naCapturedGpuCheck($payload, true, 'maximum permitted bytes');
$payload = unserialize(serialize($base));
$payload->config->profiles->p->gpu_metadata->extra = 'unexpected';
naCapturedGpuCheck($payload, false, 'unknown metadata field');
echo 'GPU_CAPTURED_PROFILE checks=', $checks, ' failures=', $failures, PHP_EOL;
exit($failures ? 1 : 0);
