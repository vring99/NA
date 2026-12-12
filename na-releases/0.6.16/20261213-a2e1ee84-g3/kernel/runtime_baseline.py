"""Reject model/CPU runtime source regressions before compilation or packaging."""
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BASELINE = ROOT / 'runtime/RUNTIME_BASELINE.json'
REQUIRED_INPUTS = {
    'runtime/runtime.cpp', 'runtime/runtime_tail.inc', 'runtime/file-view.hpp',
    'runtime/sysfs-identity.hpp', 'runtime/status.cpp', 'profile.hpp',
    'backend_plan.hpp', 'build-runtime.ps1', 'build-apps.ps1',
    'runtime/initialization-channel.hpp', 'runtime/vulkan-startup.hpp', 'startup_wait.hpp',
    'runtime/cache_daemon.cpp', 'process_route.hpp', 'android_version_sync.hpp',
    'vendor_identity.hpp', 'runtime/prepared-properties.hpp',
    'build_identity.hpp', 'property_area.hpp', 'cpu_data.hpp', 'cpu_sysfs_config.hpp',
    'cpu_sysfs_tree.hpp', 'runtime/cpu-sysfs-view.hpp', 'runtime/mount-isolation.hpp',
    'runtime/cpu-filesystem.hpp', 'runtime/cpu-source-access.hpp', 'runtime/cpu-filesystem-view.hpp',
    'runtime/cache.hpp', 'runtime/cache_client.cpp', 'runtime/auth_protocol.hpp',
    'compact_json.hpp', 'runtime/cache_ipc.hpp',
    'runtime/property-edit-plan-cache.hpp',
    'module/sepolicy.rule',
    'runtime/cpu-directory-view.hpp', 'cpu-directory/client.hpp', 'cpu-directory/channel.hpp',
    'runtime/install_names.hpp', 'runtime/install_names_schema.hpp', 'runtime/installation-status.hpp',
    'module/cpu-directory.sh', 'module/kernel-modules.sh', 'module/identity.sh', 'module/post-fs-data.sh',
    'runtime/auth.cpp', 'tools/cloud-runtime-build.py',
    'file-view/na_file_view_protocol.h', 'file-view/cpu-path.h',
    'file-view/gpu-mapping-paths.h', 'runtime/gpu-maps-view.hpp',
    'runtime/gpu-redaction.hpp', 'runtime/gpu-redaction-hooks.hpp', 'runtime/gpu-string-policy.hpp',
    'runtime/gpu-redaction-api.hpp', 'runtime/gpu-redaction-runtime.cpp', 'runtime/gpu-redaction-container.hpp',
    'tools/gpu_redaction_package.py', 'tools/build-gpu-redaction.py', 'module/gpu-redaction.sh',
    'module/service.sh', 'module/customize.sh', 'module/uninstall.sh',
}


REQUIRED_INPUTS.update({'cpu_data.hpp', 'runtime/vulkan-startup.hpp'})
REQUIRED_INPUTS.update({'runtime/gpu-vulkan-redaction.hpp', 'tools/package-gpu-redaction-cloud.py'})


REQUIRED_INPUTS.update({'runtime/deferred-brand.hpp', 'runtime/deferred-brand-dex.hpp',
    'brand-startup/src/io/nativeprofile/startup/DeferredBrand.java', 'brand-startup/build-dex.py'})

REQUIRED_INPUTS.update({'huawei_framework_config.hpp', 'runtime/huawei-framework.hpp',
    'runtime/huawei-framework-dex.hpp', 'huawei-framework/build-cloud.py',
    'huawei-framework/src/com/huawei/system/BuildEx.java',
    'huawei-framework/src/com/huawei/android/os/BuildEx.java',
    'huawei-framework/src/io/nativeprofile/framework/CapturedClasses.java',
    'huawei-framework/tests/MetadataInitializationTest.java'})


def verify_baseline(root=ROOT, runtime=None):
    """Check every pinned runtime input, including explicit alternate source directories."""
    root = Path(root)
    runtime = Path(runtime) if runtime is not None else root / 'runtime'
    record = json.loads((root / 'runtime/RUNTIME_BASELINE.json').read_text(encoding='utf-8'))
    files = record['files']
    if set(files) != REQUIRED_INPUTS or record.get('gpu_supported') is not False:
        raise ValueError('Runtime baseline is incomplete')
    for name, expected in files.items():
        relative = Path(name)
        if relative.is_absolute() or '..' in relative.parts:
            raise ValueError('Unsafe runtime baseline path: ' + name)
        path = runtime / name[8:] if name.startswith('runtime/') else root / name
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError('Runtime source differs from reviewed baseline (base ' + record['release'] + '): ' + name)
    return record


def main():
    """Expose the same source gate to standalone runtime builds and package builds."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-source-directory', type=Path)
    args = parser.parse_args()
    record = verify_baseline(runtime=args.runtime_source_directory)
    print('PASS runtime source gate: base ' + record['release'] + ', ' +
          str(len(record['files'])) + ' pinned inputs, legacy GPU replacement retired')


if __name__ == '__main__':
    main()
