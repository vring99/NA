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
    'runtime/initialization-channel.hpp', 'startup_wait.hpp',
    'runtime/cache_daemon.cpp', 'process_route.hpp', 'android_version_sync.hpp',
    'vendor_identity.hpp', 'runtime/prepared-properties.hpp',
    'build_identity.hpp', 'property_area.hpp', 'cpu_data.hpp', 'cpu_sysfs_config.hpp',
    'cpu_sysfs_tree.hpp', 'runtime/cpu-sysfs-view.hpp', 'runtime/mount-isolation.hpp',
    'runtime/cpu-filesystem.hpp', 'runtime/cpu-source-access.hpp', 'runtime/cpu-filesystem-view.hpp',
    'runtime/cache.hpp', 'runtime/cache_client.cpp', 'runtime/auth_protocol.hpp',
    'compact_json.hpp', 'runtime/cache_ipc.hpp',
    'runtime/property-edit-plan-cache.hpp',
    'runtime/framework-compat.hpp', 'runtime/auth.cpp',
    'third_party/jvmti/jvmti.h', 'third_party/jvmti/LICENSE',
    'build-framework-compat.py', 'framework-compat/GenerateNotificationCompat.java', 'framework-compat/agent.c',
    'framework-compat/dependencies.json', 'module/framework-compat.sh',
    'module/post-fs-data.sh', 'module/service.sh', 'module/customize.sh', 'module/sepolicy.rule', 'module/uninstall.sh',
    'tools/cloud-runtime-link.yml', 'tools/cloud-runtime-build.py',
}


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
          str(len(record['files'])) + ' pinned inputs, GPU retired')


if __name__ == '__main__':
    main()
