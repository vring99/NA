"""Build the CPU directory core, cleanup tests and VFS client without seccomp; never install or contact a device."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def digest(path):
    """Hash one complete public build input or artifact without reading device configuration or signing material."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def execute(command, log):
    """Retain exact compiler arguments and diagnostics, stopping on a real nonzero compiler exit."""
    result = subprocess.run([str(part) for part in command], capture_output=True, text=True,
                            encoding='utf-8', errors='replace', timeout=180)
    record = {'command': [str(part) for part in command], 'exit_code': result.returncode,
              'stdout': result.stdout, 'stderr': result.stderr}
    log.write_text(json.dumps(record, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    if result.returncode:
        print(result.stdout + result.stderr, end='')
        raise RuntimeError('Compilation failed: ' + str(log))
    return record


def fixtures(catalog):
    """Select each existing public CPU sysfs profile verbatim; do not alter values, states, target lists or active phone settings."""
    document = json.loads(catalog.read_text(encoding='utf-8-sig'))
    profiles = document['config']['profiles']
    selected = {name: profile['cpu_sysfs'] for name, profile in profiles.items() if 'cpu_sysfs' in profile}
    if not selected or any(not isinstance(nodes, dict) or not nodes for nodes in selected.values()):
        raise ValueError('No complete public CPU directory fixture is available')
    return selected


def build(root, ndk, output, catalog):
    """Compile both model/test ABIs only; excluded syscall experiments cannot enter this build's artifact list."""
    platform = 'windows-x86_64' if sys.platform == 'win32' else 'linux-x86_64'
    suffix = '.exe' if sys.platform == 'win32' else ''
    toolchain = ndk / 'toolchains/llvm/prebuilt' / platform / 'bin'
    cc, cxx = (toolchain / (name + suffix) for name in ('clang', 'clang++'))
    if not cc.is_file() or not cxx.is_file():
        raise ValueError('The specified NDK toolchain is unavailable')
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError('Use a new empty output directory; stale experimental binaries must not enter this build')
    output.mkdir(parents=True, exist_ok=True)
    source = root / 'cpu-directory'
    data = fixtures(catalog)
    fixture = output / 'cpu-fixtures.json'
    fixture.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    records, artifacts = [], []
    for abi, target in (('arm64', 'aarch64-linux-android29'), ('armv7', 'armv7a-linux-androideabi29')):
        common = ['--target=' + target, '-O2', '-Wall', '-Wextra', '-Werror']
        objects = {}
        for name in ('model', 'transaction'):
            objects[name] = output / (name + '-' + abi + '.o')
            records.append(execute([cc, *common, '-std=c11', '-fPIC', '-c', source / (name + '.c'), '-o', objects[name]],
                                   output / ('compile-' + name + '-' + abi + '.json')))
        link = ['-std=c++17', '-static-libstdc++', '-fPIE', '-pie', '-I', root,
                '-I', source, '-Wl,-z,max-page-size=16384']
        programs = ['model-test', 'fixture-child-test', 'transaction-test', 'kernel-model-test']
        for program in programs:
            destination = output / (program + '-' + abi)
            command = [cxx, *common, *link, source / (program + '.cpp')]
            if program != 'fixture-child-test':
                command.append(objects['model'])
            if program == 'transaction-test':
                command.append(objects['transaction'])
            command.extend(('-o', destination))
            records.append(execute(command, output / ('link-' + program + '-' + abi + '.json')))
            artifacts.append({'file': destination.name, 'abi': abi, 'bytes': destination.stat().st_size,
                              'sha256': digest(destination)})
    inputs = [source / name for name in ('model.h', 'model.c', 'model-test.cpp', 'kernel-model-test.cpp', 'fixture-child.hpp',
                                       'fixture-child-test.cpp', 'transaction.h', 'transaction.c',
                                       'model-protocol.h', 'transaction-test.cpp', 'build.py')]
    inputs.extend(root / name for name in ('profile.hpp', 'cpu_sysfs_config.hpp', 'json.hpp',
                                          'runtime/cpu-filesystem.hpp'))
    manifest = {
        'kind': 'isolated-prototype-only', 'production_integrated': False,
        'runtime_or_module_rebuilt': False, 'installed': False, 'duck_acceptance': False,
        'kernel_module_built': False,
        'seccomp_used': False, 'no_new_privs_changed': False,
        'excluded_experiments': ['cpu-directory/experiments/seccomp'],
        'inputs': {str(path.relative_to(root)): digest(path) for path in inputs},
        'catalog_sha256': digest(catalog), 'fixture_sha256': digest(fixture),
        'fixture_records': {name: len(nodes) for name, nodes in data.items()},
        'artifacts': artifacts, 'build_steps': len(records),
        'limitations': [
            'Only portable model, transaction/client-ABI, explicit-tree VFS client and owned-process cleanup tests are built.',
            'The seccomp experiments are excluded by the user and are not a production backend candidate.',
            'This build does not route an application filesystem call or implement a kernel directory backend.',
            'No production package, phone installation, original Duck acceptance or security-level claim is generated.'
        ]
    }
    (output / 'build-receipt.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'output': str(output), 'artifacts': artifacts, 'production_integrated': False}, ensure_ascii=False))


def main():
    """Require an explicit NDK and retain all compiler outputs within the requested prototype output directory."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ndk', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--catalog', type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    catalog = args.catalog or root.parents[1] / 'res/nativeprofile/config.json'
    build(root, args.ndk.resolve(), args.output.resolve(), catalog.resolve())


if __name__ == '__main__':
    main()
