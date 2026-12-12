"""Run the production GLES string policy against the UE4 crash contract and retained old-header control."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent


def run(command, log, expected=0):
    """Retain full compiler/test output and require the expected process exit status."""
    result = subprocess.run([str(x) for x in command], capture_output=True, text=True)
    log.write_text(result.stdout + result.stderr)
    if result.returncode != expected:
        raise RuntimeError(str(log) + ': exit ' + str(result.returncode))
    return result.stdout


def policy_prefix(source):
    """Use the exact production policy definitions before the unrelated Android hook implementation."""
    marker = '#include "gpu-redaction-hooks.hpp"'
    assert source.count(marker) == 1
    return source.split(marker)[0]


def main():
    """Require an old-header failure and normal/sanitized passes, then compile the same checks for both Android ABIs."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--reference-header', type=Path, required=True)
    parser.add_argument('--ndk', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    results = {}
    for kind, source in [('reference', args.reference_header), ('candidate', ROOT / 'runtime/gpu-redaction.hpp')]:
        work = args.output / kind
        work.mkdir()
        (work / 'gpu-metadata-under-test.hpp').write_text(policy_prefix(source.read_text()))
        shutil.copyfile(ROOT / 'probe/gpu-string-policy-host.cpp', work / 'test.cpp')
        base = ['g++', '-std=c++17', '-O1', '-g', '-Wall', '-Wextra', '-Werror', '-pthread', '-I' + str(ROOT / 'runtime')]
        if kind == 'candidate':
            base.append('-DNATIVEPROFILE_GPU_METADATA_CAPTURE_TEST=1')
        binary = work / 'host'
        run(base + [work / 'test.cpp', '-o', binary], work / 'compile.log')
        text = run([binary], work / 'result.log', expected=1 if kind == 'reference' else 0)
        if kind == 'reference':
            assert 'FAIL ue4_renderer_contains_receives_nonnull_string' in text
            assert 'FAIL disabled_policy_preserves_provider_pointer' not in text
            results['reference_source_sha256'] = hashlib.sha256(source.read_bytes()).hexdigest()
        else:
            sanitized = work / 'sanitized'
            run(base + ['-fsanitize=address,undefined', '-fno-omit-frame-pointer', work / 'test.cpp', '-o', sanitized], work / 'sanitize-compile.log')
            run([sanitized], work / 'sanitize-result.log')
            toolchain = args.ndk / 'toolchains/llvm/prebuilt/linux-x86_64/bin/clang++'
            for abi, target in [('arm64', 'aarch64-linux-android26'), ('armv7', 'armv7a-linux-androideabi26')]:
                run([toolchain, '--target=' + target, '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror', '-pthread',
                     '-static-libstdc++', '-DNATIVEPROFILE_GPU_METADATA_CAPTURE_TEST=1', '-I' + str(ROOT / 'runtime'), work / 'test.cpp', '-o', work / ('policy-' + abi)], work / (abi + '-compile.log'))
        results[kind] = text.strip()
    results.update(verified=True, native_device_acceptance=False,
        sources={name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in
                 ['runtime/gpu-redaction.hpp', 'runtime/gpu-string-policy.hpp', 'probe/gpu-string-policy-host.cpp']})
    (args.output / 'result.json').write_text(json.dumps(results, indent=2) + '\n')
    print(json.dumps(results, indent=2))


if __name__ == '__main__':
    main()
