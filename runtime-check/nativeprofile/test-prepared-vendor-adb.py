"""Run actual production final-view validation in disposable namespaces on an explicitly selected phone."""
from pathlib import Path
import argparse
import re
import shlex
import subprocess


def main():
    """Compile both ABIs from an explicit reviewed source and retain independent pass/fail evidence."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--serial', required=True)
    parser.add_argument('--source', required=True)
    parser.add_argument('--tag', required=True)
    parser.add_argument('--adb', default='adb')
    args = parser.parse_args()
    if not re.fullmatch(r'[\w.-]+', args.serial) or not re.fullmatch(r'[a-z0-9-]+', args.tag):
        parser.error('Explicit device serial and a unique result tag are required')
    root = Path(__file__).resolve().parent
    source = Path(args.source).resolve()
    if not all((source / name).is_file() for name in ('runtime.cpp', 'runtime_tail.inc', 'prepared-properties.hpp')):
        parser.error('An explicit complete reviewed runtime source is required')
    output = root / 'build/prepared-vendor' / args.tag
    output.mkdir(parents=True, exist_ok=False)
    compiler = root / 'build/toolchains/android-ndk-r27d/toolchains/llvm/prebuilt/windows-x86_64/bin/clang++.exe'
    base = [args.adb, '-s', args.serial]
    failures = 0
    for abi, triple in [('arm64', 'aarch64-linux-android26'), ('armv7', 'armv7a-linux-androideabi26')]:
        binary = output / abi
        flags = ['--target=' + triple, '-std=c++17', '-O2', '-static-libstdc++', '-fno-exceptions',
                 '-DJSON_NOEXCEPTION', '-DNATIVEPROFILE_DEBUG=0', '-ffunction-sections', '-fdata-sections',
                 '-Wl,--gc-sections', '-fPIE', '-pie']
        for folder in [source, root, root / 'build/runtime/release', root / 'third_party/mbedtls/include', root / 'third_party/monocypher']:
            flags += ['-I', str(folder)]
        compiled = subprocess.run([str(compiler), *flags, str(root / 'probe/prepared-vendor-device.cpp'), '-o', str(binary), '-llog'], capture_output=True, timeout=90)
        (output / (abi + '-compile.log')).write_bytes(compiled.stdout + compiled.stderr)
        if compiled.returncode:
            raise RuntimeError(compiled.stderr.decode('utf-8', 'replace'))
        remote = '/data/local/tmp/na-prepared-vendor-' + args.tag + '-' + abi
        subprocess.run(base + ['push', str(binary), remote], check=True, capture_output=True, timeout=20)
        try:
            command = 'chmod 700 ' + remote + ' && /data/adb/modules/native_profile/bin/nativeprofile-status-arm64 --web-read | ' + remote
            result = subprocess.run(base + ['shell', '-T', 'su -c ' + shlex.quote(command)], capture_output=True, timeout=40)
            log = result.stdout + result.stderr + ('\nexit=' + str(result.returncode) + '\n').encode()
            (output / (abi + '.log')).write_bytes(log)
            print(abi + '\n' + log.decode('utf-8', 'replace'))
            if result.returncode or not re.search(rb'RESULT checks=\d+ failures=0\b', result.stdout):
                failures += 1
        finally:
            subprocess.run(base + ['shell', 'su -c ' + shlex.quote('rm -f ' + remote)], check=True, capture_output=True, timeout=10)
    return 1 if failures else 0


if __name__ == '__main__':
    raise SystemExit(main())
