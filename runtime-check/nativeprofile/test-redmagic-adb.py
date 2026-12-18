"""Run public RedMagic-shape regressions without altering the installed module or device configuration."""
from pathlib import Path
import argparse
import shlex
import subprocess

NATIVE = Path(__file__).resolve().parent


def main():
    """Build both ABIs, retain exact results and remove only this run's test executables."""
    parser = argparse.ArgumentParser()
    parser.add_argument('serial')
    parser.add_argument('label')
    parser.add_argument('--regressions', action='store_true')
    args = parser.parse_args()
    if any(c not in 'abcdefghijklmnopqrstuvwxyz0123456789-' for c in args.label): parser.error('lowercase unique label required')
    output = NATIVE / 'build/redmagic-brand-20261105' / args.label
    output.mkdir(parents=True, exist_ok=False)
    compiler = NATIVE / 'build/toolchains/android-ndk-r27d/toolchains/llvm/prebuilt/windows-x86_64/bin/clang++.exe'
    adb = ['adb', '-s', args.serial]
    sources = [('brand', 'probe/redmagic-brand.cpp')]
    if args.regressions: sources += [('area', 'property_area_tests.cpp'), ('profile', 'profile_tests.cpp')]
    failures = 0
    for abi, triple in [('arm64', 'aarch64-linux-android26'), ('armv7', 'armv7a-linux-androideabi26')]:
        for name, source in sources:
            label = abi + '-' + name
            binary = output / label
            result = subprocess.run([str(compiler), '--target=' + triple, '-std=c++17', '-O1', '-static-libstdc++', '-I', str(NATIVE), str(NATIVE / source), '-o', str(binary)], capture_output=True, timeout=90)
            (output / (label + '-compile.log')).write_bytes(result.stdout + result.stderr)
            if result.returncode: raise RuntimeError(result.stderr.decode(errors='replace'))
            remote = '/data/local/tmp/na-redmagic-' + args.label + '-' + label
            subprocess.run(adb + ['push', str(binary), remote], check=True, capture_output=True, timeout=30)
            try:
                result = subprocess.run(adb + ['shell', '-T', 'chmod 700 ' + shlex.quote(remote) + ' && ' + shlex.quote(remote)], capture_output=True, timeout=30)
                (output / (label + '.log')).write_bytes(result.stdout + result.stderr + b'\nexit=' + str(result.returncode).encode() + b'\n')
                print(label, 'exit=' + str(result.returncode), result.stdout.decode(errors='replace').splitlines()[-1], flush=True)
                failures += bool(result.returncode)
            finally:
                subprocess.run(adb + ['shell', 'rm', '-f', remote], check=True, capture_output=True, timeout=15)
    return int(bool(failures))


if __name__ == '__main__':
    raise SystemExit(main())
