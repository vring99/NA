"""Compile real Ed25519 differential and allocation checks against the production signed-claims function."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent


def main():
    """Build an independent host or Android fixture, preserving exact compiler and execution receipts."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', required=True)
    parser.add_argument('--c-compiler', required=True)
    parser.add_argument('--target')
    parser.add_argument('--reference-control', action='store_true')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    common = ['-O2', '-I', str(ROOT), '-I', str(ROOT / 'third_party/mbedtls/include'),
              '-I', str(ROOT / 'third_party/monocypher')]
    target = ['--target=' + args.target] if args.target else []
    commands, objects = [], []
    for name in ('monocypher', 'monocypher-ed25519'):
        obj = args.output / (name + '.o')
        commands.append([args.c_compiler, '-std=c99', *common, *target, '-c',
                         str(ROOT / 'third_party/monocypher' / (name + '.c')), '-o', str(obj)])
        objects.append(str(obj))
    binary = args.output / ('signed-claims-cache' if args.target else 'signed-claims-cache.exe')
    command = [args.compiler, '-std=c++17', *common, *target, '-Wall', '-Wextra', '-Werror',
               '-Wno-mismatched-new-delete', '-pthread']
    if args.target:
        command.append('-static-libstdc++')
    if args.reference_control:
        command.append('-DNA_SIGNED_CLAIMS_REFERENCE_CONTROL=1')
    commands.append([*command, str(ROOT / 'probe/signed-claims-cache-host.cpp'), *objects, '-o', str(binary)])
    receipt = {'productionSourceSha256': hashlib.sha256((ROOT / 'runtime/auth_protocol.hpp').read_bytes()).hexdigest(),
               'referenceControl': args.reference_control, 'builds': []}
    for command in commands:
        result = subprocess.run(command, capture_output=True, encoding='utf-8', errors='replace')
        receipt['builds'].append({'command': command, 'returnCode': result.returncode,
                                  'stdout': result.stdout, 'stderr': result.stderr})
        if result.returncode:
            break
    if not result.returncode and not args.target:
        result = subprocess.run([str(binary.resolve())], capture_output=True, encoding='utf-8', timeout=60)
        receipt['execution'] = {'returnCode': result.returncode, 'stdout': result.stdout, 'stderr': result.stderr}
    receipt['returnCode'] = result.returncode
    (args.output / 'receipt.json').write_text(json.dumps(receipt, indent=2), encoding='utf-8')
    print(result.stdout, end='')
    print(result.stderr, end='')
    return result.returncode


if __name__ == '__main__':
    raise SystemExit(main())
