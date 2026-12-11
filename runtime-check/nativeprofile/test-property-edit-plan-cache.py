"""Compile the real property-plan cache contract and its uncached control for host or Android."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent


def main():
    """Retain build and execution receipts; cross-compilation alone never counts as device execution."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', required=True)
    parser.add_argument('--target')
    parser.add_argument('--reference-control', action='store_true')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    binary = args.output / ('property-edit-plan-cache' if args.target else 'property-edit-plan-cache.exe')
    command = [args.compiler, '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror', '-pthread', '-I', str(ROOT)]
    if args.target:
        command += ['--target=' + args.target, '-static-libstdc++']
    if args.reference_control:
        command.append('-DNA_PROPERTY_PLAN_REFERENCE_CONTROL=1')
    command += [str(ROOT / 'probe/property-edit-plan-cache-host.cpp'), '-o', str(binary)]
    result = subprocess.run(command, capture_output=True, encoding='utf-8', errors='replace')
    receipt = {'productionSourceSha256': hashlib.sha256((ROOT / 'runtime/property-edit-plan-cache.hpp').read_bytes()).hexdigest(),
        'referenceControl': args.reference_control,
        'build': {'command': command, 'returnCode': result.returncode, 'stdout': result.stdout, 'stderr': result.stderr}}
    if not result.returncode and not args.target:
        result = subprocess.run([str(binary.resolve())], capture_output=True, encoding='utf-8', timeout=30)
        receipt['execution'] = {'returnCode': result.returncode, 'stdout': result.stdout, 'stderr': result.stderr}
    receipt['returnCode'] = result.returncode
    (args.output / 'receipt.json').write_text(json.dumps(receipt, indent=2), encoding='utf-8')
    print(result.stdout, end='')
    print(result.stderr, end='')
    return result.returncode


if __name__ == '__main__':
    raise SystemExit(main())
