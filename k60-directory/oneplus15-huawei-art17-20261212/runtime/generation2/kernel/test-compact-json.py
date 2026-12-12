"""Run differential and uncached-allocation checks for compact startup JSON codecs."""
import argparse
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent


def main():
    """Build the actual codec fixture on the host or Android and preserve its complete receipts."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', required=True)
    parser.add_argument('--target')
    parser.add_argument('--reference-control', action='store_true')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    binary = args.output / ('compact-json' if args.target else 'compact-json.exe')
    command = [args.compiler, '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror',
               '-Wno-mismatched-new-delete', '-I', str(ROOT),
               '-DNA_COMPACT_JSON_REFERENCE=' + ('1' if args.reference_control else '0')]
    if args.target:
        command += ['--target=' + args.target, '-static-libstdc++', '-Wl,-z,max-page-size=16384']
    else:
        command += ['-static-libgcc', '-static-libstdc++']
    command += [str(ROOT / 'probe/compact-json-host.cpp'), '-o', str(binary)]
    result = subprocess.run(command, capture_output=True, encoding='utf-8', errors='replace')
    receipt = {'referenceControl': args.reference_control,
               'build': {'command': command, 'returnCode': result.returncode, 'stdout': result.stdout, 'stderr': result.stderr}}
    if not result.returncode and not args.target:
        environment = dict(os.environ)
        path_key = next((key for key in environment if key.upper() == 'PATH'), 'PATH')
        environment[path_key] = str(Path(args.compiler).resolve().parent) + os.pathsep + environment.get(path_key, '')
        result = subprocess.run([str(binary.resolve())], capture_output=True, encoding='utf-8', timeout=60, env=environment)
        receipt['execution'] = {'returnCode': result.returncode, 'stdout': result.stdout, 'stderr': result.stderr}
    receipt['returnCode'] = result.returncode
    (args.output / 'receipt.json').write_text(json.dumps(receipt, indent=2), encoding='utf-8')
    print(result.stdout, end='')
    print(result.stderr, end='')
    return result.returncode


if __name__ == '__main__':
    raise SystemExit(main())
