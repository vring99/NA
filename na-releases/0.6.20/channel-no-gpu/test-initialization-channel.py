"""Build the real initialization channel fixture, including fragmented and bounded publication contracts."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent


def main():
    """Build the real channel; an explicit retained-socket scope excludes unchanged SELinux-dependent reconnect acceptance."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', required=True)
    parser.add_argument('--target')
    parser.add_argument('--reference-control', action='store_true')
    parser.add_argument('--retained-socket-only', action='store_true', help='Run changed Channel contracts without claiming SELinux reconnect acceptance')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    header = ROOT / 'runtime/initialization-channel.hpp'
    include = header.parent
    if args.reference_control:
        include = args.output / 'reference'
        include.mkdir()
        original = subprocess.run(['git', 'show', 'HEAD:moudule-lib/nativeprofile/runtime/initialization-channel.hpp'],
                                  cwd=ROOT, capture_output=True, check=True).stdout
        header = include / 'initialization-channel.hpp'
        header.write_bytes(original)
    binary = args.output / 'initialization-channel'
    command = [args.compiler, '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror',
               '-I', str(include), '-I', str(ROOT)]
    if args.target:
        command += ['--target=' + args.target, '-static-libstdc++', '-Wl,-z,max-page-size=16384']
    command += [str(ROOT / 'probe/initialization-channel.cpp'), '-o', str(binary)]
    built = subprocess.run(command, capture_output=True, encoding='utf-8', errors='replace')
    receipt = {'referenceControl': args.reference_control, 'reconnectAcceptance': not args.retained_socket_only, 'headerSha256': hashlib.sha256(header.read_bytes()).hexdigest(),
               'fixtureSha256': hashlib.sha256((ROOT / 'probe/initialization-channel.cpp').read_bytes()).hexdigest(),
               'build': {'returnCode': built.returncode, 'stdout': built.stdout, 'stderr': built.stderr},
               'returnCode': built.returncode}
    if not built.returncode:
        receipt['binarySha256'] = hashlib.sha256(binary.read_bytes()).hexdigest()
        if not args.target:
            ran = subprocess.run([str(binary.resolve()), *(['--retained-socket-only'] if args.retained_socket_only else [])], capture_output=True, encoding='utf-8', timeout=60)
            receipt['execution'] = {'returnCode': ran.returncode, 'stdout': ran.stdout, 'stderr': ran.stderr}
            receipt['returnCode'] = ran.returncode
            print(ran.stdout, end='')
            print(ran.stderr, end='')
    print(built.stderr, end='')
    (args.output / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
    return receipt['returnCode']


if __name__ == '__main__':
    raise SystemExit(main())
