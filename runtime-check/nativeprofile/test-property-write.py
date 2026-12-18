"""Build a regression against the actual reviewed private-area writer; never contact a phone."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent


def main():
    """Extract the selected production body, compile it and optionally execute a native host fixture."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', required=True)
    parser.add_argument('--target')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    source_path = ROOT / 'runtime/runtime.cpp'
    source = source_path.read_text(encoding='utf-8')
    start = source.index('bool write_property(')
    end = source.index('/** Copy selected property areas', start)
    (args.output / 'property-write-under-test.inc').write_text(source[start:end], encoding='utf-8')
    binary = args.output / ('property-write' if args.target else 'property-write.exe')
    command = [args.compiler, '-std=c++17', '-O1', '-Wall', '-Wextra', '-Werror', '-I', str(ROOT), '-I', str(args.output)]
    if args.target:
        command += ['--target=' + args.target, '-static-libstdc++']
    command += [str(ROOT / 'probe/property-write-host.cpp'), '-o', str(binary)]
    build = subprocess.run(command, capture_output=True, encoding='utf-8')
    receipt = {'source_sha256': hashlib.sha256(source_path.read_bytes()).hexdigest(), 'command': command,
               'exit_code': build.returncode, 'stdout': build.stdout, 'stderr': build.stderr}
    (args.output / 'build.json').write_text(json.dumps(receipt, indent=2), encoding='utf-8')
    print(build.stdout, build.stderr)
    if build.returncode:
        return build.returncode
    return 0 if args.target else subprocess.run([str(binary)]).returncode


if __name__ == '__main__':
    raise SystemExit(main())
