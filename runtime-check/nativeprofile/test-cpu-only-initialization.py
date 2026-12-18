"""Observe the actual property-plan wrapper without loading or modifying any phone."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent


def main():
    """Build in an explicit output directory and retain the source identity and real execution results."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--include', type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    path = ROOT / 'runtime/runtime_tail.inc'
    runtime = path.read_text(encoding='utf-8')
    start = runtime.index('std::map<std::string, std::vector<Edit>> cached_profile_edits(')
    stop = runtime.index('\nstruct SharedStatus', start)
    (args.output / 'cpu-only-property-plan-under-test.inc').write_text(runtime[start:stop], encoding='utf-8')
    executable = args.output / 'cpu-only-initialization.exe'
    command = [str(args.compiler), '-std=c++17', '-O1', '-static', '-Wall', '-Wextra', '-Werror',
               '-I', str(ROOT), '-I', str(args.output)]
    if args.include:
        command += ['-include', str(args.include.resolve())]
    command += [str(ROOT / 'probe/cpu-only-initialization-host.cpp'), '-o', str(executable)]
    build = subprocess.run(command, capture_output=True, text=True, encoding='utf-8', errors='replace')
    receipt = {'runtimeSha256': hashlib.sha256(path.read_bytes()).hexdigest(),
               'build': {'command': command, 'exitCode': build.returncode, 'output': build.stdout + build.stderr}}
    result = build
    if not build.returncode:
        result = subprocess.run([str(executable.resolve())], capture_output=True, text=True, encoding='utf-8', timeout=30)
        receipt['execution'] = {'exitCode': result.returncode, 'output': result.stdout + result.stderr}
    (args.output / 'receipt.json').write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(result.stdout + result.stderr, end='')
    return result.returncode


if __name__ == '__main__':
    raise SystemExit(main())
