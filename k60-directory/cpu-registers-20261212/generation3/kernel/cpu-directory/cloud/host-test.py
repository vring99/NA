"""Exercise the same directory core and transaction state machine on a Linux cloud runner."""
import argparse
import json
from pathlib import Path
import subprocess


# Retain exact commands and their output; do not turn a failed test into a successful fallback.
def execute(command, destination):
    """Run one bounded host compile or test and preserve its exit status in the log."""
    result = subprocess.run([str(value) for value in command], capture_output=True, text=True,
                            encoding='utf-8', errors='replace', timeout=180)
    destination.write_text(result.stdout + result.stderr, encoding='utf-8')
    if result.returncode:
        print(result.stdout + result.stderr, end='', flush=True)
        raise RuntimeError('Host step failed: ' + destination.name)
    return {'command': [str(value) for value in command], 'exit_code': result.returncode}


# Run both ordinary and sanitizer builds against the actual public profile records.
def main():
    """Test reads, enumeration, denial, absence and atomic commits without routing any system path."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    source = root / 'cpu-directory'
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    steps = []
    for variant, extra in (('normal', ['-O2']),
                            ('sanitized', ['-O1', '-g', '-fsanitize=address,undefined', '-fno-omit-frame-pointer'])):
        objects = []
        common = ['-Wall', '-Wextra', '-Werror', *extra]
        for name in ('model', 'transaction'):
            obj = output / (name + '-' + variant + '.o')
            steps.append(execute(['gcc', '-std=c11', '-D_GNU_SOURCE', *common, '-c', source / (name + '.c'), '-o', obj],
                                 output / ('compile-' + name + '-' + variant + '.log')))
            objects.append(obj)
        for program in ('model-test', 'transaction-test'):
            binary = output / (program + '-' + variant)
            steps.append(execute(['g++', '-std=c++17', *common, '-I', root, '-I', source,
                                  source / (program + '.cpp'), *objects, '-o', binary],
                                 output / ('link-' + program + '-' + variant + '.log')))
            steps.append(execute([binary, root / 'fixtures.json'],
                                 output / (program + '-' + variant + '.log')))
            print((output / (program + '-' + variant + '.log')).read_text(encoding='utf-8'), end='', flush=True)
    (output / 'host-test-receipt.json').write_text(
        json.dumps({'steps': steps, 'seccomp_used': False, 'kernel_loaded': False,
                    'production_integrated': False, 'duck_acceptance': False}, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
