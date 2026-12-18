"""Test complete long-property serialization and the actual runtime verification path."""
import argparse
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent


def main():
    """Extract the real writer/verifier and execute an independent binary-layout fixture."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=Path('D:/mingw64/bin/g++.exe'))
    args = parser.parse_args()
    output = ROOT / 'build/long-property-tests'
    output.mkdir(parents=True, exist_ok=True)
    source = (ROOT / 'runtime/runtime.cpp').read_text(encoding='utf-8')
    start = source.index('/** Preserve unchanged private records byte-for-byte;')
    end = source.index('/** Copy selected property areas', start)
    verify_start = source.index('/** Validate configured values and the absence of removed trie references')
    verify_end = source.index('/** Retain shared VMAs atomically;', verify_start)
    (output / 'long-property-write-under-test.inc').write_text(source[start:end] + source[verify_start:verify_end], encoding='utf-8')
    executable = output / 'long-properties.exe'
    subprocess.run([str(args.compiler), '-std=c++17', '-O0', '-static', '-I', str(ROOT), '-I', str(output),
                    str(ROOT / 'probe/long-properties-host.cpp'), '-o', str(executable)], check=True)
    subprocess.run([str(executable)], check=True)


if __name__ == '__main__':
    main()
