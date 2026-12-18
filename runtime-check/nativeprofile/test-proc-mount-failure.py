"""Run production ProcMountSwap with simulated syscalls; never mount or contact a phone."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess


def main():
    """Compile a host harness and optionally replay a saved KSU-view mountinfo capture."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', default=shutil.which('g++') or r'D:\mingw64\bin\g++.exe')
    parser.add_argument('--mountinfo', type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    output = root / 'build/proc-mount-failure-tests'
    output.mkdir(parents=True, exist_ok=True)
    flags = ['-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror']
    if os.name == 'nt':
        # Windows has no mount header; only constants are needed because syscalls are simulated.
        include = output / 'include'
        (include / 'sys').mkdir(parents=True, exist_ok=True)
        (include / 'sys/mount.h').write_text(
            '#pragma once\n#define MS_NOSUID 2UL\n#define MS_NODEV 4UL\n'
            '#define MS_NOEXEC 8UL\n#define MS_MOVE 8192UL\n'
            '#define MS_RELATIME (1UL << 21)\n#define MNT_DETACH 2\n', encoding='utf-8')
        flags += ['-static', '-I', str(include)]
    binary = output / ('proc-mount-failure.exe' if os.name == 'nt' else 'proc-mount-failure')
    subprocess.run([args.compiler, *flags, str(root / 'probe/proc-mount-failure-host.cpp'),
                    '-o', str(binary)], check=True, timeout=90)
    command = [str(binary)]
    if args.mountinfo:
        command.append(str(args.mountinfo.resolve()))
    subprocess.run(command, check=True, timeout=15)


if __name__ == '__main__':
    main()
