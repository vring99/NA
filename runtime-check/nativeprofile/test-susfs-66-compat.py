"""Compile the actual 6.6 adapter against mocked kernel boundaries on the host."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent


def main():
    """Retain compiler/test evidence and exercise both AArch64 KCFI prefix configurations."""
    out = ROOT / 'build/haotian-666-20261107/host'
    headers = out / 'headers/linux'
    headers.mkdir(parents=True, exist_ok=True)
    for name in ['security', 'uaccess', 'version', 'init', 'kallsyms', 'kernel', 'limits', 'string']:
        (headers / (name + '.h')).write_text('/* Kernel boundary supplied by host-test.c. */\n')
    zig = ROOT / 'build/toolchains/zig-windows-x86_64-0.13.0/zig.exe'
    source = ROOT / 'susfs-control/compat-66'
    for prefix in [False, True]:
        label = 'prefix' if prefix else 'normal'
        binary = out / (label + '.exe')
        # Win32 keeps pointer and unsigned-long widths equal, like Linux; LLP64 Windows would truncate fake addresses.
        args = [str(zig), 'cc', '-target', 'x86-windows-gnu', '-std=c11', '-O2', '-Wall', '-Wextra',
                '-Wno-unused-parameter', '-I', str(headers.parent), '-I', str(source),
                '-I', str(ROOT / 'susfs-control/source')]
        if prefix:
            args += ['-DCONFIG_DYNAMIC_FTRACE_WITH_CALL_OPS=1']
        result = subprocess.run(args + [str(source / 'host-test.c'), '-o', str(binary)], capture_output=True)
        (out / (label + '-compile.log')).write_bytes(result.stdout + result.stderr)
        if result.returncode:
            raise RuntimeError(result.stderr.decode(errors='replace'))
        result = subprocess.run([str(binary)], capture_output=True)
        (out / (label + '-test.log')).write_bytes(result.stdout + result.stderr)
        print(result.stdout.decode(errors='replace').strip())
        if result.returncode:
            raise RuntimeError(result.stderr.decode(errors='replace'))


if __name__ == '__main__':
    main()
