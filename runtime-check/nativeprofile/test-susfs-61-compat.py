"""Run the production 6.1 adapter against controlled kernel boundaries and validate overlay scope."""
import importlib.util
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent


def main():
    """Exercise both KCFI prefix layouts and require deterministic, narrowly scoped source integration."""
    source = ROOT / 'susfs-control/compat-61'
    out = ROOT / 'build/opd2404-61-20261109/host'
    headers = out / 'headers/linux'
    headers.mkdir(parents=True, exist_ok=True)
    for name in ['namei', 'path', 'security', 'version', 'init', 'kallsyms', 'kernel', 'string', 'uaccess']:
        (headers / (name + '.h')).write_text('/* Kernel boundary provided by host-test.c. */\n')
    zig = ROOT / 'build/toolchains/zig-windows-x86_64-0.13.0/zig.exe'
    for prefix in [False, True]:
        label = 'prefix' if prefix else 'normal'
        binary = out / (label + '.exe')
        args = [str(zig), 'cc', '-target', 'x86-windows-gnu', '-std=c11', '-O2', '-Wall', '-Wextra',
                '-Wno-unused-parameter', '-I', str(headers.parent), '-I', str(source),
                '-I', str(ROOT / 'susfs-control/source')]
        if prefix:
            args.append('-DCONFIG_DYNAMIC_FTRACE_WITH_CALL_OPS=1')
        compile_result = subprocess.run(args + [str(source / 'host-test.c'), '-o', str(binary)], capture_output=True)
        (out / (label + '-compile.log')).write_bytes(compile_result.stdout + compile_result.stderr)
        assert compile_result.returncode == 0, compile_result.stderr.decode(errors='replace')
        result = subprocess.run([str(binary)], capture_output=True)
        (out / (label + '-test.log')).write_bytes(result.stdout + result.stderr)
        assert result.returncode == 0, result.stderr.decode(errors='replace')
        print(result.stdout.decode().strip())
    spec = importlib.util.spec_from_file_location('compat61', source / 'prepare.py')
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    base = {p.name: p.read_bytes() for p in (ROOT / 'susfs-control/source').iterdir() if p.is_file()}
    overlay = {n: (source / n).read_bytes() for n in ['na61_compat.c', 'na61_compat.h']}
    before = dict(base)
    compiled = builder.compilation_sources(base, overlay)
    assert compiled == builder.compilation_sources(base, overlay) and base == before
    assert set(compiled) - set(base) == set(overlay)
    assert {n for n in base if base[n] != compiled[n]} == {'Makefile', 'susfs_main.c'}
    assert compiled['susfs_main.c'].index(b'na61_compat_init()') < compiled['susfs_main.c'].index(b'for (i = 0; i < (int)ARRAY_SIZE(susfs_layers)')
    for altered in [base['susfs_main.c'].replace(b'    ksu_init_symbol_resolver();\n', b''),
                    base['susfs_main.c'] + b'    ksu_init_symbol_resolver();\n']:
        try:
            builder.compilation_sources({**base, 'susfs_main.c': altered}, overlay)
        except AssertionError:
            continue
        raise AssertionError('ambiguous initialization anchor accepted')
    print('PASS compat61 deterministic overlay and initialization placement')


if __name__ == '__main__':
    main()
