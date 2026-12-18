"""Verify strict-mode diagnostics through the real loader's syscall test seam, never a device."""
import argparse
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent


def main():
    """Require kernel reasons, unchanged failure codes, pointer-restriction restoration and exactly one attempt."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kallsyms', type=Path, required=True)
    parser.add_argument('--label', default='current')
    args = parser.parse_args()
    out = ROOT / 'build/haotian-666-20261107/loader-tests'
    out.mkdir(parents=True, exist_ok=True)
    # The read-only device capture may zero addresses; only this fake syscall fixture uses synthetic addresses.
    names = {line.split()[2] for line in args.kallsyms.read_text().splitlines() if len(line.split()) >= 3}
    private = ['init_mm', '__set_fixmap', 'copy_to_kernel_nofault', 'dcache_clean_inval_poc',
               'saved_boot_config', 'task_work_add']
    assert set(private).issubset(names)
    fixture = out / 'synthetic-kallsyms.txt'
    fixture.write_text(''.join(f'ffff80000000{4096 + i * 16:04x} T {name}\n'
                               for i, name in enumerate(private)), newline='\n')
    zig = ROOT / 'build/toolchains/zig-windows-x86_64-0.13.0/zig.exe'
    binary = out / (args.label + '.exe')
    result = subprocess.run([str(zig), 'cc', '-std=c11', '-O2', '-Wno-macro-redefined', '-I', str(ROOT),
                             str(ROOT / 'probe/susfs-loader-host.c'), '-o', str(binary)], capture_output=True)
    (out / (args.label + '-compile.log')).write_bytes(result.stdout + result.stderr)
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors='replace'))
    for error in [2, 8, 13, 71]:
        for unavailable in [0, 1]:
            result = subprocess.run([str(binary), str(ROOT / 'module/susfs-lkm/lib/susfs_guard_lkm-android15-6.6.ko'),
                                     str(fixture), str(error), str(unavailable)], capture_output=True)
            text = result.stdout.decode(errors='replace')
            (out / f'{args.label}-{error}-{unavailable}.log').write_bytes(result.stdout + result.stderr)
            assert result.returncode == 0, result.stderr.decode(errors='replace') + text
            assert f'strict_exit={error} init_calls=1 restored=1' in text
            assert 'patched .modinfo vermagic' not in text
            if not unavailable:
                assert 'kmsg| ' in text and 'Unknown symbol strnlen_user' in text, 'strict failure lost kernel reason'
                assert 'compat66 secctx KCFI type check failed' in text, 'compatibility reason lost'
                assert 'Protected symbol: task_work_add (err -13)' in text, 'protected symbol reason lost'
            print(f'PASS strict loader errno={error} kmsg_unavailable={unavailable}')


if __name__ == '__main__':
    main()
