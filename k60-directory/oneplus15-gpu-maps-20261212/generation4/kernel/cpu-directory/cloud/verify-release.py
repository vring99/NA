"""Validate every paired raw module against the locked matrix, sources, original ABI and emitted CFI."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


def digest(data):
    """Return the exact compiler-input or output SHA-256."""
    return hashlib.sha256(data).hexdigest()


def main():
    """Reject a mismatched family, source, compiler, export policy, CRC or CFI without changing a module."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kmi', required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(root))
    from cpu_artifacts import inspect_ko
    matrix = json.loads((root / 'cpu-provider/ddk-matrix.json').read_text())
    selected = next(row for row in matrix['images'] if row['kmi'] == args.kmi)
    output = args.artifacts
    compiled = {}
    prefix = '/work/na-universal/' + args.kmi + '/'
    for line in (output / 'compiled-inputs.sha256').read_text().splitlines():
        sha, name = line.split(None, 1)
        assert name.startswith(prefix) and name not in compiled
        relative = name.removeprefix(prefix)
        assert '..' not in Path(relative).parts
        assert digest((root / relative).read_bytes()) == sha, 'Compiled source differs: ' + relative
        compiled[name] = sha
    required = {
        'cpu-directory/' + name for name in
        ('model.h', 'model.c', 'transaction.h', 'transaction.c', 'model-protocol.h')
    } | {
        'cpu-directory/kernel/' + name for name in
        ('Makefile', 'control.c', 'model-core.c', 'transaction-core.c', 'filesystem.h',
         'filesystem.c', 'router.h', 'router.c')
    } | {'cpu_provider_protocol.h', 'cpu-provider/na_cpu_provider.c', 'cpu-provider/Makefile',
         'file-view/na_file_view.c', 'file-view/na_file_view_protocol.h', 'file-view/cpu-path.h',
         'file-view/gpu-mapping-paths.h', 'file-view/gpu-maps-format.h', 'file-view/gpu-device-metadata.h',
         'file-view/Makefile'}
    assert {name.removeprefix(prefix) for name in compiled} == required
    reports = {}
    groups = {'cpu-directory': ('na_cpu_directory_model', '0.0.2'),
              'file-view': ('na_file_view', '0.1.6'),
              'cpu-provider': ('na_cpu_provider', '0.1.7')}
    for group, (module, version) in groups.items():
        path = output / group
        for name in ('kernel.config', 'Module.symvers', 'modpost.c'):
            assert (path / name).read_bytes() == (root / 'abi' / args.kmi / name).read_bytes()
        assert (path / 'utsrelease.h').read_bytes() == (path / 'utsrelease.ddk.h').read_bytes()
        modpost = (path / 'modpost.c').read_text()
        assert re.search(r'^\s*check_exports\(mod\);', modpost, re.M)
        assert re.search(r'^\s*s->module = exp->module;', modpost, re.M)
        assert selected['clang'].removeprefix('clang-') in (path / 'compiler.txt').read_text()
        assert 'error:' not in (path / 'build.log').read_text().lower()
        assert '-fsanitize=' in (path / 'cfi-commands.txt').read_text()
        config = (path / 'kernel.config').read_text()
        callbacks = None
        if group != 'cpu-provider':
            typeid = 0x2af6cdbb if re.search(r'^CONFIG_CFI_ICALL_NORMALIZE_INTEGERS=y$', config, re.M) else 0xe01408cd
            callbacks = ({'na_cpu_model_ioctl': typeid} if group == 'cpu-directory' else {'na_ioctl': typeid})
            if re.search(r'^CONFIG_COMPAT=y$', config, re.M):
                callbacks['na_cpu_model_compat_ioctl' if group == 'cpu-directory' else 'na_compat_ioctl'] = typeid
        image = (path / (module + '.ko')).read_bytes()
        report = inspect_ko(image, args.kmi, version=version, module_name=module,
                            symvers=(path / 'Module.symvers').read_text(), config=config,
                            kcfi_typeids=callbacks)
        release = re.fullmatch(r'#define UTS_RELEASE "([^"]+)"\s*', (path / 'utsrelease.h').read_text())
        assert release and report['kernel'] == release[1]
        expected_cfi = 'clang-cfi' if args.kmi in ('android12-5.10', 'android13-5.15') else 'kcfi'
        assert report['cfi'] == expected_cfi
        reports[group] = report
        (path / 'release-module-verification.json').write_text(json.dumps(report, indent=2) + '\n')
        print(f'PASS {args.kmi} {group} imports={len(report["imports"])} CFI={report["cfi"]}', flush=True)
    for program in ('verify-kernel.py', 'test-kernel-verifier.py'):
        subprocess.run([sys.executable, str(Path(__file__).with_name(program)), '--kmi', args.kmi,
                        '--artifacts', str(output / 'cpu-directory')], check=True, timeout=120)
    record = {'kmi': args.kmi, 'matrix': selected, 'groups': reports,
              'compiled_sources': compiled, 'verified': True, 'local_compilation': False,
              'kernel_loaded': False, 'device_acceptance': False}
    (output / 'release-verification.json').write_text(json.dumps(record, indent=2) + '\n')


if __name__ == '__main__':
    main()
