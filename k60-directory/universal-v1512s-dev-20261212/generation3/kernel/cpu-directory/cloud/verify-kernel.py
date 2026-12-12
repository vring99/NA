"""Reuse the owning CPU ELF validator for the independent directory module; never patch an ELF."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re


# Validate architecture, module identity, all imported CRCs and emitted CFI against original inputs.
def main():
    """Write a truthful compile receipt; compilation cannot establish kernel loading or Duck acceptance."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kmi', required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    specification = importlib.util.spec_from_file_location('na_cpu_artifacts', root / 'cpu_artifacts.py')
    validator = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(validator)
    output = args.artifacts
    data = (output / 'na_cpu_directory_model.ko').read_bytes()
    release = re.fullmatch(r'#define UTS_RELEASE "([^"]+)"\s*',
                           (output / 'utsrelease.h').read_text(encoding='utf-8'))
    if release is None:
        raise ValueError('Original kernel release header is invalid')
    config = (output / 'kernel.config').read_text(encoding='utf-8')
    # These callbacks have the same long(file *, unsigned int, unsigned long) signature
    # as the existing file_view_artifacts.py gate. Static KCFI omits public typeid symbols.
    ioctl_typeid = 0x2af6cdbb if re.search(r'^CONFIG_CFI_ICALL_NORMALIZE_INTEGERS=y$', config, re.M) else 0xe01408cd
    callback_types = {'na_cpu_model_ioctl': ioctl_typeid}
    if callback_types and re.search(r'^CONFIG_COMPAT=y$', config, re.M):
        callback_types['na_cpu_model_compat_ioctl'] = ioctl_typeid
    result = validator.inspect_ko(data, args.kmi, version='0.0.2',
                                  symvers=(output / 'Module.symvers').read_text(encoding='utf-8'),
                                  config=config, module_name='na_cpu_directory_model',
                                  kcfi_typeids=callback_types)
    if result['kernel'] != release.group(1):
        raise ValueError('Module vermagic differs from the original prepared environment')
    if args.kmi in ('android12-5.10', 'android13-5.15') and result['cfi'] != 'clang-cfi':
        raise ValueError('The pinned 5.10/5.15 environments require classic Clang CFI')
    result.update(kmi=args.kmi, module='na_cpu_directory_model', seccomp_used=False,
                  verified_kcfi_typeids={name: f'0x{value:08x}' for name, value in callback_types.items()}
                    if result['cfi'] == 'kcfi' else {},
                  kernel_module_built=True, installed=False, kernel_loaded=False,
                  configured_tree_filesystem=True,
                  source_forwarding='na_cpu_filesystem_attach_source' in (output / 'elf.txt').read_text(),
                  source_permissions_device_verified=False,
                  production_integrated=False, application_sysfs_routing=False, duck_acceptance=False)
    (output / 'kernel-build-receipt.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    (output / 'SHA256SUMS').write_text(hashlib.sha256(data).hexdigest() + '  na_cpu_directory_model.ko\n',
                                      encoding='utf-8')
    print('PASS directory module KMI=' + args.kmi + ' imports=' + str(len(result['imports']))
          + ' CFI=' + result['cfi'] + ' kernel_loaded=false')


if __name__ == '__main__':
    main()
