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
    result = validator.inspect_ko(data, args.kmi, version='0.0.1',
                                  symvers=(output / 'Module.symvers').read_text(encoding='utf-8'),
                                  config=(output / 'kernel.config').read_text(encoding='utf-8'),
                                  module_name='na_cpu_directory_model')
    if result['kernel'] != release.group(1):
        raise ValueError('Module vermagic differs from the original prepared environment')
    result.update(kmi=args.kmi, module='na_cpu_directory_model', seccomp_used=False,
                  kernel_module_built=True, installed=False, kernel_loaded=False,
                  production_integrated=False, application_sysfs_routing=False, duck_acceptance=False)
    (output / 'kernel-build-receipt.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    (output / 'SHA256SUMS').write_text(hashlib.sha256(data).hexdigest() + '  na_cpu_directory_model.ko\n',
                                      encoding='utf-8')
    print('PASS directory module KMI=' + args.kmi + ' imports=' + str(len(result['imports']))
          + ' CFI=' + result['cfi'] + ' kernel_loaded=false')


if __name__ == '__main__':
    main()
