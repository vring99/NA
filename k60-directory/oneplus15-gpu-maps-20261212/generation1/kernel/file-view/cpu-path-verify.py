"""Verify the real scoped file-view candidate, retaining original GKI CRCs and static callback signatures."""
import argparse
import importlib.util
import json
from pathlib import Path
import re


# Inspect exact produced bytes; no ELF field is rewritten to make a candidate load.
def main():
    """Check the additive candidate identity and ABI without claiming complete-directory or Duck acceptance."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location('na_cpu_artifacts', root / 'cpu_artifacts.py')
    validator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(validator)
    output = args.output
    config = (output / 'kernel.config').read_text(encoding='utf-8')
    if not re.search(r'^CONFIG_CFI_ICALL_NORMALIZE_INTEGERS=y$', config, re.M):
        raise ValueError('The fixed generation-6 callback signature environment is required')
    callbacks = {'na_ioctl': 0x2af6cdbb, 'na_compat_ioctl': 0x2af6cdbb,
                 'na_cpu_directory_release': 0x9829071d}
    result = validator.inspect_ko((output / 'na_cpu_path_candidate.ko').read_bytes(), 'android16-6.12-6',
        version='0.1.6', module_name='na_cpu_path_candidate', config=config,
        symvers=(output / 'Module.symvers').read_text(encoding='utf-8'), kcfi_typeids=callbacks)
    release = re.fullmatch(r'#define UTS_RELEASE "([^"]+)"\s*', (output / 'utsrelease.h').read_text(encoding='utf-8'))
    if release is None or result['kernel'] != release.group(1):
        raise ValueError('Original kernel release differs from compiled module')
    result.update(verified_kcfi_typeids={name: f'0x{value:08x}' for name, value in callbacks.items()},
                  seccomp_used=False, production_integrated=False, complete_directory_backend=False,
                  kernel_loaded=False, duck_acceptance=False)
    (output / 'kernel-verification.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print('PASS CPU path candidate imports=' + str(len(result['imports'])) + ' CFI=' + result['cfi'])


if __name__ == '__main__':
    main()
