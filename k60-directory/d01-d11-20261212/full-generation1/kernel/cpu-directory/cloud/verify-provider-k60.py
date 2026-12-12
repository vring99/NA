"""Validate the optional K60 provider against every original import CRC and full classic CFI."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re


def main():
    """Keep exact compiler evidence and require the managed option without inferring device acceptance."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifacts', type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location('cpu_artifacts', root / 'cpu_artifacts.py')
    validator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(validator)
    directory = args.artifacts
    config = (directory / 'kernel.config').read_text()
    if not re.search(r'^CONFIG_CFI_CLANG=y$', config, re.M) or not re.search(r'^CONFIG_LTO_CLANG_FULL=y$', config, re.M):
        raise ValueError('K60 provider requires full classic Clang CFI')
    modpost = (directory / 'modpost.c').read_text()
    if not re.search(r'^\s*check_exports\(mod\);', modpost, re.M) or not re.search(r'^\s*s->module = exp->module;', modpost, re.M):
        raise ValueError('Original modpost export checks are required')
    raw = (directory / 'na_cpu_provider.ko').read_bytes()
    observed = validator.inspect_ko(raw, 'android12-5.10', version='0.1.7', module_name='na_cpu_provider',
        symvers=(directory / 'Module.symvers').read_text(), config=config)
    if observed['cfi'] != 'clang-cfi' or (directory / 'utsrelease.h').read_bytes() != (directory / 'utsrelease.ddk.h').read_bytes():
        raise ValueError('Raw provider CFI or release header differs')
    release = re.search(r'#define UTS_RELEASE "([^"]+)"', (directory / 'utsrelease.h').read_text())
    if not release or observed['kernel'] != release[1] or b'parmtype=managed_lifetime:bool\0' not in raw:
        raise ValueError('Raw provider release or managed-lifetime parameter differs')
    (directory / 'kernel-build-receipt.json').write_text(json.dumps(observed, indent=2) + '\n')
    (directory / 'SHA256SUMS').write_text(hashlib.sha256(raw).hexdigest() + '  na_cpu_provider.ko\n')
    print('PASS K60 provider all import CRCs, raw ELF and classic CFI; loaded=false')


if __name__ == '__main__':
    main()
