"""Validate the raw K60 file-view backend with all original import CRCs and classic CFI checks."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re


def main():
    """Retain truthful compile evidence without claiming loading, app acceptance or Duck results."""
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
        raise ValueError('K60 file-view requires full classic Clang CFI')
    modpost = (directory / 'modpost.c').read_text()
    if not re.search(r'^\s*check_exports\(mod\);', modpost, re.M) or not re.search(r'^\s*s->module = exp->module;', modpost, re.M):
        raise ValueError('Original modpost export checks are required')
    raw = (directory / 'na_file_view.ko').read_bytes()
    observed = validator.inspect_ko(raw, 'android12-5.10', version='0.1.5', module_name='na_file_view',
        symvers=(directory / 'Module.symvers').read_text(), config=config)
    if observed['cfi'] != 'clang-cfi' or (directory / 'utsrelease.h').read_bytes() != (directory / 'utsrelease.ddk.h').read_bytes():
        raise ValueError('Raw file-view CFI or release header differs')
    release = re.search(r'#define UTS_RELEASE "([^"]+)"', (directory / 'utsrelease.h').read_text())
    if not release or observed['kernel'] != release[1]:
        raise ValueError('Raw file-view release differs from original DDK')
    (directory / 'kernel-build-receipt.json').write_text(json.dumps(observed, indent=2) + '\n')
    (directory / 'SHA256SUMS').write_text(hashlib.sha256(raw).hexdigest() + '  na_file_view.ko\n')
    print('PASS K60 file-view all import CRCs, raw ELF and classic CFI; loaded=false')


if __name__ == '__main__':
    main()
