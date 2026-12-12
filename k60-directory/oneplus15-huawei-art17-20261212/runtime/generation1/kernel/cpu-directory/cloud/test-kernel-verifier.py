"""Exercise the real verifier with intact and deliberately damaged disposable module copies."""
import argparse
import hashlib
import json
import re
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile


# Locate actual static ioctl entry points independently of the verifier's expected type hashes.
def callback_offsets(data):
    """Return on-disk positions of the KCFI words immediately before the two callback functions."""
    offset = struct.unpack_from('<Q', data, 40)[0]
    stride, count, names_index = struct.unpack_from('<HHH', data, 58)
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, offset + index * stride) for index in range(count)]
    names = sections[names_index]
    strings = data[names[4]:names[4] + names[5]]
    table = next(row for row in sections if strings[row[0]:strings.find(b'\0', row[0])] == b'.symtab')
    symbol_names = sections[table[6]]
    symbols = data[symbol_names[4]:symbol_names[4] + symbol_names[5]]
    result = {}
    for at in range(table[4], table[4] + table[5], table[9]):
        name_offset, info, _, section, value, _ = struct.unpack_from('<IBBHQQ', data, at)
        name = symbols[name_offset:symbols.find(b'\0', name_offset)].decode('ascii')
        if name in ('na_cpu_model_ioctl', 'na_cpu_model_compat_ioctl'):
            if info & 15 != 2 or not 0 < section < count or value < 4:
                raise ValueError('Invalid callback symbol in test input')
            result[name] = sections[section][4] + value - 4
    if set(result) != {'na_cpu_model_ioctl', 'na_cpu_model_compat_ioctl'}:
        raise ValueError('Both compiled ioctl callbacks are required by this GKI test')
    return result


def classic_defects(data):
    """Create metadata/CRC defects for classic Clang CFI without treating its jump tables as KCFI words."""
    offset = struct.unpack_from('<Q', data, 40)[0]
    stride, count, names_index = struct.unpack_from('<HHH', data, 58)
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, offset + index * stride) for index in range(count)]
    names = sections[names_index]
    strings = data[names[4]:names[4] + names[5]]
    named = {strings[row[0]:strings.find(b'\0', row[0])].decode('ascii'): row for row in sections}
    table = named['.symtab']
    symbol_names = sections[table[6]]
    symbols = data[symbol_names[4]:symbol_names[4] + symbol_names[5]]
    positions = []
    for at in range(table[4], table[4] + table[5], table[9]):
        name_offset = struct.unpack_from('<I', data, at)[0]
        name = symbols[name_offset:symbols.find(b'\0', name_offset)].decode('ascii')
        if name == '__cfi_check':
            positions.append(symbol_names[4] + name_offset)
    if len(positions) != 1:
        raise ValueError('One original classic Clang CFI entry point is required')
    missing = bytearray(data)
    missing[positions[0] + 2] = ord('x')
    crc = bytearray(data)
    versions = named['__versions']
    if not versions[5] or versions[5] % 64:
        raise ValueError('Original versioned-import records are required')
    crc[versions[4]] ^= 1
    return bytes(missing), bytes(crc)


# Run the actual command used by the workflow, preserving its failure as an expected rejection only when exact.
def invoke(verifier, kmi, directory, expected=None):
    """Accept valid data and require the precise CFI rejection for each corrupted disposable copy."""
    result = subprocess.run([sys.executable, str(verifier), '--kmi', kmi, '--artifacts', str(directory)],
                            capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=30)
    if expected is None:
        if result.returncode:
            raise RuntimeError(result.stdout + result.stderr)
    elif result.returncode == 0 or expected not in result.stderr:
        raise RuntimeError('Verifier did not reject the exact injected defect: ' + result.stdout + result.stderr)


# Mutate only private temporary bytes; the actual compiled output is read again to prove it was preserved.
def main():
    """Check the actual classic-CFI or KCFI format, reject its damaged controls and preserve the delivered KO."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kmi', required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    args = parser.parse_args()
    verifier = Path(__file__).with_name('verify-kernel.py')
    original = args.artifacts / 'na_cpu_directory_model.ko'
    data = original.read_bytes()
    invoke(verifier, args.kmi, args.artifacts)
    receipt = json.loads((args.artifacts / 'kernel-build-receipt.json').read_text())
    classic = receipt['cfi'] == 'clang-cfi'
    checks = 1
    with tempfile.TemporaryDirectory(prefix='na-kcfi-rejection-') as folder:
        temporary = Path(folder)
        for name in ('kernel.config', 'Module.symvers', 'utsrelease.h', 'elf.txt'):
            shutil.copyfile(args.artifacts / name, temporary / name)
        if classic:
            missing, crc = classic_defects(data)
            (temporary / original.name).write_bytes(missing)
            invoke(verifier, args.kmi, temporary, 'CFI')
            checks += 1
            print('PASS rejected missing classic Clang CFI entry metadata', flush=True)
            (temporary / original.name).write_bytes(crc)
            invoke(verifier, args.kmi, temporary, 'CRC mismatch')
            checks += 1
            print('PASS rejected damaged classic versioned-import CRC', flush=True)
            (temporary / original.name).write_bytes(data)
            config = (temporary / 'kernel.config').read_text(encoding='utf-8')
            disabled, changes = re.subn(r'^CONFIG_CFI_CLANG=y$', 'CONFIG_CFI_CLANG=n', config, flags=re.M)
            if changes != 1:
                raise ValueError('Original classic CFI config is required')
            (temporary / 'kernel.config').write_text(disabled, encoding='utf-8')
            invoke(verifier, args.kmi, temporary, 'CFI disabled in kernel configuration')
            checks += 1
            print('PASS rejected disabled classic Clang CFI configuration', flush=True)
        else:
            for name, at in callback_offsets(data).items():
                changed = bytearray(data)
                changed[at] ^= 1
                (temporary / original.name).write_bytes(changed)
                invoke(verifier, args.kmi, temporary, 'CPU provider: KCFI callback signature mismatch')
                checks += 1
                print('PASS rejected damaged KCFI callback=' + name, flush=True)
    if original.read_bytes() != data:
        raise RuntimeError('Compiled module changed during verification')
    checks += 1
    report = {'checks': checks, 'failures': 0, 'module_unchanged': True,
              'cfi_format': receipt['cfi'],
              'module_sha256': hashlib.sha256(data).hexdigest(), 'seccomp_used': False}
    (args.artifacts / 'verifier-test-receipt.json').write_text(
        json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print('PASS kernel verifier checks=' + str(checks) + ' failures=0 module_unchanged=true', flush=True)


if __name__ == '__main__':
    main()
