"""Exercise the real verifier with intact and deliberately damaged disposable module copies."""
import argparse
import hashlib
import json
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
    """Lock down static KCFI acceptance and rejection without weakening CRC checks or rewriting a delivered KO."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kmi', required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    args = parser.parse_args()
    verifier = Path(__file__).with_name('verify-kernel.py')
    original = args.artifacts / 'na_cpu_directory_model.ko'
    data = original.read_bytes()
    invoke(verifier, args.kmi, args.artifacts)
    checks = 1
    offsets = callback_offsets(data)
    with tempfile.TemporaryDirectory(prefix='na-kcfi-rejection-') as folder:
        temporary = Path(folder)
        for name in ('kernel.config', 'Module.symvers', 'utsrelease.h'):
            shutil.copyfile(args.artifacts / name, temporary / name)
        for name, at in offsets.items():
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
              'module_sha256': hashlib.sha256(data).hexdigest(), 'seccomp_used': False}
    (args.artifacts / 'verifier-test-receipt.json').write_text(
        json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print('PASS kernel verifier checks=' + str(checks) + ' failures=0 module_unchanged=true', flush=True)


if __name__ == '__main__':
    main()
