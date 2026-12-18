"""Replay a real device's export boundary against an unmodified candidate ELF."""
import argparse
from pathlib import Path
import struct
from cpu_artifacts import elf_sections, version_records


def missing_exports(image, kallsyms):
    """Check strong versioned imports; private imports still need the existing separate loader checks."""
    sections, named = elf_sections(image)
    versions = version_records(named)
    exports = {line.split()[2][len('__ksymtab_'):]
               for line in kallsyms.splitlines()
               if len(line.split()) >= 3 and line.split()[2].startswith('__ksymtab_')}
    table = named['.symtab']
    strings = sections[table['link']]['data']
    missing = []
    for offset in range(0, len(table['data']), 24):
        name, info, _, section, _, _ = struct.unpack_from('<IBBHQQ', table['data'], offset)
        if section != 0 or info >> 4 != 1 or not name:
            continue
        symbol = strings[name:strings.index(b'\0', name)].decode('ascii')
        if symbol in versions and symbol not in exports:
            missing.append(symbol)
    return sorted(missing)


def main():
    """Exit nonzero for the actual missing-export pattern, never claim runtime compatibility."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ko', type=Path, required=True)
    parser.add_argument('--kallsyms', type=Path, required=True)
    args = parser.parse_args()
    missing = missing_exports(args.ko.read_bytes(), args.kallsyms.read_text(encoding='utf-8'))
    print('missing_versioned_exports=' + ','.join(missing))
    print('device_export_gate=' + ('FAIL' if missing else 'PASS'))
    print('device_load_test=not_performed')
    raise SystemExit(bool(missing))


if __name__ == '__main__':
    main()
