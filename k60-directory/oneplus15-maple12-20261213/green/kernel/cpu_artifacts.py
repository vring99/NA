"""Read-only CPU KO and complete-matrix delivery validation; never modify or force-load an ELF."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

ROOT = Path(__file__).resolve().parent
VERSION = '0.1.4'
KMIS = ('android12-5.10', 'android13-5.15', 'android14-6.1', 'android15-6.6',
        'android16-6.12', 'android16-6.12-6', 'android17-6.18')
SOURCES = {'cpu-provider/na_cpu_provider.c', 'cpu-provider/Makefile',
           'cpu_provider_protocol.h', 'cpu-provider/ddk-matrix.json', 'cpu-provider/build-matrix.sh'}


def require(condition, message):
    """Fail the build or delivery gate with a CPU-specific diagnostic."""
    if not condition:
        raise AssertionError('CPU provider: ' + message)


def digest(data):
    """Compute the canonical lowercase digest used in signed checksum records."""
    return hashlib.sha256(data).hexdigest()


def elf_sections(data):
    """Parse bounded ELF64 section extents and linked string tables without trusting offsets."""
    require(len(data) >= 64 and data[:6] == b'\x7fELF\x02\x01', 'ELF64 little-endian required')
    require(struct.unpack_from('<H', data, 18)[0] == 183, 'AArch64 required')
    require(struct.unpack_from('<H', data, 16)[0] == 1, 'relocatable module required')
    offset = struct.unpack_from('<Q', data, 40)[0]
    stride, count, names_index = struct.unpack_from('<HHH', data, 58)
    require(stride == 64 and count > 0 and names_index < count and offset >= 64
            and offset + count * stride <= len(data), 'invalid section table')
    sections = []
    for index in range(count):
        header = struct.unpack_from('<IIQQQQIIQQ', data, offset + index * stride)
        name, kind, _, _, start, length, link, _, _, entry_size = header
        require(kind == 8 or start + length <= len(data), 'section outside ELF')
        sections.append(dict(name_offset=name, kind=kind, link=link, entry_size=entry_size,
                             data=b'' if kind == 8 else data[start:start + length]))
    strings = sections[names_index]['data']
    named = {}
    for section in sections:
        start = section['name_offset']
        end = strings.find(b'\0', start)
        require(start < len(strings) and end >= start, 'invalid section name')
        name = strings[start:end].decode('ascii')
        if name:
            require(name not in named, 'duplicate section: ' + name)
            named[name] = section
    return sections, named


def version_records(named):
    """Read all CRC tables; when both formats exist, require their overlapping records to agree."""
    # Normalize each independently parsed table and reject malformed or duplicate symbols.
    def normalized(rows):
        records = {}
        for raw_name, crc in rows:
            name = raw_name.decode('ascii')
            require(name and name not in records and 0 < crc <= 0xffffffff, 'invalid duplicate/empty CRC')
            records[name] = f'0x{crc:08x}'
        require('module_layout' in records, 'module_layout CRC missing')
        return records

    classic = None
    if '__versions' in named:
        table = named['__versions']['data']
        require(table and len(table) % 64 == 0, 'invalid __versions')
        classic = normalized((table[at + 8:at + 64].split(b'\0', 1)[0], struct.unpack_from('<Q', table, at)[0])
                             for at in range(0, len(table), 64))
    if '__version_ext_names' in named or '__version_ext_crcs' in named:
        require('__version_ext_names' in named and '__version_ext_crcs' in named, 'missing versions')
        names = named['__version_ext_names']['data']
        crcs = named['__version_ext_crcs']['data']
        require(names.endswith(b'\0') and len(crcs) % 4 == 0, 'invalid extended versions')
        names = names.split(b'\0')
        count = len(crcs) // 4
        # modpost concatenates terminated symbol strings; C adds one final NUL to the array.
        require(count > 0 and len(names) > count and not any(names[count:]), 'extended versions count mismatch')
        extended = normalized(zip(names[:count], struct.unpack('<' + 'I' * count, crcs)))
        require(classic is None or all(extended.get(name) == crc for name, crc in classic.items()),
                'basic/extended versions CRC mismatch')
        return extended
    require(classic is not None, 'missing versions')
    return classic


def inspect_ko(data, kmi, version=VERSION, symvers=None, config=None, module_name='na_cpu_provider', kcfi_typeids=None):
    """Validate ABI/CRC/CFI; optional callback type hashes verify static KCFI, while CPU defaults stay strict."""
    require(kmi in KMIS, 'unsupported KMI')
    sections, named = elf_sections(data)
    require('.modinfo' in named and '.symtab' in named, 'module metadata/symbols missing')
    info = {}
    for entry in named['.modinfo']['data'].split(b'\0'):
        if b'=' in entry:
            key, value = entry.decode('ascii').split('=', 1)
            if key in ('version', 'name', 'license', 'vermagic'):
                require(key not in info, 'duplicate module metadata: ' + key)
                info[key] = value
    require(info.get('version') == version, 'module version mismatch')
    require(info.get('name') == module_name and info.get('license') == 'GPL', 'module identity/license mismatch')
    vermagic = info.get('vermagic', '').split()
    # "android16-6.12-6" still validates against the 6.12 kernel family; the trailing number is the KMI generation.
    family = kmi.split('-')[1]
    require(vermagic and re.match(re.escape(family) + r'\.\d+(?:\D|$)', vermagic[0]), 'kernel family mismatch')
    require({'SMP', 'mod_unload', 'modversions', 'aarch64'}.issubset(vermagic), 'kernel validation flags missing')
    versions = version_records(named)
    table = named['.symtab']
    require(table['entry_size'] == 24 and len(table['data']) % 24 == 0
            and table['link'] < len(sections), 'invalid symbol table')
    strings = sections[table['link']]['data']
    symbols, undefined, callback_hashes = set(), set(), {}
    for at in range(0, len(table['data']), 24):
        name_offset, binding, _, index, value, _ = struct.unpack_from('<IBBHQQ', table['data'], at)
        end = strings.find(b'\0', name_offset)
        require(name_offset < len(strings) and end >= name_offset, 'invalid symbol name')
        name = strings[name_offset:end].decode('ascii')
        symbols.add(name)
        # Static KCFI callback hashes precede their entry points even when local typeid names are omitted.
        if kcfi_typeids and name in kcfi_typeids and binding & 15 == 2 and 0 < index < len(sections):
            require(name not in callback_hashes, 'duplicate KCFI callback: ' + name)
            code = sections[index]['data']
            require(4 <= value <= len(code) and value % 4 == 0, 'invalid KCFI callback: ' + name)
            callback_hashes[name] = struct.unpack_from('<I', code, value - 4)[0]
        if index == 0 and binding >> 4 == 1 and name:
            undefined.add(name)
    require(undefined.issubset(versions), 'unversioned imports: ' + ', '.join(sorted(undefined - versions.keys())))
    if '__cfi_check' in symbols:
        cfi = 'clang-cfi'
    elif any(name.startswith(('__kcfi_typeid_', '__cfi_na_')) for name in symbols) or (kcfi_typeids and callback_hashes == kcfi_typeids):
        cfi = 'kcfi'
    else:
        raise AssertionError('CPU provider: CFI code missing')
    if cfi == 'kcfi' and kcfi_typeids:
        require(callback_hashes == kcfi_typeids, 'KCFI callback signature mismatch')
    if config is not None:
        require(re.search(r'^CONFIG_CFI(?:_CLANG)?=y$', config, re.M), 'CFI disabled in kernel configuration')
        require(re.search(r'^CONFIG_MODVERSIONS=y$', config, re.M), 'modversions disabled')
    if symvers is not None:
        expected = {}
        for line in symvers.splitlines():
            fields = line.split()
            if len(fields) >= 2:
                require(fields[1] not in expected, 'duplicate DDK symbol: ' + fields[1])
                expected[fields[1]] = f'0x{int(fields[0], 16):08x}'
        for name, crc in versions.items():
            require(crc == expected.get(name), 'CRC mismatch: ' + name)
    return dict(kernel=vermagic[0], version=version, cfi=cfi, imports=versions, sha256=digest(data))


def verify_build_tree(directory):
    """Verify every independent compiler output and bind it to the current source hashes."""
    matrix = json.loads((ROOT / 'cpu-provider/ddk-matrix.json').read_text())
    require(tuple(item['kmi'] for item in matrix['images']) == KMIS, 'DDK matrix incomplete')
    sources = {name: digest((ROOT / name).read_bytes()) for name in sorted(SOURCES)}
    builds = {}
    for image in matrix['images']:
        kmi = image['kmi']
        branch = Path(directory) / kmi
        data = (branch / 'na_cpu_provider.ko').read_bytes()
        symvers = (branch / 'Module.symvers').read_bytes()
        config = (branch / 'kernel.config').read_bytes()
        result = inspect_ko(data, kmi, symvers=symvers.decode(), config=config.decode())
        recorded = {}
        for line in (branch / 'provenance.txt').read_text().splitlines():
            sha, name = line.split(None, 1)
            require(name not in recorded and re.fullmatch('[0-9a-f]{64}', sha), 'bad build provenance')
            recorded[name] = sha
        for name in SOURCES - {'cpu-provider/ddk-matrix.json'}:
            matches = [sha for path, sha in recorded.items() if path.endswith('/work/na-matrix/' + kmi + '/' + name)]
            require(matches == [sources[name]], 'compiled source differs: ' + kmi + '/' + name)
        for suffix, sha in [('/cpu-provider/na_cpu_provider.ko', result['sha256']),
                            ('/.config', digest(config)), ('/Module.symvers', digest(symvers))]:
            require([value for path, value in recorded.items() if path.endswith(suffix)] == [sha], 'build artifact drift: ' + kmi + suffix)
        uts = re.search(r'#define UTS_RELEASE "([^"]+)"', (branch / 'utsrelease.h').read_text())
        require(uts and uts[1] == result['kernel'], 'DDK kernel release mismatch: ' + kmi)
        result.update(kmi=kmi, ddk_digest=image['digest'], clang=image['clang'],
                      config_sha256=digest(config), symvers_sha256=digest(symvers))
        builds[kmi] = result
    return dict(protocol='na.cpu.build.v1', version=VERSION, wire_protocol=2, sources=sources, builds=builds)


def verify_cpu_payloads(read, names, signed_files=None):
    """Check the original matrix, complete Release matrix or explicit K60 rebuild with unchanged ABI/signature gates."""
    prefix = 'cpu-provider/'
    metadata = json.loads(read(prefix + 'provenance.json'))
    if metadata.get('protocol') == 'nativeprofile.install-control.build.v1':
        from install_control_artifacts import verify_group
        return verify_group(read, names, 'cpu-provider', signed_files,
            lock_override=metadata if metadata.get('acceptance_protocol') == 'nativeprofile.cpu-provider.k60.v1' or
                metadata.get('release_protocol') == 'nativeprofile.backend.release.matrix.v1' else None)
    expected_kos = {prefix + 'na_cpu_provider-' + kmi + '.ko' for kmi in KMIS}
    actual_kos = {name for name in names if name.startswith(prefix) and name.endswith('.ko')}
    require(actual_kos == expected_kos, 'full KMI matrix required')
    if signed_files is not None:
        require(prefix + 'SHA256SUMS' in signed_files, 'checksum list is unsigned')
    records = {}
    for line in read(prefix + 'SHA256SUMS').decode('ascii').splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  (cpu-provider/[A-Za-z0-9_./-]+)', line)
        require(match and '..' not in match[2].split('/'), 'malformed checksum record')
        sha, name = match.groups()
        require(name not in records, 'duplicate checksum record')
        records[name] = sha
    expected_files = expected_kos | {prefix + 'source/' + name for name in SOURCES} | {
        prefix + 'provenance.json', prefix + 'LICENSE', prefix + 'README.md'}
    require(set(records) == expected_files, 'CPU checksum coverage incomplete or unexpected')
    require({name for name in names if name.startswith(prefix) and not name.endswith('/')} ==
            expected_files | {prefix + 'SHA256SUMS'}, 'unexpected CPU payload')
    for name, sha in records.items():
        require(digest(read(name)) == sha, 'checksum mismatch: ' + name)
    require(b'GNU GENERAL PUBLIC LICENSE' in read(prefix + 'LICENSE')
            and len(read(prefix + 'LICENSE')) > 10000, 'GPL source license missing')
    provenance = json.loads(read(prefix + 'provenance.json'))
    require(provenance.get('protocol') == 'na.cpu.build.v1' and provenance.get('version') == VERSION
            and provenance.get('wire_protocol') == 2, 'provenance identity mismatch')
    require(set(provenance['builds']) == set(KMIS) and set(provenance['sources']) == SOURCES, 'provenance matrix incomplete')
    matrix = json.loads(read(prefix + 'source/cpu-provider/ddk-matrix.json'))
    require(matrix == json.loads((ROOT / 'cpu-provider/ddk-matrix.json').read_text()), 'DDK lock mismatch')
    for name, sha in provenance['sources'].items():
        require(digest(read(prefix + 'source/' + name)) == sha == digest((ROOT / name).read_bytes()), 'source mismatch: ' + name)
    for image in matrix['images']:
        kmi = image['kmi']
        record = provenance['builds'][kmi]
        actual = inspect_ko(read(prefix + 'na_cpu_provider-' + kmi + '.ko'), kmi)
        require(record.get('ddk_digest') == image['digest'] and record.get('kmi') == kmi, 'KMI provenance mismatch')
        require(all(record.get(key) == value for key, value in actual.items()), 'ELF differs from verified build: ' + kmi)
    return provenance


# Validate actual compiler outputs and report the number covered by the selected package scope.
def main():
    """Provide a pre-package gate or JSON build report without mutating source or artifacts."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-root', type=Path)
    parser.add_argument('--module', type=Path)
    args = parser.parse_args()
    require(args.build_root or args.module, 'pass --build-root or --module')
    build = verify_build_tree(args.build_root) if args.build_root else None
    if args.module:
        names = [file.relative_to(args.module).as_posix() for file in (args.module / 'cpu-provider').rglob('*') if file.is_file()]
        result = verify_cpu_payloads(lambda name: (args.module / name).read_bytes(), names)
        require(build is None or result == build, 'staged build provenance differs')
        print('PASS CPU provider: KMI outputs=' + str(len(result['builds'])) + ', source/checksum/CFI/CRC provenance')
    else:
        print(json.dumps(build, sort_keys=True, indent=2))


if __name__ == '__main__':
    main()

