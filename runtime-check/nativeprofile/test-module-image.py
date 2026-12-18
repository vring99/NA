"""Check the real ELF transformation against complete modules without loading them."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import unittest

ROOT = Path(__file__).resolve().parent

def sections(data):
    """Read ELF section bounds independently for byte-preservation assertions."""
    shoff = struct.unpack_from('<Q', data, 40)[0]
    count, names_index = struct.unpack_from('<HH', data, 60)
    table = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * 64) for i in range(count)]
    names_row = table[names_index]
    names = data[names_row[4]:names_row[4] + names_row[5]]
    result = {}
    for row in table:
        name = names[row[0]:].split(b'\0', 1)[0].decode()
        result[name] = (row[4], row[5])
    return result

def fixture(duplicate=False, duplicate_module=False):
    """Construct a relocatable ELF with distinct metadata, versions and symbol strings."""
    original = b'na_cpu_provider'
    names = b'\0.shstrtab\0.modinfo\0.gnu.linkonce.this_module\0__versions\0.strtab\0'
    info = b'license=GPL\0name=' + original + b'\0vermagic=5.10-original SMP modversions\0srcversion=UNCHANGED\0'
    if duplicate:
        info += b'name=' + original + b'\0'
    module = b'\0' * 24 + original + b'\0' + b'\0' * 80
    if duplicate_module:
        module += original + b'\0'
    pieces = [('', b''), ('.shstrtab', names), ('.modinfo', info),
              ('.gnu.linkonce.this_module', module), ('__versions', b'\x51\x29' * 32),
              ('.strtab', b'\0na_cpu_provider\0other_symbol\0')]
    data = bytearray(64)
    records = []
    for name, part in pieces:
        offset = len(data)
        data += part
        records.append((names.find(name.encode()) if name else 0, 3 if name in ['.shstrtab', '.strtab'] else 1,
                        0, 0, offset, len(part), 0, 0, 1, 0))
    while len(data) % 8:
        data.append(0)
    shoff = len(data)
    for row in records:
        data += struct.pack('<IIQQQQIIQQ', *row)
    ident = b'\x7fELF\x02\x01\x01' + bytes(9)
    data[:64] = struct.pack('<16sHHIQQQIHHHHHH', ident, 1, 183, 1, 0, 0, shoff, 0, 64, 0, 0, 64, len(records), 1)
    return bytes(data)

class ModuleImageTests(unittest.TestCase):
    """Ensure arbitrary input can never relax ABI fields or modify unrelated image bytes."""
    library = None
    acceptance_kmi = None

    def rename(self, data, name):
        """Invoke only the production pure helper in a private mutable buffer."""
        buffer = ctypes.create_string_buffer(data, len(data))
        status = self.library.np_test_rename(buffer, len(data), name.encode())
        return status, buffer.raw

    def assert_preserves_abi(self, data):
        """Require exactly the two registration metadata edits and nothing else."""
        rows = sections(data)
        start, length = rows['.modinfo']
        info = data[start:start+length]
        original = next(item[5:] for item in info.split(b'\0') if item.startswith(b'name='))
        name = b'a' * len(original)
        expected = bytearray(data)
        name_at = start + info.index(b'name=' + original) + 5
        expected[name_at:name_at+len(original)] = name
        start, length = rows['.gnu.linkonce.this_module']
        module_at = start + data[start:start+length].index(original + b'\0')
        expected[module_at:module_at+len(original)] = name
        status, result = self.rename(data, name.decode())
        self.assertEqual(status, 0)
        self.assertEqual(result, bytes(expected))
        for section in ['__versions', '.symtab', '.strtab']:
            if section in rows:
                at, size = rows[section]
                self.assertEqual(data[at:at+size], result[at:at+size])
        return hashlib.sha256(data).hexdigest()

    def test_exact_metadata_edits(self):
        self.assert_preserves_abi(fixture())

    # Check every real delivery image and its compiler copy; a partial matrix requires an explicit scope.
    def test_actual_module_matrix(self):
        modules = sorted((ROOT/'module').glob('**/*.ko'))
        payloads = [module for module in modules if 'source' not in module.relative_to(ROOT / 'module').parts]
        self.assertEqual(len(payloads), 4 if self.acceptance_kmi else 28)
        for group in ['cpu-provider', 'file-view', 'namespace-verifier', 'susfs-lkm']:
            record = json.loads((ROOT / 'module' / group / 'provenance.json').read_text())
            self.assertEqual(record.get('acceptance_kmi'), self.acceptance_kmi)
        for module in modules:
            with self.subTest(module=module.name):
                before = module.read_bytes()
                self.assert_preserves_abi(before)
                self.assertEqual(module.read_bytes(), before)

    def test_exported_imports_keep_kernel_crc_validation(self):
        """Every CRC-listed symbol must bypass userspace address rewriting, including extended CRC formats."""
        from cpu_artifacts import elf_sections, version_records
        for module in sorted((ROOT / 'module').glob('**/*.ko')):
            data = module.read_bytes()
            _, named = elf_sections(data)
            if '__versions' in named and not named['__versions']['data']:
                buffer = ctypes.create_string_buffer(data, len(data))
                self.assertEqual(self.library.np_test_versioned(buffer, len(data), b'module_layout'), -1)
                continue
            records = version_records(named)
            buffer = ctypes.create_string_buffer(data, len(data))
            for symbol in records:
                self.assertEqual(self.library.np_test_versioned(buffer, len(data), symbol.encode()), 1, module.name + ':' + symbol)
            self.assertEqual(self.library.np_test_versioned(buffer, len(data), b'np_absent_test_symbol'), 0)
            self.assertEqual(buffer.raw, data)

    def test_invalid_name_does_not_mutate(self):
        data = fixture()
        for name in ['short', '../outside', '/proc/example', 'A'*15, 'x'*64, '']:
            with self.subTest(name=name):
                status, result = self.rename(data, name)
                self.assertNotEqual(status, 0)
                self.assertEqual(result, data)

    def test_ambiguous_metadata_is_rejected(self):
        for data in [fixture(duplicate=True), fixture(duplicate_module=True)]:
            status, result = self.rename(data, 'a'*15)
            self.assertNotEqual(status, 0)
            self.assertEqual(result, data)

    def test_kernel_signed_image_is_never_modified(self):
        data = fixture() + b'~Module signature appended~\n'
        status, result = self.rename(data, 'a'*15)
        self.assertEqual(status, -3)
        self.assertEqual(result, data)

    def test_malformed_elf_is_rejected_without_writes(self):
        original = fixture()
        variants = [original[:n] for n in [1, 16, 63, 65]]
        for offset, value in [(4, 1), (5, 2), (16, 2), (18, 62)]:
            bad = bytearray(original); bad[offset] = value; variants.append(bytes(bad))
        bad = bytearray(original)
        struct.pack_into('<Q', bad, 40, 0xfffffffffffffff0)
        variants.append(bytes(bad))
        for data in variants:
            status, result = self.rename(data, 'a'*15)
            self.assertNotEqual(status, 0)
            self.assertEqual(result, data)

# Build a host-only library and require explicit scope when validating a device acceptance package.
def main():
    """Build a host-only library; no adb, insmod or device operation is available in this runner."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--zig', type=Path, default=ROOT/'build/toolchains/zig-windows-x86_64-0.13.0/zig.exe')
    parser.add_argument('--acceptance-kmi', choices=['android12-5.10'])
    args = parser.parse_args()
    output = ROOT/'build/install-control-tests'
    output.mkdir(parents=True, exist_ok=True)
    library = output/'module-image.dll'
    result = subprocess.run([str(args.zig), 'cc', '-std=c11', '-O2', '-shared',
                             str(ROOT/'probe/module-image-host.c'), '-o', str(library)],
                            capture_output=True, text=True)
    (output/'module-image-compile.log').write_text(result.stdout+result.stderr, encoding='utf-8')
    if result.returncode:
        print(result.stdout+result.stderr)
        return result.returncode
    ModuleImageTests.library = ctypes.CDLL(str(library))
    ModuleImageTests.acceptance_kmi = args.acceptance_kmi
    ModuleImageTests.library.np_test_rename.argtypes = [ctypes.c_void_p, ctypes.c_ulonglong, ctypes.c_char_p]
    ModuleImageTests.library.np_test_rename.restype = ctypes.c_int
    ModuleImageTests.library.np_test_versioned.argtypes = [ctypes.c_void_p, ctypes.c_ulonglong, ctypes.c_char_p]
    ModuleImageTests.library.np_test_versioned.restype = ctypes.c_int
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(ModuleImageTests))
    return 0 if result.wasSuccessful() else 1

if __name__ == '__main__':
    raise SystemExit(main())
