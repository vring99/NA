"""Exercise the CPU artifact gate against an independently built, historical ARM64 module."""
from pathlib import Path
import re
import unittest
from cpu_artifacts import elf_sections, inspect_ko

ROOT = Path(__file__).resolve().parent
SAMPLE = ROOT / 'build/release-059/na_cpu_provider.ko'
SYMVERS = ROOT / 'build/ko-lab/result/Module.symvers'
CONFIG = ROOT / 'build/ko-lab/result/kernel-config'


class CpuArtifactTests(unittest.TestCase):
    """Catch omitted architecture, CFI, module-version, KMI and imported-CRC validation."""

    def setUp(self):
        """Load unchanged real compiler output; never manufacture a passing ELF fixture."""
        self.data = SAMPLE.read_bytes()
        self.symvers = SYMVERS.read_text()
        self.config = CONFIG.read_text()

    def inspect(self, data=None, **options):
        """Pass the historical revision explicitly; shipping code must still require 0.1.1."""
        args = dict(kmi='android12-5.10', version='0.1.0', symvers=self.symvers, config=self.config)
        args.update(options)
        return inspect_ko(self.data if data is None else data, **args)

    def test_real_legacy_cfi_and_all_37_import_crcs_are_accepted(self):
        """Overly permissive or incomplete parsing must not invent the known import count."""
        result = self.inspect()
        self.assertEqual(result['kernel'], '5.10.252')
        self.assertEqual(len(result['imports']), 37)
        self.assertEqual(result['cfi'], 'clang-cfi')

    def test_old_revision_cannot_be_relabelled_as_new(self):
        """Skipping actual .modinfo validation would incorrectly accept the old ELF."""
        with self.assertRaisesRegex(AssertionError, 'version'):
            self.inspect(version='0.1.1')

    def test_wrong_architecture_and_kernel_family_are_rejected(self):
        """Renaming a KO or changing its archive path does not establish compatibility."""
        changed = bytearray(self.data)
        changed[18:20] = (62).to_bytes(2, 'little')
        with self.assertRaisesRegex(AssertionError, 'AArch64'):
            self.inspect(bytes(changed))
        with self.assertRaisesRegex(AssertionError, 'kernel'):
            self.inspect(kmi='android14-6.1')

    def test_truncated_elf_and_missing_version_records_are_rejected(self):
        """Missing section data must fail closed instead of yielding an empty import map."""
        with self.assertRaises(AssertionError):
            self.inspect(self.data[:100])
        with self.assertRaisesRegex(AssertionError, 'versions'):
            self.inspect(self.data.replace(b'__versions\0', b'__versionx\0'))

    def test_mismatching_even_one_import_crc_is_rejected(self):
        """Checking just module_layout or a few selected functions would miss this mutation."""
        changed = re.sub(r'^0x[0-9a-f]+(\s+seq_read\s)', r'0x12345678\1', self.symvers, flags=re.M)
        self.assertNotEqual(changed, self.symvers)
        with self.assertRaisesRegex(AssertionError, 'CRC.*seq_read'):
            self.inspect(symvers=changed)

    def test_missing_cfi_code_or_disabled_kernel_config_is_rejected(self):
        """A version-compatible module with removed CFI is not an acceptable build."""
        with self.assertRaisesRegex(AssertionError, 'CFI'):
            self.inspect(self.data.replace(b'__cfi_', b'__xxx_'))
        with self.assertRaisesRegex(AssertionError, 'CFI'):
            self.inspect(config=self.config.replace('CONFIG_CFI_CLANG=y', 'CONFIG_CFI_CLANG=n'))

    def test_new_kernel_cfi_config_name_keeps_the_same_gate(self):
        """Linux 6.18 renamed the enabled option; rejecting it would block a genuine CFI build."""
        result = self.inspect(config=self.config.replace('CONFIG_CFI_CLANG=y', 'CONFIG_CFI=y'))
        self.assertEqual(result['cfi'], 'clang-cfi')

    def test_disagreeing_extended_crc_table_is_rejected(self):
        """Checking only __versions would miss corruption in the table used by newer loaders."""
        directory = ROOT / 'build/cpu-provider-matrix/result/android17-6.18'
        modern = (directory / 'na_cpu_provider.ko').read_bytes()
        _, named = elf_sections(modern)
        table = named['__version_ext_crcs']['data']
        self.assertEqual(modern.count(table), 1)
        changed = modern.replace(table, b'\x78\x56\x34\x12' + table[4:])
        with self.assertRaisesRegex(AssertionError, 'versions CRC mismatch'):
            inspect_ko(changed, 'android17-6.18', symvers=(directory / 'Module.symvers').read_text(),
                       config=(directory / 'kernel.config').read_text())

    def test_real_modern_cfi_and_both_version_tables_are_accepted(self):
        """The emitted C string has a final terminator in addition to each symbol terminator."""
        directory = ROOT / 'build/cpu-provider-matrix/result/android17-6.18'
        result = inspect_ko((directory / 'na_cpu_provider.ko').read_bytes(), 'android17-6.18',
                            symvers=(directory / 'Module.symvers').read_text(), config=(directory / 'kernel.config').read_text())
        self.assertEqual(len(result['imports']), 35)
        self.assertEqual(result['cfi'], 'kcfi')


if __name__ == '__main__':
    unittest.main()
