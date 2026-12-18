"""Exercise the shared CPU ELF validator on an actual namespace verifier before matrix staging."""
from pathlib import Path
import unittest
import zipfile
import struct
from cpu_artifacts import elf_sections, inspect_ko

ROOT = Path(__file__).resolve().parent


class NamespaceInspectionTests(unittest.TestCase):
    """The common inspector must support an explicit module identity without relaxing CPU checks."""

    @classmethod
    def setUpClass(cls):
        """Read immutable previous-release artifacts so staging a new matrix cannot change this fixture."""
        root = ROOT / 'build/release-073/services-20261103'
        with zipfile.ZipFile(root/'NativeProfile-0.5.23-no-webui-release.zip') as runtime, \
             zipfile.ZipFile(root/'NativeProfile-0.5.23-kernel-sources.zip') as source:
            cls.ko = runtime.read('namespace-verifier/na_namespace_verifier-android12-5.10-9.ko')
            cls.config = source.read('namespace-verifier/source/ddk/kernel.config').decode()
            cls.symvers = source.read('namespace-verifier/source/ddk/Module.symvers').decode()

    def test_real_namespace_module_uses_its_own_identity(self):
        """Accept the known legacy namespace ELF against its original unchanged config and symbol table."""
        result = inspect_ko(self.ko,
            'android12-5.10', version='0.1.0', module_name='na_namespace_verifier',
            config=self.config, symvers=self.symvers)
        self.assertEqual(result['version'], '0.1.0')
        self.assertIn('module_layout', result['imports'])

    def test_cpu_default_cannot_accept_namespace_identity(self):
        """Adding namespace reuse must leave the default CPU module-name check strict."""
        with self.assertRaisesRegex(AssertionError, 'identity'):
            inspect_ko(self.ko,
                       'android12-5.10', version='0.1.0')

    def test_actual_static_ioctl_kcfi_is_verified(self):
        """Clang's static callbacks have inline KCFI hashes even when no named typeid symbol survives linking."""
        branch = ROOT/'build/release-074/namespace-matrix/exported/result/android14-6.1'
        result = inspect_ko((branch/'na_namespace_verifier.ko').read_bytes(), 'android14-6.1',
            version='0.1.0', module_name='na_namespace_verifier',
            kcfi_typeids={'na_ioctl':0xe01408cd, 'na_compat_ioctl':0xe01408cd},
            config=(branch/'kernel.config').read_text(), symvers=(branch/'Module.symvers').read_text())
        self.assertEqual(result['cfi'], 'kcfi')

    def test_changed_callback_type_hash_is_rejected(self):
        """Presence of a code/data prefix alone must never substitute for the expected ioctl signature."""
        branch = ROOT/'build/release-074/namespace-matrix/exported/result/android14-6.1'
        data = (branch/'na_namespace_verifier.ko').read_bytes()
        _, sections = elf_sections(data)
        prefix = struct.pack('<I',0xe01408cd)
        self.assertIn(prefix, sections['.text']['data'])
        data = data.replace(prefix, b'\x01\x00\x00\x00')
        with self.assertRaises(AssertionError):
            inspect_ko(data, 'android14-6.1', version='0.1.0', module_name='na_namespace_verifier',
                kcfi_typeids={'na_ioctl':0xe01408cd, 'na_compat_ioctl':0xe01408cd},
                config=(branch/'kernel.config').read_text(), symvers=(branch/'Module.symvers').read_text())

    def test_integer_normalized_kcfi_uses_the_kernel_signature(self):
        """The 6.12 GKI configuration normalizes C integer types and therefore uses a different ioctl hash."""
        branch = ROOT/'build/release-074/namespace-matrix/exported/result/android16-6.12'
        data=(branch/'na_namespace_verifier.ko').read_bytes()
        config=(branch/'kernel.config').read_text()
        self.assertIn('CONFIG_CFI_ICALL_NORMALIZE_INTEGERS=y',config)
        result=inspect_ko(data,'android16-6.12',version='0.1.0',module_name='na_namespace_verifier',
            kcfi_typeids={'na_ioctl':0x2af6cdbb,'na_compat_ioctl':0x2af6cdbb},
            config=config,symvers=(branch/'Module.symvers').read_text())
        self.assertEqual(result['cfi'],'kcfi')
        with self.assertRaises(AssertionError):
            inspect_ko(data,'android16-6.12',version='0.1.0',module_name='na_namespace_verifier',
                kcfi_typeids={'na_ioctl':0xe01408cd,'na_compat_ioctl':0xe01408cd},config=config)


if __name__ == '__main__':
    unittest.main()
