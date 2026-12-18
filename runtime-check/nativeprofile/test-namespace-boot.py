"""Exercise the real optional-verifier boot/prune logic without loading host kernel modules."""
import hashlib
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('na_lkm_tests', ROOT / 'test-lkm.py')
LKM = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LKM)


class NamespaceBootTests(unittest.TestCase):
    """Verify exact KMI selection, authenticated bytes and nonfatal fallback using production scripts."""

    def fixture(self, root):
        """Reuse the existing module-script harness; mock only the actual kernel-loading command."""
        helper = LKM.LkmTests()
        helper.fixture(root)
        directory = root / 'namespace-verifier'
        directory.mkdir()
        self.ko = directory / 'na_namespace_verifier-android12-5.10-9.ko'
        self.ko.write_bytes(b'namespace-verifier-fixture')
        (directory / 'SHA256SUMS').write_text(
            hashlib.sha256(self.ko.read_bytes()).hexdigest() + '  namespace-verifier/' + self.ko.name + '\n', encoding='ascii')
        (root / 'cpu-provider').mkdir(exist_ok=True)
        LKM.script(root / 'bin/na_insmod-arm64',
                   'echo "namespace-insmod:$*" >> "$TEST_ROOT/events"\nexit "${TEST_NAMESPACE_LOAD:-0}"\n')
        return helper

    def events(self, root):
        """Read actual invocations emitted by the external-command fixtures."""
        path = root / 'events'
        return path.read_text() if path.exists() else ''

    def test_exact_supported_kmi_loads_even_with_existing_susfs(self):
        """Existing SUSFS must not prevent the independent read-only verifier from loading."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            helper = self.fixture(root)
            result = helper.boot(root, TEST_KERNEL='5.10.236-android12-9-test', TEST_PROBE='0')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('namespace-insmod:', self.events(root))
            self.assertIn(self.ko.name, self.events(root))

    def test_corrupt_ko_never_loads_and_existing_backend_continues(self):
        """A checksum failure must retain userspace verification and continue the existing backend flow."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            helper = self.fixture(root)
            self.ko.write_bytes(b'corrupted')
            self.assertEqual(helper.boot(root, TEST_KERNEL='5.10.236-android12-9-test', TEST_PROBE='0').returncode, 0)
            self.assertNotIn('namespace-insmod:', self.events(root))
            self.assertIn('probe', self.events(root))

    def test_other_kmi_and_generation_never_load(self):
        """An untested generation is not accepted by matching only its kernel family."""
        for kernel in ['5.10.236-android12-8-test', '6.6.89-android15-8-test']:
            with self.subTest(kernel=kernel), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                helper = self.fixture(root)
                self.assertEqual(helper.boot(root, TEST_KERNEL=kernel, TEST_PROBE='0').returncode, 0)
                self.assertNotIn('namespace-insmod:', self.events(root))

    def test_program_validation_precedes_optional_load(self):
        """No checksum file or KO is trusted when the signed program verification fails."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            helper = self.fixture(root)
            self.assertEqual(helper.boot(root, TEST_KERNEL='5.10.236-android12-9-test', TEST_VERIFY='7').returncode, 0)
            self.assertNotIn('namespace-insmod:', self.events(root))

    def test_failed_optional_load_does_not_block_existing_backend(self):
        """Normal insmod rejection must fall back without suppressing the existing SUSFS probe."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            helper = self.fixture(root)
            self.assertEqual(helper.boot(root, TEST_KERNEL='5.10.236-android12-9-test',
                                         TEST_NAMESPACE_LOAD='1', TEST_PROBE='0').returncode, 0)
            self.assertIn('namespace-insmod:', self.events(root))
            self.assertIn('probe', self.events(root))

    def test_install_prunes_only_other_namespace_artifacts(self):
        """Keep the current generation and checksum list; unsupported kernels keep no optional KO."""
        for kernel, keep in [('5.10.236-android12-9-test', True), ('6.6.89-android15-8-test', False)]:
            with self.subTest(kernel=kernel), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                helper = self.fixture(root)
                other = self.ko.parent / 'na_namespace_verifier-android13-5.15-8.ko'
                other.write_bytes(b'other')
                result = helper.install(root, TEST_KERNEL=kernel)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.ko.exists(), keep)
                self.assertFalse(other.exists())
                self.assertTrue((self.ko.parent / 'SHA256SUMS').is_file())


if __name__ == '__main__':
    unittest.main()
