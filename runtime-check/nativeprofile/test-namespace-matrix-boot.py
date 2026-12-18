"""Run production install/boot scripts against the CPU-aligned verifier matrix."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('na_namespace_boot', ROOT / 'test-namespace-boot.py')
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)
CASES = (
    ('5.10.236-android12-9-test', 'android12-5.10'),
    ('5.15.170-android13-8-test', 'android13-5.15'),
    ('6.1.118-android14-11-test', 'android14-6.1'),
    ('6.6.89-android15-8-test', 'android15-6.6'),
    ('6.12.23-android16-5-test', 'android16-6.12'),
    ('6.12.89-android16-6-test', 'android16-6.12-6'),
    ('6.18.0-android17-1-test', 'android17-6.18'),
)


class NamespaceMatrixBootTests(unittest.TestCase):
    """Catch wrong KMI selection, signature-list mutation and optional-loader failures."""

    def fixture(self, root):
        """Keep real shell scripts and checksum tools, replacing only Android/kernel commands."""
        helper = BASE.NamespaceBootTests().fixture(root)
        directory = root / 'namespace-verifier'
        for path in directory.glob('*.ko'):
            path.unlink()
        for _, kmi in CASES:
            (directory / ('na_namespace_verifier-' + kmi + '.ko')).write_bytes(('verifier-' + kmi).encode())
        (directory / 'README.md').write_bytes(b'preserve independent source notes')
        self.checksums(root)
        BASE.LKM.script(root / 'bin/na_insmod-arm64',
                        'echo "namespace-helper:$*" >> "$TEST_ROOT/events"\nexit "${TEST_NAMESPACE_LOAD:-0}"\n')
        return helper

    def checksums(self, root):
        """Signatures are represented by the existing verifier fixture; hash actual fixture KO bytes."""
        directory = root / 'namespace-verifier'
        (directory / 'SHA256SUMS').write_text(''.join(
            hashlib.sha256(path.read_bytes()).hexdigest() + '  namespace-verifier/' + path.name + '\n'
            for path in sorted(directory.glob('*.ko'))), encoding='ascii', newline='\n')

    def events(self, root):
        """Inspect calls emitted by the external Android/loader fixtures."""
        path = root / 'events'
        return path.read_text() if path.exists() else ''

    def test_every_cpu_variant_loads_through_existing_loader(self):
        """A fixed 5.10 case, wrong generation or bypass of the CPU loader must fail."""
        for kernel, kmi in CASES:
            with self.subTest(kernel=kernel), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                helper = self.fixture(root)
                result = helper.boot(root, TEST_KERNEL=kernel, TEST_PROBE='0')
                self.assertEqual(result.returncode, 0, result.stderr)
                calls = [line for line in self.events(root).splitlines() if line.startswith('namespace-helper:')]
                self.assertEqual(calls, ['namespace-helper:--module-name ddddddddddddddddddddd --params device_name=ggggggggggggggggggggg ' + BASE.LKM.shell_path(root / 'namespace-verifier' /
                    ('na_namespace_verifier-' + kmi + '.ko'))])
                self.assertEqual(self.events(root).splitlines()[0], 'verify')
                self.assertIn('probe', self.events(root))

    def test_install_retains_family_and_boot_prefers_reported_generation(self):
        """Install keeps ABI alternatives while boot first tries the reported generation."""
        for kernel, kmi in CASES:
            with self.subTest(kernel=kernel), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                helper = self.fixture(root)
                before = (root / 'namespace-verifier/SHA256SUMS').read_bytes()
                result = helper.install(root, TEST_KERNEL=kernel)
                self.assertEqual(result.returncode, 0, result.stderr)
                kept = ['na_namespace_verifier-' + kmi + '.ko']
                if kmi.startswith('android16-6.12'):
                    kept = ['na_namespace_verifier-android16-6.12.ko', 'na_namespace_verifier-android16-6.12-6.ko']
                self.assertEqual(sorted(p.name for p in (root / 'namespace-verifier').glob('*.ko')), sorted(kept))
                self.assertEqual((root / 'namespace-verifier/SHA256SUMS').read_bytes(), before)
                self.assertEqual((root / 'namespace-verifier/README.md').read_bytes(), b'preserve independent source notes')
                self.assertNotIn('namespace-helper:', self.events(root), 'installation must not load kernel modules')
                self.assertEqual(helper.boot(root, TEST_KERNEL=kernel, TEST_PROBE='0').returncode, 0)
                self.assertIn('na_namespace_verifier-' + kmi + '.ko', self.events(root))

    def test_exact_generation_overrides_branch_default(self):
        """Both same-family artifacts survive while the generation-specific one is tried first."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            helper = self.fixture(root)
            helper.install(root, TEST_KERNEL='6.12.89-android16-6-test')
            self.assertTrue((root / 'namespace-verifier/na_namespace_verifier-android16-6.12.ko').is_file())
            self.assertTrue((root / 'namespace-verifier/na_namespace_verifier-android16-6.12-6.ko').is_file())
            helper.boot(root, TEST_KERNEL='6.12.89-android16-6-test', TEST_PROBE='0')
            self.assertIn('namespace-helper:', self.events(root))
            self.assertIn('android16-6.12-6.ko', self.events(root))

    def test_missing_generation_uses_branch_default(self):
        """Use the same branch fallback as CPU; do not leave a mismatched generation file."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            helper = self.fixture(root)
            (root / 'namespace-verifier/na_namespace_verifier-android16-6.12-6.ko').unlink()
            self.checksums(root)
            self.assertEqual(helper.install(root, TEST_KERNEL='6.12.89-android16-6-test').returncode, 0)
            self.assertEqual([p.name for p in (root / 'namespace-verifier').glob('*.ko')],
                             ['na_namespace_verifier-android16-6.12.ko'])
            helper.boot(root, TEST_KERNEL='6.12.89-android16-6-test', TEST_PROBE='0')
            self.assertIn('namespace-helper:', self.events(root))

    def test_unknown_kernel_and_32bit_install_remove_only_kos(self):
        """Unsupported releases or architecture retain source/checksum files and use userspace verification."""
        for extra in ({'TEST_KERNEL': '6.6.118-vendor'}, {'TEST_ARCH': 'armv7l'}):
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                helper = self.fixture(root)
                self.assertEqual(helper.install(root, **extra).returncode, 0)
                self.assertEqual(list((root / 'namespace-verifier').glob('*.ko')), [])
                self.assertTrue((root / 'namespace-verifier/SHA256SUMS').is_file())
                self.assertTrue((root / 'namespace-verifier/README.md').is_file())

    def test_bad_or_duplicate_checksum_cannot_reach_loader(self):
        """Damaged KO bytes, missing records and ambiguous records must never execute a loader."""
        for mutation in ('bytes', 'missing', 'duplicate'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                helper = self.fixture(root)
                selected = root / 'namespace-verifier/na_namespace_verifier-android15-6.6.ko'
                checksums = root / 'namespace-verifier/SHA256SUMS'
                if mutation == 'bytes':
                    selected.write_bytes(b'tampered')
                else:
                    lines = checksums.read_text().splitlines(keepends=True)
                    record = next(line for line in lines if line.endswith(selected.name + '\n'))
                    checksums.write_text(''.join(line for line in lines if line != record) if mutation == 'missing'
                                         else ''.join(lines) + record, encoding='ascii', newline='\n')
                self.assertEqual(helper.boot(root, TEST_KERNEL='6.6.89-android15-8-test', TEST_PROBE='0').returncode, 0)
                self.assertNotIn('namespace-helper:', self.events(root))
                self.assertIn('probe', self.events(root))

    def test_program_rejection_and_load_rejection_keep_existing_backend(self):
        """Fresh program verification precedes loading, and a normal module rejection remains nonfatal."""
        for extra, attempted in (({'TEST_VERIFY': '7'}, False), ({'TEST_NAMESPACE_LOAD': '1'}, True)):
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                helper = self.fixture(root)
                self.assertEqual(helper.boot(root, TEST_KERNEL='6.6.89-android15-8-test', TEST_PROBE='0', **extra).returncode, 0)
                self.assertEqual('namespace-helper:' in self.events(root), attempted)
                if attempted:
                    self.assertIn('probe', self.events(root))


if __name__ == '__main__':
    unittest.main()
