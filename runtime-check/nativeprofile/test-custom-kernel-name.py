"""Exercise real installation and boot selection for custom kernel release suffixes."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('custom_base', ROOT / 'test-lkm.py')
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)
CASES = {
    '6.1.145-@Coolpak@kugouzei_NB_LKM': 'android14-6.1',
    '6.1.145': 'android14-6.1',
    '6.1.145+custom': 'android14-6.1',
    '6.6.118-vendor': 'android15-6.6',
    '6.12.58-Custom_LKM': 'android16-6.12',
    '6.18.0+': 'android17-6.18',
    '5.10.252-custom': 'android12-5.10',
    '5.15.170-custom': 'android13-5.15',
}


class CustomKernelTests(unittest.TestCase):
    """Verify that the user release selects a candidate and unknown families preserve installation assets."""
    def test_custom_release_retires_bundled_susfs(self):
        """Retire old SUSFS payloads on every supported family without invoking its loader."""
        for release, family in CASES.items():
            with self.subTest(release=release), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                helper = BASE.LkmTests()
                helper.fixture(root)
                result = helper.install(root, TEST_KERNEL=release)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse(list((root / 'ko').glob('susfs_guard_lkm-*.ko')))
                result = helper.boot(root, TEST_KERNEL=release)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse((root / 'loaded').exists())
                self.assertIn('susfs_integration=external_only', (root / 'state/logs/susfs-lkm.log').read_text())

    def test_custom_release_preserves_each_backend(self):
        """All four backend groups retain the matching 6.1 artifact through the actual installer."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            helper = BASE.LkmTests()
            helper.fixture(root)
            groups = [('cpu-provider', 'na_cpu_provider'), ('file-view', 'na_file_view'),
                      ('namespace-verifier', 'na_namespace_verifier'), ('cpu-directory', 'na_cpu_directory_model')]
            for directory, prefix in groups:
                target = root / 'ko'
                target.mkdir(exist_ok=True)
                for family in ['android14-6.1', 'android15-6.6']:
                    (target / (prefix + '-' + family + '.ko')).write_bytes(b'fixture')
            result = helper.install(root, TEST_KERNEL=next(iter(CASES)))
            self.assertEqual(result.returncode, 0, result.stderr)
            for directory, prefix in groups:
                self.assertEqual([p.name for p in (root / 'ko').glob(prefix + '-*.ko')],
                                 [prefix + '-android14-6.1.ko'])

    def test_unknown_family_keeps_files_and_never_loads(self):
        """An unsupported version is not authorization to delete every bundled artifact or try another family."""
        for release in ['6.10.145-custom', '6.19.0-custom', 'vendor-unknown']:
            with self.subTest(release=release), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                helper = BASE.LkmTests()
                helper.fixture(root)
                target = root / 'ko/na_cpu_provider-android14-6.1.ko'
                target.write_bytes(b'fixture')
                before = {p.name: p.read_bytes() for p in (root / 'ko').glob('na_cpu_provider-*.ko')}
                self.assertEqual(helper.install(root, TEST_KERNEL=release).returncode, 0)
                self.assertEqual(before, {p.name: p.read_bytes() for p in (root / 'ko').glob('na_cpu_provider-*.ko')})
                self.assertFalse(list((root / 'ko').glob('susfs_guard_lkm-*.ko')))
                helper.boot(root, TEST_KERNEL=release)
                self.assertFalse((root / 'loaded').exists())

    def test_known_family_without_candidate_keeps_files(self):
        """An incomplete package must retain other artifacts instead of silently destroying its evidence."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            helper = BASE.LkmTests()
            helper.fixture(root)
            target = root / 'ko/na_cpu_provider-android15-6.6.ko'
            target.write_bytes(b'fixture')
            before = {p.name: p.read_bytes() for p in (root / 'ko').glob('na_cpu_provider-*.ko')}
            self.assertEqual(helper.install(root, TEST_KERNEL=next(iter(CASES))).returncode, 0)
            self.assertEqual(before, {p.name: p.read_bytes() for p in (root / 'ko').glob('na_cpu_provider-*.ko')})

    def test_custom_release_reaches_each_backend_loader(self):
        """Pass the exact reported release through production boot code to every native loader boundary."""
        import hashlib
        spec = importlib.util.spec_from_file_location('custom_family', ROOT / 'test-kernel-family-fallback.py')
        family_tests = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(family_tests)
        for directory, prefix in family_tests.BACKENDS.items():
            with self.subTest(backend=directory), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                family_helper = family_tests.KernelFamilyFallbackTests()
                helper = family_helper.fixture(root, directory)
                relative = 'ko/' + prefix + '-android14-6.1.ko'
                data = b'fixture-custom-6.1'
                (root / relative).write_bytes(data)
                with (root / 'ko/SHA256SUMS').open('a') as listing:
                    listing.write(hashlib.sha256(data).hexdigest() + '  ' + relative + '\n')
                release = next(iter(CASES))
                self.assertEqual(helper.install(root, TEST_KERNEL=release).returncode, 0)
                result = helper.boot(root, TEST_KERNEL=release, TEST_PROBE='0',
                                     TEST_BACKEND=prefix, TEST_BASE_EXIT='0')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(family_helper.calls(root), [prefix + '-android14-6.1.ko'])
                self.assertTrue((root / 'loaded' / prefix).is_dir())


if __name__ == '__main__':
    unittest.main()
