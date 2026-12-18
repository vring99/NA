"""Exercise the production CPU provider boot selector without loading any kernel module."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('na_lkm_tests', ROOT / 'test-lkm.py')
lkm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lkm)


class CpuProviderLoaderTests(unittest.TestCase):
    """Catch wrong KMI selection and any path that executes an unverified CPU KO."""

    def fixture(self, root):
        """Run the real selector while substituting only native loading and the control node path."""
        self.host = lkm.LkmTests()
        self.host.fixture(root)
        (root / 'cpu-provider').mkdir(exist_ok=True)
        lines = []
        for kmi in lkm.KMIS.values():
            name = f'cpu-provider/na_cpu_provider-{kmi}.ko'
            data = ('cpu-fixture-' + kmi).encode()
            (root / name).write_bytes(data)
            lines.append(f'{hashlib.sha256(data).hexdigest()}  {name}\n')
        (root / 'cpu-provider/SHA256SUMS').write_text(''.join(lines), encoding='ascii', newline='\n')
        # The install-scoped loader receives the generated names as explicit arguments; the mock
        # records them verbatim and creates the matching control node unless the test asks for a
        # zero-exit/no-node case.
        lkm.script(root / 'bin/na_insmod-arm64',
                   'printf "%s\\n" "$*" > "$TEST_ROOT/cpu-args"\n'
                   'for last; do :; done\n'
                   'printf "%s\\n" "$last" >> "$TEST_ROOT/cpu-loaded"\n'
                   'echo cpu-insmod >> "$TEST_ROOT/events"\n'
                   '[ "${TEST_CPU_LOAD:-0}" = 0 ] || exit "${TEST_CPU_LOAD}"\n'
                   '[ "${TEST_CPU_NODE:-1}" != 1 ] || : > "$TEST_ROOT/' + lkm.NAMES['cpu_control'] + '"\n'
                   'exit 0\n')
        lkm.script(root / 'mockbin/insmod',
                   'echo unexpected-plain-insmod >> "$TEST_ROOT/events"\nexit 99\n')

    def boot(self, root, **extra):
        return self.host.boot(root, **extra)

    def test_all_eight_exact_kmis_load_their_own_verified_cpu_artifact(self):
        """Omitting a branch or selecting a nearby ABI must fail the real boot entrypoint."""
        for kernel, kmi in lkm.KMIS.items():
            with self.subTest(kmi=kmi), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.fixture(root)
                result = self.boot(root, TEST_KERNEL=kernel, TEST_PROBE='0')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue((root / 'cpu-loaded').exists(), f'CPU provider skipped supported {kmi}')
                self.assertEqual((root / 'cpu-loaded').read_text().strip(),
                                 f'{lkm.shell_path(root)}/cpu-provider/na_cpu_provider-{kmi}.ko')
                self.assertEqual((root / 'events').read_text().splitlines(), ['verify', 'cpu-insmod', 'probe'])
                self.assertIn(f'cpu_provider_loaded={kmi}', (root / 'state/logs/susfs-lkm.log').read_text())
                arguments = (root / 'cpu-args').read_text().strip()
                self.assertIn('--module-name ' + lkm.NAMES['cpu_module'], arguments)
                self.assertIn('--replace na_cpu_provider_ctl=' + lkm.NAMES['cpu_control'], arguments)
                self.assertIn('--replace cpuinfo_na=' + lkm.NAMES['cpu_data_prefix'], arguments)

    def test_generation_six_uses_the_specific_cpu_artifact(self):
        """A gen6 release must select the gen6 artifact and the same install-scoped names."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            name = 'cpu-provider/na_cpu_provider-android16-6.12-6.ko'
            data = b'cpu-fixture-gen6'
            (root / name).write_bytes(data)
            sums = root / 'cpu-provider/SHA256SUMS'
            sums.write_text(sums.read_text() + f'{hashlib.sha256(data).hexdigest()}  {name}\n')
            result = self.boot(root, TEST_KERNEL='6.12.58-android16-6-g376529f3e739-ab15072794-4k', TEST_PROBE='0')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((root / 'cpu-loaded').exists())
            self.assertEqual((root / 'cpu-loaded').read_text().strip(), f'{lkm.shell_path(root)}/{name}')
            self.assertTrue((root / lkm.NAMES['cpu_control']).exists())

    def test_missing_native_loader_is_refused_without_a_fixed_name_fallback(self):
        """Without the signed loader, plain insmod must not register the fixed public name."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            (root / 'bin/na_insmod-arm64').unlink()
            result = self.boot(root, TEST_KERNEL='5.10.236-android12-9-test', TEST_PROBE='0')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((root / 'cpu-loaded').exists())
            self.assertIn('cpu_provider_loader_missing', (root / 'state/logs/susfs-lkm.log').read_text())
            self.assertNotIn('unexpected-plain-insmod', (root / 'events').read_text())

    def test_zero_loader_exit_without_cpu_control_node_is_not_success(self):
        """A successful syscall alone must not produce the CPU provider ready marker."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            result = self.boot(root, TEST_KERNEL='5.10.236-android12-9-test', TEST_PROBE='0', TEST_CPU_NODE='0')
            self.assertEqual(result.returncode, 0, result.stderr)
            log = (root / 'state/logs/susfs-lkm.log').read_text()
            self.assertIn('cpu_provider_control_missing', log)
            self.assertNotIn('cpu_provider_loaded=', log)

    def test_cpu_and_susfs_loads_keep_separate_parameters_and_status(self):
        """Loading the CPU provider must not suppress a needed SUSFS load or expose SUSFS /proc nodes."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            result = self.boot(root, TEST_KERNEL='5.10.236-android12-9-test')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((root / 'cpu-loaded').exists())
            self.assertEqual((root / 'cpu-loaded').read_text().strip(),
                             f'{lkm.shell_path(root)}/cpu-provider/na_cpu_provider-android12-5.10.ko')
            self.assertEqual((root / 'loaded').read_text().strip(),
                             f'{lkm.shell_path(root)}/susfs-lkm/lib/susfs_guard_lkm-android12-5.10.ko expose_proc=1')
            self.assertEqual((root / 'events').read_text().splitlines(),
                             ['verify', 'cpu-insmod', 'probe', 'insmod', 'probe'])

    def test_unknown_kmi_is_not_guessed_from_linux_version(self):
        """Vendor-only and mismatched Android labels must not fall through to another KO."""
        for kernel in ['5.10.252-vendor', '6.1.100-android13-9-test', '6.6.1-android16-1-test']:
            with self.subTest(kernel=kernel), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.fixture(root)
                self.assertEqual(self.boot(root, TEST_KERNEL=kernel, TEST_PROBE='0').returncode, 0)
                self.assertFalse((root / 'cpu-loaded').exists())

    def test_missing_tampered_and_ambiguous_artifacts_are_never_loaded(self):
        """Removing checksum/byte checks or accepting duplicate records must fail."""
        for fault in ['missing', 'tampered', 'duplicate', 'unsigned']:
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.fixture(root)
                artifact = root / 'cpu-provider/na_cpu_provider-android12-5.10.ko'
                sums = root / 'cpu-provider/SHA256SUMS'
                if fault == 'missing':
                    artifact.unlink()
                elif fault == 'tampered':
                    artifact.write_bytes(b'tampered')
                elif fault == 'duplicate':
                    sums.write_text(sums.read_text() + sums.read_text().splitlines()[0] + '\n')
                else:
                    sums.write_text('')
                result = self.boot(root, TEST_KERNEL='5.10.236-android12-9-test', TEST_PROBE='0')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse((root / 'cpu-loaded').exists())

    def test_failed_program_verification_prevents_every_load(self):
        """A missing first-stage integrity gate must fail even when the KO bytes match."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            self.boot(root, TEST_KERNEL='5.10.236-android12-9-test', TEST_VERIFY='3')
            self.assertFalse((root / 'cpu-loaded').exists())
            self.assertEqual((root / 'events').read_text().splitlines(), ['verify'])

    def test_existing_provider_is_not_loaded_again(self):
        """A pre-existing install-scoped control node avoids duplicate insmod."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            (root / lkm.NAMES['cpu_control']).touch()
            self.assertEqual(self.boot(root, TEST_KERNEL='5.10.236-android12-9-test', TEST_PROBE='0').returncode, 0)
            self.assertFalse((root / 'cpu-loaded').exists())
            self.assertEqual((root / 'events').read_text().splitlines(), ['verify', 'probe'])

    def test_cpu_loader_failure_does_not_block_the_remaining_boot_flow(self):
        """A failed native load must retain its exit status and not fall back to another loader or KO."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            result = self.boot(root, TEST_KERNEL='5.10.236-android12-9-test', TEST_CPU_LOAD='7', TEST_PROBE='0')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((root / 'cpu-loaded').exists())
            self.assertEqual(len((root / 'cpu-loaded').read_text().splitlines()), 1)
            self.assertIn('cpu_provider_load_failed=7', (root / 'state/logs/susfs-lkm.log').read_text())
            self.assertEqual((root / 'events').read_text().splitlines(), ['verify', 'cpu-insmod', 'probe'])

    def test_non_ksu_non_arm64_and_non_root_skip_every_loader(self):
        """The CPU branch must not escape the production script's initial environment gate."""
        for extra in [{'KSU': 'false'}, {'TEST_ARCH': 'armv7l'}, {'TEST_UID': '2000'}]:
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.fixture(root)
                self.assertEqual(self.boot(root, **extra).returncode, 0)
                self.assertFalse((root / 'cpu-loaded').exists())


if __name__ == '__main__':
    unittest.main()
