"""Replay the reported misleading generation using real install/boot scripts and a mocked kernel boundary."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('family_boot_base', ROOT / 'test-lkm.py')
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)
BACKENDS = {'cpu-provider': 'na_cpu_provider', 'file-view': 'na_file_view',
            'namespace-verifier': 'na_namespace_verifier'}
KERNEL = '6.12.58-android16-5-g9a9b19260e15-ab14470186-4k'


class KernelFamilyFallbackTests(unittest.TestCase):
    """Never discard the accepted same-family ABI or try another ABI after a non-format failure."""

    def fixture(self, root, backend):
        """Retain installer, signature/hash gates and dispatch; replace only device observations and insmod."""
        helper = BASE.LkmTests()
        helper.fixture(root)
        for filename in ('file-view.sh', 'kernel-modules.sh'):
            path = ROOT / 'module' / filename
            if path.exists():
                (root / filename).write_text(path.read_text(encoding='utf-8').replace('/data/nativeprofile-state', BASE.shell_path(root / 'state')), encoding='utf-8', newline='\n')
        for filename in ('post-fs-data.sh', 'file-view.sh'):
            path = root / filename
            text = path.read_text(encoding='utf-8')
            for module in BACKENDS.values():
                text = text.replace('/sys/module/' + module, BASE.shell_path(root / 'loaded' / module))
            for module, variable in [('na_cpu_provider', 'NP_MODULE_CPU'), ('na_file_view', 'NP_MODULE_FILE_VIEW'),
                                     ('na_namespace_verifier', 'NP_MODULE_NAMESPACE')]:
                text = text.replace('/sys/module/$' + variable, BASE.shell_path(root / 'loaded' / module))
            text = text.replace('/sys/class/misc/na_file_view/dev', BASE.shell_path(root / 'registration'))
            text = text.replace('/sys/class/misc/$NP_DEVICE_FILE_VIEW/dev', BASE.shell_path(root / 'registration'))
            text = text.replace('/dev/na_file_view', BASE.shell_path(root / 'view-node'))
            text = text.replace('/dev/$NP_DEVICE_FILE_VIEW', BASE.shell_path(root / 'view-node'))
            text = text.replace('/proc/$NP_CONTROL_NAME', BASE.shell_path(root / 'proc') + '/$NP_CONTROL_NAME')
            path.write_text(text, encoding='utf-8', newline='\n')
        directory = root / 'ko'
        directory.mkdir(exist_ok=True)
        records = []
        for key in ('android16-6.12', 'android16-6.12-6', 'android15-6.6'):
            name = BACKENDS[backend] + '-' + key + '.ko'
            data = ('fixture-' + key).encode()
            (directory / name).write_bytes(data)
            records.append(hashlib.sha256(data).hexdigest() + '  ' + 'ko/' + name + '\n')
        with (directory / 'SHA256SUMS').open('a', newline='\n') as listing:
            listing.write(''.join(records))
        BASE.script(root / 'bin/na_insmod-arm64', '''
while [ "$1" = --module-name ] || [ "$1" = --params ]; do shift 2; done
echo "try:$1" >> "$TEST_ROOT/events"
case "$1" in *-6.ko) result=${TEST_SIX_EXIT:-0} ;; *) result=${TEST_BASE_EXIT:-8} ;; esac
[ "$result" = 0 ] || exit "$result"
mkdir -p "$TEST_ROOT/loaded/$TEST_BACKEND/parameters" "$TEST_ROOT/proc"
echo 0123456789abcdef0123456789abcdef > "$TEST_ROOT/loaded/$TEST_BACKEND/parameters/control_name"
touch "$TEST_ROOT/proc/0123456789abcdef0123456789abcdef" "$TEST_ROOT/registration"
exit 0
''')
        return helper

    def calls(self, root):
        """Observe only calls at the external loader boundary."""
        events = root / 'events'
        return [Path(line[4:]).name for line in events.read_text().splitlines() if line.startswith('try:')] if events.exists() else []

    def test_installer_keeps_same_family_without_loading(self):
        """A generation label alone cannot remove the usable 6.12 variant; unrelated families are removed."""
        for backend, prefix in BACKENDS.items():
            with self.subTest(backend=backend), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                helper = self.fixture(root, backend)
                before = (root / 'ko/SHA256SUMS').read_bytes()
                result = helper.install(root, TEST_KERNEL=KERNEL)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(sorted(p.name for p in (root / 'ko').glob(prefix + '-*.ko')),
                                 sorted([prefix + '-android16-6.12.ko', prefix + '-android16-6.12-6.ko']))
                self.assertEqual(before, (root / 'ko/SHA256SUMS').read_bytes())
                self.assertEqual(self.calls(root), [])

    def test_reported_generation_falls_back_only_after_enoexec(self):
        """Replay uname generation 5 with a kernel accepting generation 6, and the reverse mismatch."""
        for backend, prefix in BACKENDS.items():
            for reverse in (False, True):
                with self.subTest(backend=backend, reverse=reverse), tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    helper = self.fixture(root, backend)
                    kernel = KERNEL.replace('-android16-5-', '-android16-6-') if reverse else KERNEL
                    self.assertEqual(helper.install(root, TEST_KERNEL=kernel).returncode, 0)
                    result = helper.boot(root, TEST_KERNEL=kernel, TEST_PROBE='0', TEST_BACKEND=prefix,
                                         TEST_BASE_EXIT='0' if reverse else '8', TEST_SIX_EXIT='8' if reverse else '0')
                    self.assertEqual(result.returncode, 0, result.stderr)
                    expected = [prefix + '-android16-6.12.ko', prefix + '-android16-6.12-6.ko']
                    self.assertEqual(self.calls(root), expected[::-1] if reverse else expected)
                    self.assertTrue((root / 'loaded' / prefix).is_dir())

    def test_non_format_error_does_not_try_other_variants(self):
        """Permission, memory, signature and generic failures are not reasons to load another ABI."""
        for backend, prefix in BACKENDS.items():
            for error in ('1', '12', '129'):
                with self.subTest(backend=backend, error=error), tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    helper = self.fixture(root, backend)
                    helper.boot(root, TEST_KERNEL=KERNEL, TEST_PROBE='0', TEST_BACKEND=prefix, TEST_BASE_EXIT=error)
                    self.assertEqual(self.calls(root), [prefix + '-android16-6.12.ko'])
                    self.assertFalse((root / 'loaded' / prefix).exists())

    def test_success_stops_and_all_rejected_is_not_success(self):
        """A loaded backend is never replaced; all incompatible candidates remain a failure."""
        for backend, prefix in BACKENDS.items():
            for accepted in (True, False):
                with self.subTest(backend=backend, accepted=accepted), tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    helper = self.fixture(root, backend)
                    helper.boot(root, TEST_KERNEL=KERNEL, TEST_PROBE='0', TEST_BACKEND=prefix,
                                TEST_BASE_EXIT='0' if accepted else '8', TEST_SIX_EXIT='8')
                    expected = [prefix + '-android16-6.12.ko']
                    if not accepted:
                        expected.append(prefix + '-android16-6.12-6.ko')
                    self.assertEqual(self.calls(root), expected)
                    self.assertEqual((root / 'loaded' / prefix).exists(), accepted)

    def test_fallback_still_requires_original_hash(self):
        """A usable filename cannot make a corrupted alternative pass the existing integrity gate."""
        for backend, prefix in BACKENDS.items():
            with self.subTest(backend=backend), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                helper = self.fixture(root, backend)
                (root / 'ko' / (prefix + '-android16-6.12-6.ko')).write_bytes(b'corrupt')
                helper.boot(root, TEST_KERNEL=KERNEL, TEST_PROBE='0', TEST_BACKEND=prefix)
                self.assertEqual(self.calls(root), [prefix + '-android16-6.12.ko'])
                self.assertFalse((root / 'loaded' / prefix).exists())


if __name__ == '__main__':
    unittest.main()
