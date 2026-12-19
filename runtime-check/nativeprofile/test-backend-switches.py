"""Run actual boot entrypoints against isolated kernel/IPC fixtures; no real kernel module is loaded."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('backend_plan_boot_fixture', ROOT / 'test-lkm.py')
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)


class BackendSwitchTests(unittest.TestCase):
    """Observe the real loader boundary for disabled features and shared property dependencies."""

    def fixture(self, root):
        """Preserve production decisions and substitute only system paths and kernel-load side effects."""
        helper = BASE.LkmTests()
        helper.fixture(root)
        for name in ['post-fs-data.sh', 'file-view.sh']:
            source = (ROOT / 'module' / name).read_text(encoding='utf-8')
            for original, destination in [('/data/nativeprofile-state', root / 'state'),
                                          ('/data/adb/ksud', root / 'mockbin/ksud'),
                                          ('/sys/module/', root / 'sys/module'),
                                          ('/sys/class/misc/', root / 'sys/class/misc')]:
                source = source.replace(original, BASE.shell_path(destination).rstrip('/') + ('/' if original.endswith('/') else ''))
            source = source.replace('"/proc/$NP_CONTROL_NAME"', '"$TEST_ROOT/proc/$NP_CONTROL_NAME"')
            (root / name).write_text(source, encoding='utf-8', newline='\n')
        BASE.script(root / 'bin/na_insmod-arm64', r'''
echo "ko:$*" >> "$TEST_ROOT/events"
case "$*" in
 *na_file_view-*)
  [ "${TEST_FILE_VIEW_FAIL:-0}" = 0 ] || exit 1
  mkdir -p "$TEST_ROOT/sys/module/bbbbbbbbbbbb" "$TEST_ROOT/sys/class/misc/ffffffffffff"
  echo '1:2' > "$TEST_ROOT/sys/class/misc/ffffffffffff/dev" ;;
 *na_cpu_provider-*)
  mkdir -p "$TEST_ROOT/sys/module/ccccccccccccccc/parameters" "$TEST_ROOT/proc"
  echo 0123456789abcdef0123456789abcdef > "$TEST_ROOT/sys/module/ccccccccccccccc/parameters/control_name"
  touch "$TEST_ROOT/proc/0123456789abcdef0123456789abcdef" ;;
 *na_namespace_verifier-*) mkdir -p "$TEST_ROOT/sys/module/ddddddddddddddddddddd" ;;
esac
''')
        checksums = root / 'ko/SHA256SUMS'
        for name in ['na_file_view', 'na_cpu_provider', 'na_namespace_verifier']:
            relative = f'ko/{name}-android15-6.6.ko'
            data = name.encode()
            (root / relative).write_bytes(data)
            with checksums.open('a', encoding='ascii') as stream:
                stream.write(f'{hashlib.sha256(data).hexdigest()}  {relative}\n')
        return helper

    # Required NA backends must remain functional without running bundled SUSFS tools.
    def test_feature_combinations_use_only_required_loaders(self):
        """CPU controls its provider while SUSFS remains outside every automatic boot combination."""
        for cpu, view in [(0, 0), (0, 1), (1, 1)]:
            with self.subTest(cpu=cpu, view=view), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                helper = self.fixture(root)
                result = helper.boot(root, TEST_NEED_CPU=str(cpu), TEST_NEED_FILE_VIEW=str(view))
                self.assertEqual(result.returncode, 0, result.stderr)
                events = (root / 'events').read_text()
                self.assertEqual('na_file_view-' in events, bool(view), events)
                self.assertEqual('na_cpu_provider-' in events, bool(cpu), events)
                self.assertFalse((root / 'loaded').exists(), events)
                self.assertNotIn('probe', events)
                self.assertNotIn('insmod', events)
                self.assertNotIn('na_namespace_verifier-', events, 'file-view verifier must be reused')
                self.assertEqual('guard:' in events, bool(cpu), 'CPU off must not patch CPU policy')

    def test_missing_view_uses_only_the_namespace_fallback(self):
        """A property-only fallback must never pull in CPU or SUSFS."""
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            helper = self.fixture(root)
            helper.boot(root, TEST_NEED_CPU='0', TEST_NEED_FILE_VIEW='1', TEST_FILE_VIEW_FAIL='1')
            events = (root / 'events').read_text()
            self.assertIn('na_namespace_verifier-', events)
            self.assertNotIn('na_cpu_provider-', events)
            self.assertFalse((root / 'loaded').exists())

    def test_unavailable_or_malformed_config_cannot_authorize_loading(self):
        """Reject missing fields, duplicate keys, shell text and inconsistent dependencies before any loader."""
        invalid = ['', 'backend_plan=3\ncpu=1\nfile_view=1',
                   'backend_plan=3\ncpu=0\nfile_view=0\ncpu_directory=0\ncpu=1',
                   'backend_plan=3\ncpu=1\nfile_view=0\ncpu_directory=0',
                   'backend_plan=3\ncpu=$(touch nope)\nfile_view=1\ncpu_directory=0']
        for extra in [{'TEST_PLAN_EXIT': '1'}] + [{'TEST_PLAN_OVERRIDE': text} for text in invalid]:
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                helper = self.fixture(root)
                result = helper.boot(root, **extra)
                self.assertEqual(result.returncode, 0, result.stderr)
                events = (root / 'events').read_text()
                self.assertNotIn('ko:', events)
                self.assertNotIn('probe', events)
                self.assertFalse((root / 'loaded').exists())


if __name__ == '__main__':
    unittest.main()
