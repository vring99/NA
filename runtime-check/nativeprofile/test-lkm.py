"""Exercise Na's real boot/install scripts with mock kernel operations; never load a real KO."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
MODULE = Path(os.environ.get('NP_TEST_MODULE_SOURCE', ROOT / 'module'))
SH = 'C:/Program Files/Git/bin/bash.exe' if os.name == 'nt' else '/bin/sh'
KMIS = {
    '5.10.198-android12-9-test': 'android12-5.10',
    '5.10.209-android13-4-test': 'android13-5.10',
    '5.15.123-android13-8-test': 'android13-5.15',
    '5.15.170-android14-11-test': 'android14-5.15',
    '6.1.118-android14-11-test': 'android14-6.1',
    '6.6.118-android15-8-test': 'android15-6.6',
    '6.12.0-android16-1-test': 'android16-6.12',
    '6.18.0-android17-1-test': 'android17-6.18',
}
POLICY_EVENTS = ['guard:iiiiiiiiiiii',
                 'policy:--print-rules']


def shell_path(path):
    """Translate fixture paths for Git Bash without changing production path semantics."""
    text = Path(path).resolve().as_posix()
    return f'/{text[0].lower()}{text[2:]}' if os.name == 'nt' else text


def script(path, body):
    """Write an executable external-command fixture."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('#!/bin/sh\n' + body, encoding='utf-8', newline='\n')
    path.chmod(0o755)


class LkmTests(unittest.TestCase):
    """Catch incorrect gates, KMI selection, integrity handling and premature installation-time loading."""

    def fixture(self, root):
        """Keep production shell logic and the current model/CPU plan schema; substitute only Android identity, verifier and kernel tools."""
        self.assertTrue((MODULE / 'post-fs-data.sh').is_file(), 'Na has no boot entry for its bundled KO')
        for name in ['post-fs-data.sh', 'customize.sh', 'kernel-modules.sh', 'identity.sh', 'uninstall.sh']:
            text = (MODULE / name).read_text(encoding='utf-8')
            text = text.replace('/data/adb/ksud', shell_path(root / 'mockbin/ksud'))
            (root / name).write_text(text.replace('/data/nativeprofile-state', shell_path(root / 'state')),
                                     encoding='utf-8', newline='\n')
        (root / 'state/logs').mkdir(parents=True)
        (root / 'ko').mkdir()
        (root / 'module.prop').write_text('version=fixture\n')
        script(root / 'mockbin/uname', 'echo "${TEST_ARCH:-aarch64}"\n')
        script(root / 'mockbin/id', 'echo "${TEST_UID:-0}"\n')
        script(root / 'mockbin/ksud', 'exit "${TEST_POLICY:-0}"\n')
        script(root / 'mockbin/dd', 'exit 0\n')
        script(root / 'bin/na-policy-guard-arm64', '''
echo "guard:$3" >> "$TEST_ROOT/events"
exit "${TEST_GUARD:-${TEST_POLICY:-0}}"
''')
        script(root / 'bin/magiskpolicy-arm64', '''
echo "policy:$*" >> "$TEST_ROOT/events"
[ "${TEST_POLICY:-0}" = 0 ] || exit "$TEST_POLICY"
if [ "$1" = --print-rules ] && [ "${TEST_POLICY_NOOP:-0}" = 0 ]; then
 echo 'genfscon proc /iiiiiiiiiiii_ u:object_r:proc_meminfo:s0'
fi
''')
        script(root / 'mockbin/cat',
               'if [ "$1" = /proc/sys/kernel/osrelease ]; then echo "${TEST_KERNEL:-6.6.118-android15-8-test}"; else /bin/cat "$@"; fi\n')
        script(root / 'bin/nativeprofile-boot-arm64',
               '[ "$1" = --verify-program ] || exit 9\necho verify >> "$TEST_ROOT/events"\nexit "${TEST_VERIFY:-0}"\n')
        script(root / 'bin/nativeprofile-status-arm64', """
case "$1" in
 --boot-backends)
  [ "${TEST_PLAN_EXIT:-0}" = 0 ] || exit "$TEST_PLAN_EXIT"
  if [ "${TEST_PLAN_OVERRIDE+x}" = x ]; then printf '%s\n' "$TEST_PLAN_OVERRIDE"; else
   printf 'backend_plan=3\ncpu=%s\nfile_view=%s\ncpu_directory=%s\n' "${TEST_NEED_CPU:-1}" "${TEST_NEED_FILE_VIEW:-1}" "${TEST_NEED_CPU_DIRECTORY:-0}"
  fi
  ;;
 --install-init) echo install >> "$TEST_ROOT/events" ;;
 --install-control) exit "${TEST_CONTROL:-0}" ;;
 --install-names)
  [ "${TEST_NAMES_FAIL:-0}" = 0 ] || exit 1
  cat <<'NP_TEST_NAMES'
install_id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
module_file_view=bbbbbbbbbbbb
module_cpu_provider=ccccccccccccccc
module_namespace_verifier=ddddddddddddddddddddd
module_susfs=eeeeeeeeeeeeeee
device_file_view=ffffffffffff
device_namespace_verifier=ggggggggggggggggggggg
device_susfs=hhhhhhhhhhhh
cpu_control=0123456789abcdef0123456789abcdef
cpu_data_prefix=iiiiiiiiiiii
NP_TEST_NAMES
 ;;
 *) exit 9 ;;
esac
""")
        script(root / 'bin/nativeprofile-status-armv7', 'exit 0\n')
        script(root / 'bin/susfs_probe',
               'echo probe >> "$TEST_ROOT/events"\n[ ! -e "$TEST_ROOT/loaded" ] || exit "${TEST_AFTER:-0}"\nexit "${TEST_PROBE:-10}"\n')
        script(root / 'bin/susfs_insmod',
               'printf "%s\\n" "$*" > "$TEST_ROOT/loaded"\necho insmod >> "$TEST_ROOT/events"\nexit "${TEST_LOAD:-0}"\n')
        for kmi in KMIS.values():
            (root / f'ko/susfs_guard_lkm-{kmi}.ko').write_bytes(b'fixture-' + kmi.encode())
        items = sorted([*(root / 'ko').glob('*.ko'), root / 'bin/susfs_probe', root / 'bin/susfs_insmod'])
        (root / 'ko/SHA256SUMS').write_text(''.join(
            f'{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(root).as_posix()}\n' for path in items),
            encoding='ascii', newline='\n')

    def boot(self, root, **extra):
        """Run the actual Na post-fs-data entry with isolated logs and deterministic device observations."""
        return subprocess.run([SH, '-c', 'export PATH="$TEST_ROOT/mockbin:/usr/bin:/bin"; exec sh "$TEST_ROOT/post-fs-data.sh"'], capture_output=True, timeout=30,
                              env={**os.environ, 'KSU': 'true', 'TEST_ROOT': shell_path(root),
                                   'PATH': shell_path(root / 'mockbin') + ':/usr/bin:/bin', **extra})

    def install(self, root, **extra):
        """Run the real installer with module-manager permission helpers and an isolated module path."""
        harness = '''
export PATH="$TEST_ROOT/mockbin:/usr/bin:/bin"
getprop() { echo 35; }
set_perm_recursive() { :; }
set_perm() { printf '%s %s\\n' "$1" "$4" >> "$TEST_ROOT/perms"; }
ui_print() { :; }
abort() { exit 1; }
. "$MODPATH/customize.sh"
'''
        return subprocess.run([SH, '-c', harness], capture_output=True, timeout=30,
                              env={**os.environ, 'KSU': 'true', 'MODPATH': shell_path(root),
                                   'TEST_ROOT': shell_path(root), **extra})


    # Boot must never invoke cached SUSFS tools, including when its old probe reports absence or failure.
    def test_boot_uses_no_embedded_susfs_for_any_kernel(self):
        for kernel in [*KMIS, '6.20.0-unsupported']:
            for probe in ('0', '10', '17'):
                with self.subTest(kernel=kernel, probe=probe), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    self.fixture(root)
                    result = self.boot(root, TEST_KERNEL=kernel, TEST_PROBE=probe)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    events = (root / 'events').read_text()
                    self.assertNotIn('probe', events)
                    self.assertNotIn('insmod', events)
                    self.assertFalse((root / 'loaded').exists())
                    self.assertIn('susfs_integration=external_only', (root / 'state/logs/susfs-lkm.log').read_text())

    # A new package must install without the retired loader, probe or SUSFS KO files.
    def test_fresh_install_needs_no_susfs_payload(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            for path in [*(root / 'ko').glob('susfs_guard_lkm-*.ko'), root / 'bin/susfs_probe', root / 'bin/susfs_insmod']:
                path.unlink()
            result = self.install(root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn('susfs_probe', (root / 'perms').read_text())
            self.assertNotIn('susfs_insmod', (root / 'perms').read_text())
            self.assertFalse((root / 'loaded').exists())

    # Upgrade removes only known files under this module and preserves signed lists and unrelated artifacts.
    def test_upgrade_retires_cached_payload_and_preserves_other_backends(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            other = root / 'ko/unrelated.ko'
            other.write_bytes(b'preserve')
            keep = root / 'bin/unrelated'
            keep.write_bytes(b'preserve')
            for group in ('na_cpu_provider', 'na_file_view', 'na_namespace_verifier', 'na_cpu_directory_model'):
                (root / ('ko/' + group + '-android15-6.6.ko')).write_bytes(b'NA backend')
            checksums = (root / 'ko/SHA256SUMS').read_bytes()
            result = self.install(root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(list((root / 'ko').glob('susfs_guard_lkm-*.ko')))
            self.assertFalse((root / 'bin/susfs_probe').exists())
            self.assertFalse((root / 'bin/susfs_insmod').exists())
            self.assertEqual(other.read_bytes(), b'preserve')
            self.assertEqual(keep.read_bytes(), b'preserve')
            self.assertEqual((root / 'ko/SHA256SUMS').read_bytes(), checksums)
            self.assertEqual(len(list((root / 'ko').glob('na_*.ko'))), 4)

    # State outside this module is never uninstalled, unloaded or changed by migration.
    def test_existing_external_susfs_is_not_changed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            external = root / 'existing-external-susfs'
            external.write_bytes(b'external state')
            self.assertEqual(self.install(root).returncode, 0)
            self.assertEqual(self.boot(root, TEST_PROBE='0').returncode, 0)
            self.assertEqual(external.read_bytes(), b'external state')
            self.assertFalse((root / 'loaded').exists())

    # Invalid authenticated names cannot authorize any kernel operation.
    def test_invalid_installation_mapping_refuses_all_kernel_loading(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            result = self.boot(root, TEST_NAMES_FAIL='1')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((root / 'loaded').exists())
            self.assertEqual((root / 'events').read_text().splitlines(), ['verify'])

    # Disabled or unsupported environments retain their existing no-operation contract.
    def test_disabled_removed_and_other_environments_skip(self):
        for marker, extra in [('disable', {}), ('remove', {}), (None, {'KSU': 'false'}),
                              (None, {'KSU': ''}), (None, {'TEST_ARCH': 'armv7l'}), (None, {'TEST_UID': '2000'})]:
            with self.subTest(marker=marker, extra=extra), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.fixture(root)
                if marker:
                    (root / marker).touch()
                self.assertEqual(self.boot(root, **extra).returncode, 0)
                self.assertFalse((root / 'events').exists())

    # Failed program integrity remains a boot no-op rather than triggering any fallback loader.
    def test_integrity_failure_does_not_execute_a_backend(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            self.assertEqual(self.boot(root, TEST_VERIFY='1').returncode, 0)
            self.assertEqual((root / 'events').read_text().splitlines(), ['verify'])
            self.assertFalse((root / 'loaded').exists())


if __name__ == '__main__':
    unittest.main()
