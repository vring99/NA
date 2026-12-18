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

    def test_install_keeps_only_current_kmi_and_boot_still_loads_it(self):
        """Prune seven unused KOs while preserving the signed list and the selected KO's boot path."""
        for kernel, kmi in KMIS.items():
            with self.subTest(kmi=kmi), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.fixture(root)
                checksums = (root / 'ko/SHA256SUMS').read_bytes()
                result = self.install(root, TEST_KERNEL=kernel)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual([p.name for p in (root / 'ko').glob('*.ko')],
                                 [f'susfs_guard_lkm-{kmi}.ko'])
                self.assertEqual((root / 'ko/SHA256SUMS').read_bytes(), checksums)
                self.assertFalse((root / 'loaded').exists(), 'installation must not load a KO')
                result = self.boot(root, TEST_KERNEL=kernel)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f'susfs_guard_lkm-{kmi}.ko control_name=hhhhhhhhhhhh', (root / 'loaded').read_text())

    def test_install_keeps_unclassified_kos_and_other_files(self):
        """Unsupported or unclassified environments retain assets rather than deleting every candidate."""
        for extra in [{'TEST_KERNEL': '6.19.118-vendor'}, {'TEST_ARCH': 'armv7l'}]:
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.fixture(root)
                other = root / 'ko/keep.txt'
                other.write_bytes(b'preserve')
                before = {p.name: p.read_bytes() for p in (root / 'ko').glob('*.ko')}
                result = self.install(root, **extra)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual({p.name: p.read_bytes() for p in (root / 'ko').glob('*.ko')}, before)
                self.assertEqual(other.read_bytes(), b'preserve')
                self.assertTrue((root / 'bin/susfs_probe').is_file())
                self.assertTrue((root / 'bin/susfs_insmod').is_file())

    def test_invalid_installation_mapping_refuses_all_kernel_loading(self):
        """A failed authenticated mapping never falls back to fixed public module names."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            result = self.boot(root, TEST_NAMES_FAIL='1')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((root / 'loaded').exists())
            self.assertEqual((root / 'events').read_text().splitlines(), ['verify'])

    # Require label setup and readback before the selected KO load and its post-load probe.
    def test_absent_loads_correct_ko_for_all_eight_kmis(self):
        for kernel, kmi in KMIS.items():
            with self.subTest(kmi=kmi), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.fixture(root)
                result = self.boot(root, TEST_KERNEL=kernel)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual((root / 'loaded').read_text().strip(),
                                 f'--module-name eeeeeeeeeeeeeee {shell_path(root)}/ko/susfs_guard_lkm-{kmi}.ko control_name=hhhhhhhhhhhh')
                self.assertEqual((root / 'events').read_text().splitlines(),
                                 ['verify', *POLICY_EVENTS, 'probe', 'insmod', 'probe'])

    def test_612_requires_both_manager_probe_and_live_control(self):
        """Never call 6.12 ready when either the manager query or scoped CPU channel fails."""
        for probe, control, expected in [('0','0','loaded'),('10','0','post_load_probe_failed'),('0','1','scoped_control_unavailable')]:
            with self.subTest(probe=probe,control=control), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.fixture(root)
                result = self.boot(root, TEST_KERNEL='6.12.38-android16-5-test',
                                   TEST_AFTER=probe, TEST_CONTROL=control)
                self.assertEqual(result.returncode, 0)
                log = (root / 'state/logs/susfs-lkm.log').read_text()
                self.assertIn('\n'+expected+'\n', log)
                self.assertEqual('\nloaded\n' in log, probe=='0' and control=='0')

    # Existing SUSFS skips its loader while retaining the CPU installation label setup.
    def test_existing_skips_even_with_unsupported_kernel_or_missing_ko(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            for path in (root / 'ko').glob('*.ko'):
                path.unlink()
            self.assertEqual(self.boot(root, TEST_PROBE='0', TEST_KERNEL='unknown').returncode, 0)
            self.assertFalse((root / 'loaded').exists())
            self.assertEqual((root / 'events').read_text().splitlines(), ['verify', *POLICY_EVENTS, 'probe'])

    def test_disabled_removed_and_other_environments_skip(self):
        """Disabled Na and non-KSU/ARM64/root environments must never execute the loader."""
        for marker, extra in [('disable', {}), ('remove', {}), (None, {'KSU': 'false'}),
                               (None, {'KSU': ''}), (None, {'TEST_ARCH': 'armv7l'}), (None, {'TEST_UID': '2000'})]:
            with self.subTest(marker=marker, extra=extra), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.fixture(root)
                if marker:
                    (root / marker).touch()
                self.assertEqual(self.boot(root, **extra).returncode, 0)
                self.assertFalse((root / 'events').exists())

    def test_unknown_unsupported_integrity_and_loader_failures_do_not_block_boot(self):
        """Refuse unsafe loads and keep a diagnostic without propagating failure into the boot chain."""
        for extra, loaded, text in [({'TEST_PROBE': '12'}, False, 'probe_inconclusive'),
                                   ({'TEST_KERNEL': '6.19.118-vendor'}, False, 'unsupported_kmi'),
                                   ({'TEST_LOAD': '7'}, True, 'load_failed'),
                                   ({'TEST_AFTER': '10'}, True, 'post_load_probe_failed'),
                                   ({'TEST_VERIFY': '3'}, False, 'integrity_failed')]:
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.fixture(root)
                self.assertEqual(self.boot(root, **extra).returncode, 0)
                self.assertEqual((root / 'loaded').exists(), loaded)
                self.assertIn(text, (root / 'state/logs/susfs-lkm.log').read_text())

    def test_tampered_or_missing_binaries_are_not_executed(self):
        """Verify the probe before execution and the selected loader/KO before loading."""
        for name in ['bin/susfs_probe', 'bin/susfs_insmod', 'ko/susfs_guard_lkm-android15-6.6.ko']:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.fixture(root)
                (root / name).write_bytes(b'tampered')
                self.assertEqual(self.boot(root).returncode, 0)
                self.assertFalse((root / 'loaded').exists())
                self.assertIn('integrity_failed', (root / 'state/logs/susfs-lkm.log').read_text())

    def test_skip_is_reprobed_each_boot_and_no_module_prop_is_needed(self):
        """A prior skip or the main installer removing metadata must not disable future boot loading."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            (root / 'module.prop').unlink()
            self.boot(root, TEST_PROBE='0')
            self.assertFalse((root / 'loaded').exists())
            self.boot(root)
            self.assertTrue((root / 'loaded').exists())
            self.assertFalse((root / 'disable').exists())

    def test_install_sets_permissions_without_loading(self):
        """Na installation must prepare executables only; first kernel loading belongs to boot."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            result = self.install(root)
            self.assertEqual(result.returncode, 0, result.stderr)
            permissions = (root / 'perms').read_text().splitlines()
            for name in ['post-fs-data.sh', 'bin/susfs_probe', 'bin/susfs_insmod']:
                self.assertIn(f'{shell_path(root)}/{name} 0755', permissions)
            self.assertEqual((root / 'events').read_text().splitlines(), ['install'])
            self.assertFalse((root / 'loaded').exists())

    def test_upgrade_cleans_retired_backend_directories_only(self):
        """An in-place extraction removes old backend payloads after setup while keeping state and new tools."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            for name in ['cpu-provider', 'file-view', 'namespace-verifier', 'susfs-lkm']:
                retired = root / name / 'source'
                retired.mkdir(parents=True, exist_ok=True)
                (retired / 'old.bin').write_bytes(b'old payload')
            config = root / 'state/config.enc'
            config.write_bytes(b'preserved encrypted configuration')
            self.assertEqual(self.install(root).returncode, 0)
            self.assertTrue(all(not (root / name).exists() for name in ['cpu-provider', 'file-view', 'namespace-verifier', 'susfs-lkm']))
            self.assertEqual(config.read_bytes(), b'preserved encrypted configuration')
            self.assertTrue((root / 'bin/susfs_probe').is_file())
            self.assertTrue((root / 'ko/susfs_guard_lkm-android15-6.6.ko').is_file())


    # Keep both 6.12 generations during install, select the reported generation, and reject a changed preferred image.
    def test_generation_specific_susfs_is_retained_and_verified(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            name = 'ko/susfs_guard_lkm-android16-6.12-6.ko'
            payload = b'generation-six-fixture'
            (root / name).write_bytes(payload)
            with (root / 'ko/SHA256SUMS').open('a', encoding='ascii', newline='\n') as record:
                record.write(hashlib.sha256(payload).hexdigest() + '  ' + name + '\n')
            env = {'TEST_KERNEL': '6.12.58-android16-6-test'}
            self.assertEqual(self.install(root, **env).returncode, 0)
            retained = {p.name for p in (root / 'ko').glob('*.ko')}
            self.assertEqual(retained, {'susfs_guard_lkm-android16-6.12.ko', 'susfs_guard_lkm-android16-6.12-6.ko'})
            self.assertEqual(self.boot(root, **env).returncode, 0)
            self.assertIn(name, (root / 'loaded').read_text())
            (root / 'loaded').unlink()
            (root / name).write_bytes(b'tampered')
            self.assertEqual(self.boot(root, **env).returncode, 0)
            self.assertFalse((root / 'loaded').exists())
            self.assertIn('integrity_failed', (root / 'state/logs/susfs-lkm.log').read_text())


if __name__ == '__main__':
    unittest.main()
