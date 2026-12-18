"""Run the real CPU install/boot selector with only platform and kernel operations substituted."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('random_cpu_boot_base', ROOT / 'test-lkm.py')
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
NAME = '0123456789abcdef0123456789abcdef'


class RandomCpuLoaderTests(unittest.TestCase):
    """A random control must support verified loading, idempotence and refusal of stale providers."""

    def fixture(self, root):
        """Retain actual shell dispatch and SHA checks; map only device paths and the loader boundary."""
        helper = BASE.LkmTests()
        helper.fixture(root)
        BASE.script(root / 'mockbin/ksud', 'echo "policy:$*" >> "$TEST_ROOT/events"\nexit "${TEST_POLICY:-0}"\n')
        boot = root / 'post-fs-data.sh'
        text = boot.read_text().replace('/sys/module/$NP_MODULE_CPU', BASE.shell_path(root / 'kernel-module'))
        text = text.replace('/proc/$NP_CONTROL_NAME', BASE.shell_path(root / 'proc') + '/$NP_CONTROL_NAME')
        boot.write_text(text, encoding='utf-8', newline='\n')
        rows = []
        for _, kmi in CASES:
            name = 'ko/na_cpu_provider-' + kmi + '.ko'
            data = ('fixture-' + kmi).encode()
            (root / name).write_bytes(data)
            rows.append(hashlib.sha256(data).hexdigest() + '  ' + name + '\n')
        with (root / 'ko/SHA256SUMS').open('a', newline='\n') as listing:
            listing.write(''.join(rows))
        (root / 'proc').mkdir()
        BASE.script(root / 'bin/na_insmod-arm64', '''echo "cpu-load:$*" >> "$TEST_ROOT/events"
[ "${TEST_CPU_LOAD:-0}" = 0 ] || exit "$TEST_CPU_LOAD"
if [ "${TEST_CPU_READY:-1}" = 1 ]; then
 mkdir -p "$TEST_ROOT/kernel-module/parameters"
 echo 0123456789abcdef0123456789abcdef > "$TEST_ROOT/kernel-module/parameters/control_name"
 touch "$TEST_ROOT/proc/0123456789abcdef0123456789abcdef"
fi
''')
        return helper

    def calls(self, root):
        """Observe only native-loader invocations emitted at the substituted kernel boundary."""
        events = root / 'events'
        return [line for line in events.read_text().splitlines() if line.startswith('cpu-load:')] if events.exists() else []

    def test_seven_install_and_boot_candidates(self):
        """Installation retains the current family and boot first tries the reported generation."""
        for kernel, kmi in CASES:
            with self.subTest(kmi=kmi), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                helper = self.fixture(root)
                checksums = (root / 'ko/SHA256SUMS').read_bytes()
                installed = helper.install(root, TEST_KERNEL=kernel)
                self.assertEqual(installed.returncode, 0, installed.stderr)
                kept = ['na_cpu_provider-' + kmi + '.ko']
                if kmi.startswith('android16-6.12'):
                    kept = ['na_cpu_provider-android16-6.12.ko', 'na_cpu_provider-android16-6.12-6.ko']
                self.assertEqual(sorted(p.name for p in (root / 'ko').glob('na_cpu_provider-*.ko')), sorted(kept))
                self.assertEqual((root / 'ko/SHA256SUMS').read_bytes(), checksums)
                result = helper.boot(root, TEST_KERNEL=kernel, TEST_PROBE='0')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.calls(root), ['cpu-load:--module-name ccccccccccccccc --params control_name=' + NAME + ' data_prefix=iiiiiiiiiiii_ ' + BASE.shell_path(root / 'ko' / ('na_cpu_provider-' + kmi + '.ko'))])
                self.assertIn('guard:iiiiiiiiiiii', (root / 'events').read_text())
                branch = 'android16-6.12' if kmi == 'android16-6.12-6' else kmi
                self.assertIn('cpu_provider_loaded=' + branch, (root / 'state/logs/susfs-lkm.log').read_text())

    def test_ready_random_provider_is_not_loaded_twice(self):
        """Re-running boot with a live random control must not call insmod again."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            helper = self.fixture(root)
            for _ in range(2):
                result = helper.boot(root, TEST_KERNEL=CASES[0][0], TEST_PROBE='0')
                self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(self.calls(root)), 1)
            self.assertIn('cpu_provider_present', (root / 'state/logs/susfs-lkm.log').read_text())

    def test_existing_stale_or_malformed_provider_is_refused(self):
        """Old, missing, traversal, truncated and non-hex discovery data never trigger another insmod."""
        for value in [None, '', NAME[:-1], NAME + '0', '../' + NAME, NAME.upper(), NAME + '\nextra', '1123456789abcdef0123456789abcdef', NAME]:
            with self.subTest(value=value), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                helper = self.fixture(root)
                (root / 'kernel-module/parameters').mkdir(parents=True)
                if value is not None:
                    (root / 'kernel-module/parameters/control_name').write_text(value + '\n', newline='\n')
                result = helper.boot(root, TEST_KERNEL=CASES[0][0], TEST_PROBE='0')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.calls(root), [])
                self.assertIn('cpu_provider_not_ready', (root / 'state/logs/susfs-lkm.log').read_text())

    def test_successful_insmod_without_control_is_not_ready(self):
        """A zero loader status alone cannot be reported as a usable provider."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            helper = self.fixture(root)
            result = helper.boot(root, TEST_KERNEL=CASES[0][0], TEST_PROBE='0', TEST_CPU_READY='0')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('cpu_provider_not_ready', (root / 'state/logs/susfs-lkm.log').read_text())
            self.assertIn('probe', (root / 'events').read_text().splitlines())

    def test_invalid_artifacts_do_not_reach_loader(self):
        """Missing, corrupt, unsigned and duplicate records remain rejected before loading."""
        for fault in ['missing', 'corrupt', 'unsigned', 'duplicate']:
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                helper = self.fixture(root)
                artifact = root / 'ko/na_cpu_provider-android12-5.10.ko'
                sums = root / 'ko/SHA256SUMS'
                if fault == 'missing': artifact.unlink()
                elif fault == 'corrupt': artifact.write_bytes(b'corrupt')
                elif fault == 'unsigned': sums.write_text('')
                else:
                    record = next(line for line in sums.read_text().splitlines() if line.split()[1] == artifact.relative_to(root).as_posix())
                    sums.write_text(sums.read_text() + record + '\n')
                helper.boot(root, TEST_KERNEL=CASES[0][0], TEST_PROBE='0')
                self.assertEqual(self.calls(root), [])

    def test_gates_and_loader_failure_preserve_boot(self):
        """Preserve gates and the existing custom-kernel family selection when the loader fails."""
        for extra in [{'TEST_VERIFY':'3'}, {'TEST_UID':'2000'}, {'TEST_ARCH':'armv7l'},
                      {'TEST_KERNEL':'6.6.89-vendor'}, {'KSU':'false'}, {'TEST_CPU_LOAD':'7'}]:
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                helper = self.fixture(root)
                result = helper.boot(root, TEST_PROBE='0', **extra)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(len(self.calls(root)), 1 if 'TEST_CPU_LOAD' in extra or extra.get('TEST_KERNEL') == '6.6.89-vendor' else 0)
        for flag in ['disable', 'remove']:
            with self.subTest(flag=flag), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                helper = self.fixture(root)
                (root / flag).touch()
                helper.boot(root, TEST_PROBE='0')
                self.assertEqual(self.calls(root), [])

    def test_policy_failure_stops_cpu_loading(self):
        """A prefix that cannot receive its intended label must never publish unreadable CPU data."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            helper = self.fixture(root)
            helper.boot(root, TEST_PROBE='0', TEST_POLICY='1')
            self.assertEqual(self.calls(root), [])
            self.assertIn('cpu_provider_policy_failed', (root / 'state/logs/susfs-lkm.log').read_text())

    def test_network_guard_failure_stops_cpu_loading(self):
        """Unavailable live restriction evidence must stop CPU loading, without an unsafe fallback."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            helper = self.fixture(root)
            helper.boot(root, TEST_PROBE='0', TEST_GUARD='1')
            self.assertEqual(self.calls(root), [])
            self.assertNotIn('policy:--live', (root / 'events').read_text())

    def test_missing_network_guard_stops_cpu_loading(self):
        """A missing signed preservation helper must never fall back to a bare policy reload."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            helper = self.fixture(root)
            (root / 'bin/na-policy-guard-arm64').unlink()
            helper.boot(root, TEST_PROBE='0')
            self.assertEqual(self.calls(root), [])
            self.assertNotIn('policy:--live', (root / 'events').read_text())

    def test_bundled_policy_handles_ksud_parser_failure(self):
        """Use the signed policy tool when the installed ksud cannot parse genfs paths and contexts."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            helper = self.fixture(root)
            BASE.script(root / 'mockbin/ksud', 'exit 1\n')
            helper.boot(root, TEST_KERNEL=CASES[0][0], TEST_PROBE='0')
            self.assertEqual(len(self.calls(root)), 1)
            self.assertNotIn('policy:sepolicy', (root / 'events').read_text())

    def test_noop_policy_success_stops_cpu_loading(self):
        """A successful exit without the intended live rule must not enable CPU publication."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            helper = self.fixture(root)
            helper.boot(root, TEST_PROBE='0', TEST_POLICY_NOOP='1')
            self.assertEqual(self.calls(root), [])
            self.assertNotIn('policy:sepolicy', (root / 'events').read_text())

    def policy_export_fixture(self, root):
        """Model kernel export failure independently of policy-tool success at the real boot boundary."""
        helper = self.fixture(root)
        BASE.script(root / 'mockbin/dd', '''
echo export-read >> "$TEST_ROOT/events"
[ "${TEST_EXPORT_BROKEN:-0}" = 0 ] || [ -f "$TEST_ROOT/export-recovered" ]
''')
        BASE.script(root / 'mockbin/ksud', '''
echo "policy-repair:$*" >> "$TEST_ROOT/events"
[ "${TEST_REPAIR_EXIT:-0}" = 0 ] || exit "$TEST_REPAIR_EXIT"
[ "${TEST_REPAIR_NOOP:-0}" = 0 ] || exit 0
touch "$TEST_ROOT/export-recovered"
''')
        return helper

    def test_policy_export_recovery_precedes_label_and_cpu_load(self):
        """A failed export needs one scoped republish and a successful re-read before any policy-tool call."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            helper = self.policy_export_fixture(root)
            helper.boot(root, TEST_PROBE='0', TEST_EXPORT_BROKEN='1')
            events = (root / 'events').read_text().splitlines()
            first = events.index('export-read')
            self.assertEqual(events[first:first + 4], [
                'export-read', 'policy-repair:sepolicy patch allow nativeprofile_mount proc file write',
                'export-read', 'guard:iiiiiiiiiiii'])
            self.assertEqual(len(self.calls(root)), 1)

    def test_readable_policy_does_not_republish(self):
        """Healthy kernels retain their policy without invoking the recovery operation."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            helper = self.policy_export_fixture(root)
            helper.boot(root, TEST_PROBE='0')
            events = (root / 'events').read_text().splitlines()
            self.assertIn('export-read', events)
            self.assertFalse(any(x.startswith('policy-repair:') for x in events))
            self.assertEqual(len(self.calls(root)), 1)

    def test_failed_or_noop_republish_stops_cpu_but_keeps_susfs_probe(self):
        """A command failure or lying success never permits label setup while live export remains broken."""
        for extra in [{'TEST_REPAIR_EXIT': '7'}, {'TEST_REPAIR_NOOP': '1'}]:
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                helper = self.policy_export_fixture(root)
                helper.boot(root, TEST_PROBE='0', TEST_EXPORT_BROKEN='1', **extra)
                events = (root / 'events').read_text().splitlines()
                self.assertEqual(self.calls(root), [])
                self.assertFalse(any(x.startswith('policy:--live') for x in events))
                self.assertEqual(sum(x.startswith('policy-repair:') for x in events), 1)
                self.assertIn('probe', events)

    def test_unavailable_republisher_stops_cpu_loading(self):
        """Missing and symlinked recovery binaries cannot run when policy export is broken."""
        for fault in ['missing', 'symlink']:
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                helper = self.policy_export_fixture(root)
                republisher = root / 'mockbin/ksud'
                republisher.unlink()
                if fault == 'symlink':
                    try:
                        republisher.symlink_to('uname')
                    except OSError:
                        continue  # Windows hosts may lack symlink creation privileges.
                helper.boot(root, TEST_PROBE='0', TEST_EXPORT_BROKEN='1')
                self.assertEqual(self.calls(root), [])
                self.assertNotIn('policy:--live', (root / 'events').read_text())

    def test_large_live_policy_streams_without_external_printf_argument_limit(self):
        """Android's printf is external: a multi-megabyte policy must never become one exec argument."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            helper = self.fixture(root)
            boot = root / 'post-fs-data.sh'
            external_printf = BASE.shell_path(root / 'mockbin/printf')
            boot.write_text(boot.read_text().replace("printf ", external_printf + " "), newline='\n')
            BASE.script(root / 'mockbin/printf', '''
# Git Bash has a different exec limit; model Android's single-argument limit at the external boundary.
if [ "${#2}" -gt 131072 ]; then echo 'printf: Argument list too long' >&2; exit 7; fi
/usr/bin/printf "$@"
''')
            (root / 'large-policy').write_text('allow source target file read\n' * 50000 +
                'genfscon proc /iiiiiiiiiiii_ u:object_r:proc_meminfo:s0\n', newline='\n')
            BASE.script(root / 'bin/magiskpolicy-arm64', '''
echo "policy:$*" >> "$TEST_ROOT/events"
if [ "$1" = --print-rules ]; then /bin/cat "$TEST_ROOT/large-policy"; fi
''')
            helper.boot(root, TEST_PROBE='0')
            self.assertEqual(len(self.calls(root)), 1, (root / 'state/logs/susfs-lkm.log').read_text())

    def test_partial_rule_output_with_failed_reader_is_rejected(self):
        """A matching line emitted before an export error is not a complete live-policy receipt."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            helper = self.fixture(root)
            BASE.script(root / 'bin/magiskpolicy-arm64', '''
if [ "$1" = --print-rules ]; then
 echo 'genfscon proc /iiiiiiiiiiii_ u:object_r:proc_meminfo:s0'
 exit 7
fi
exit 0
''')
            helper.boot(root, TEST_PROBE='0')
            self.assertEqual(self.calls(root), [])


if __name__ == '__main__':
    unittest.main()
