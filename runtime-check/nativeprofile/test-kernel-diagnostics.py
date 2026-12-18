"""Exercise production failure dispatch and the actual collector against bounded platform fixtures."""
from pathlib import Path
import gzip
import importlib.util
import os
import re
import subprocess
import tarfile
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('diag_family', ROOT / 'test-kernel-family-fallback.py')
FAMILY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FAMILY)
BASE = FAMILY.BASE


# Exercise the same boot failure callbacks while substituting only kernel/platform commands.
class DiagnosticDispatchTests(unittest.TestCase):
    # Prepare ready backends so an unrelated absent fixture cannot manufacture a failure.
    def fixture(self, root, backend):
        helper = FAMILY.KernelFamilyFallbackTests().fixture(root, backend)
        BASE.script(root / 'mockbin/cat', '''
case "$1" in
 /proc/sys/kernel/osrelease) echo "${TEST_KERNEL}" ;;
 /proc/sys/kernel/random/boot_id) echo 00000000-1111-2222-3333-444444444444 ;;
 *) /bin/cat "$@" ;;
esac
''')
        for prefix in FAMILY.BACKENDS.values():
            (root / 'loaded' / prefix / 'parameters').mkdir(parents=True, exist_ok=True)
        (root / 'loaded/na_cpu_provider/parameters/control_name').write_text('0123456789abcdef0123456789abcdef\n')
        (root / 'proc').mkdir(exist_ok=True)
        (root / 'proc/0123456789abcdef0123456789abcdef').touch()
        (root / 'registration').touch()
        BASE.script(root / 'kernel-diagnostics.sh', 'printf "collector:%s\\n" "$*" >> "$TEST_ROOT/diagnostic-calls"\n')
        return helper

    # Wait only for the background observation, never for an actual module load.
    def wait_collection(self, root):
        for attempt in range(40):
            path = root / 'diagnostic-calls'
            if path.exists():
                return path.read_text().splitlines()
            time.sleep(.05)
        return []

    # A working boot must not collect hardware inventories or create failure reports.
    def test_ready_boot_does_not_schedule(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            helper = self.fixture(root, 'cpu-provider')
            result = helper.boot(root, TEST_KERNEL=FAMILY.KERNEL, TEST_PROBE='0')
            self.assertEqual(result.returncode, 0)
            self.assertFalse((root / 'diagnostic-calls').exists())
            self.assertEqual((root / 'state/logs/kernel-load-failures.log').read_text(), '')

    # Final failure of each in-tree backend must queue exactly one read-only capture after boot dispatch.
    def test_final_backend_failures_schedule(self):
        for backend, prefix in FAMILY.BACKENDS.items():
            with self.subTest(backend=backend), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                helper = self.fixture(root, backend)
                if backend == 'cpu-provider':
                    (root / 'loaded' / prefix / 'parameters/control_name').unlink()
                (root / 'loaded' / prefix / 'parameters').rmdir()
                (root / 'loaded' / prefix).rmdir()
                if backend == 'namespace-verifier':
                    (root / 'registration').unlink()
                result = helper.boot(root, TEST_KERNEL=FAMILY.KERNEL, TEST_PROBE='0', TEST_BACKEND=prefix,
                                     TEST_BASE_EXIT='8', TEST_SIX_EXIT='8')
                self.assertEqual(result.returncode, 0)
                self.assertEqual(self.wait_collection(root), ['collector:--on-boot'])
                journal = (root / 'state/logs/kernel-load-failures.log').read_text()
                self.assertIn('backend=' + backend, journal)
                self.assertIn('reason=load_exit=8', journal)

    # A rejected first ABI followed by success must not be diagnosed as an overall load failure.
    def test_compatible_fallback_does_not_schedule(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            helper = self.fixture(root, 'file-view')
            (root / 'loaded/na_file_view/parameters').rmdir()
            (root / 'loaded/na_file_view').rmdir()
            helper.boot(root, TEST_KERNEL=FAMILY.KERNEL, TEST_PROBE='0', TEST_BACKEND='na_file_view',
                        TEST_BASE_EXIT='8', TEST_SIX_EXIT='0')
            self.assertFalse((root / 'diagnostic-calls').exists())
            self.assertEqual((root / 'state/logs/kernel-load-failures.log').read_text(), '')

    # A loaded but unready provider and an external SUSFS loader error must both be captured.
    def test_readiness_and_susfs_failure(self):
        for mode in ('control', 'susfs'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                helper = self.fixture(root, 'cpu-provider')
                if mode == 'control':
                    (root / 'proc/0123456789abcdef0123456789abcdef').unlink()
                else:
                    BASE.script(root / 'bin/susfs_insmod', 'exit 8\n')
                    records = []
                    import hashlib
                    for path in sorted((root / 'susfs-lkm').rglob('*')):
                        if path.is_file() and path.name != 'SHA256SUMS':
                            records.append(hashlib.sha256(path.read_bytes()).hexdigest() + '  ' + path.relative_to(root).as_posix() + '\n')
                    (root / 'ko/SHA256SUMS').write_text(''.join(records))
                helper.boot(root, TEST_KERNEL=FAMILY.KERNEL, TEST_PROBE='0' if mode == 'control' else '10',
                            TEST_AFTER='0' if mode == 'control' else '10')
                self.assertEqual(self.wait_collection(root), ['collector:--on-boot'])
                journal = (root / 'state/logs/kernel-load-failures.log').read_text()
                self.assertIn('control_not_ready' if mode == 'control' else 'backend=susfs', journal)


# Execute the actual read-only collector with public kernel inputs and private-state sentinels.
class CollectorTests(unittest.TestCase):
    # Remap filesystem observations into one temporary fixture; no kernel/module operation is simulated as success.
    def fixture(self, root, budget=None):
        shell_root = BASE.shell_path(root)
        source = (ROOT / 'probe/collect-kernel-abi.sh').read_text(encoding='utf-8')
        source = source.replace('/data/nativeprofile-state', shell_root + '/state')
        source = source.replace('/sdcard/Download', shell_root + '/exports')
        source = source.replace('/proc/', shell_root + '/proc/')
        source = re.sub(r'(?<![A-Za-z0-9_/])/sys/', shell_root + '/sys/', source)
        source = re.sub(r"^NP_SYSTEM_DIRS=.*$", "NP_SYSTEM_DIRS='" + shell_root + "/system-modules'", source, flags=re.M)
        if budget is not None:
            source = source.replace('NP_BYTE_BUDGET=536870912', 'NP_BYTE_BUDGET=' + str(budget))
        (root / 'kernel-diagnostics.sh').write_text(source, encoding='utf-8', newline='\n')
        for name in ('state/logs', 'exports', 'proc/sys/kernel/random', 'sys/module', 'sys/kernel/btf', 'system-modules', 'ko'):
            (root / name).mkdir(parents=True, exist_ok=True)
        (root / 'proc/sys/kernel/random/boot_id').write_text('00000000-1111-2222-3333-444444444444\n')
        (root / 'proc/config.gz').write_bytes(gzip.compress(b'CONFIG_MODVERSIONS=y\nCONFIG_CFI_CLANG=y\n'))
        (root / 'proc/kallsyms').write_text('0000000000000000 T kernel_symbol\n')
        (root / 'sys/kernel/btf/vmlinux').write_bytes(b'btf-fixture')
        (root / 'ko/na_cpu_provider-android15-6.6.ko').write_bytes(b'na-candidate-fixture')
        (root / 'state/config.key').write_text('PRIVATE-KEY-MUST-NOT-BE-COPIED')
        (root / 'state/config.enc').write_text('PRIVATE-CONFIG-MUST-NOT-BE-COPIED')
        for index in range(24):
            name = 'driver_%02d' % index
            directory = root / 'sys/module' / name
            directory.mkdir()
            (directory / 'initstate').write_text('live\n')
            (directory / 'srcversion').write_text('%024x\n' % index)
            (root / 'system-modules' / (name + '.ko')).write_bytes(b'module-fixture-' + name.encode())
        BASE.script(root / 'mockbin/id', 'echo 0\n')
        BASE.script(root / 'mockbin/getprop', 'echo fixture\n')
        BASE.script(root / 'mockbin/getenforce', 'echo Enforcing\n')
        BASE.script(root / 'mockbin/dmesg', 'echo "module_layout disagrees about version"\n')
        BASE.script(root / 'mockbin/df', 'printf "Filesystem 1024-blocks Used Available Capacity Mounted\\nfixture 100000000 0 100000000 0%% /\\n"\n')

    # Run the production automatic mode with bounded fixture I/O and no public export.
    def collect(self, root):
        return subprocess.run([BASE.SH, '-c', 'export PATH="$TEST_ROOT/mockbin:/usr/bin:/bin"; exec sh "$TEST_ROOT/kernel-diagnostics.sh" --on-boot'],
                              env={**os.environ, 'TEST_ROOT': BASE.shell_path(root)}, capture_output=True, timeout=120)

    # Read only regular archive entries after successful publication.
    def members(self, root):
        with tarfile.open(root / 'state/logs/kernel-load-failure.tar.gz', 'r:gz') as archive:
            return {entry.name.removeprefix('./'): archive.extractfile(entry).read() for entry in archive if entry.isfile()}

    # Capture more than the old 12 modules, include non-6.12 candidates, and keep sensitive configuration out.
    def test_full_collection_and_once_per_boot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture(root)
            result = self.collect(root)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            entries = self.members(root)
            self.assertEqual(sum(name.startswith('samples/') and name.endswith('.ko') for name in entries), 24)
            self.assertIn('candidates/na_cpu_provider-android15-6.6.ko', entries)
            self.assertIn('kernel/vmlinux.btf', entries)
            self.assertIn('kernel/kallsyms', entries)
            self.assertIn('kernel.config.gz', entries)
            self.assertFalse(any(b'PRIVATE-' in value for value in entries.values()))
            self.assertEqual(list((root / 'exports').iterdir()), [])
            original = (root / 'state/logs/kernel-load-failure.tar.gz').read_bytes()
            self.assertEqual(self.collect(root).returncode, 0)
            self.assertEqual(original, (root / 'state/logs/kernel-load-failure.tar.gz').read_bytes())
            (root / 'proc/sys/kernel/random/boot_id').write_text('aaaaaaaa-1111-2222-3333-444444444444\n')
            self.assertEqual(self.collect(root).returncode, 0)
            self.assertEqual(original, (root / 'state/logs/kernel-load-failure.previous.tar.gz').read_bytes())

    # Budget exhaustion must leave a complete manifest with explicit omission records, never a false full-coverage claim.
    def test_omissions_are_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture(root, budget=20)
            result = self.collect(root)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            entries = self.members(root)
            self.assertIn(b'size_budget', entries['omissions.tsv'])
            self.assertIn('SHA256SUMS', entries)

    # An actual low-space volume must retain the report while omitting large inputs, even after the KiB fix.
    def test_free_space_reserve(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture(root)
            BASE.script(root / 'mockbin/df', 'printf "Filesystem 1024-blocks Used Available Capacity Mounted\\nfixture 100000000 99999900 100 99%% /\\n"\n')
            result = self.collect(root)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            entries = self.members(root)
            self.assertIn(b'free_space_reserve', entries['omissions.tsv'])
            self.assertFalse(any(name.startswith('candidates/') for name in entries))
            self.assertIn('SHA256SUMS', entries)

    # Resolve installed sysfs names and report an unreadable mapping as unknown rather than absent.
    def test_installation_names_and_unreadable_mapping(self):
        for valid in [True, False]:
            with self.subTest(valid=valid), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.fixture(root)
                (root / 'identity.sh').write_bytes((ROOT / 'module/identity.sh').read_bytes())
                BASE.script(root / 'mockbin/uname', 'echo aarch64\n')
                names = '''install_id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
module_file_view=bbbbbbbbbbbb
module_cpu_provider=ccccccccccccccc
module_namespace_verifier=ddddddddddddddddddddd
module_susfs=eeeeeeeeeeeeeee
device_file_view=ffffffffffff
device_namespace_verifier=ggggggggggggggggggggg
device_susfs=hhhhhhhhhhhh
cpu_control=0123456789abcdef0123456789abcdef
cpu_data_prefix=iiiiiiiiiiii
'''
                BASE.script(root / 'bin/nativeprofile-status-arm64', "cat <<'NAMES'\n" + names + 'NAMES\n' if valid else 'exit 1\n')
                (root / 'sys/module/bbbbbbbbbbbb').mkdir()
                (root / 'sys/module/bbbbbbbbbbbb/version').write_bytes(b'0.1.3\n')
                BASE.script(root / 'mockbin/dmesg', 'echo "bbbbbbbbbbbb: installation_failure"\n')
                result = self.collect(root)
                self.assertEqual(result.returncode, 0, result.stderr)
                entries = self.members(root)
                if valid:
                    self.assertIn(b'bbbbbbbbbbbb=loaded', entries['report.txt'])
                    self.assertEqual(entries['backends/bbbbbbbbbbbb.version'], b'0.1.3\n')
                    self.assertIn(b'installation_failure', entries['kernel-before.txt'])
                else:
                    self.assertIn(b'backend_state=unavailable_mapping_invalid', entries['report.txt'])
                    self.assertNotIn(b'na_file_view=not_loaded', entries['report.txt'])


if __name__ == '__main__':
    unittest.main()
