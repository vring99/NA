"""Run the application collector with a silent Android logging fixture, not a device."""
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('diagnostic_shell_base', ROOT / 'test-lkm.py')
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)
TAGS = ('NATIVEPROFILE', 'NATIVEPROFILE_DIAG')


class LogCaptureTests(unittest.TestCase):
    """Test producer gating, capture proof and restoration through the real collector flow."""

    # Redirect only Android paths and external commands; retain production control flow.
    def fixture(self, root, properties=None):
        for name in ('exports', 'props', 'module/bin', 'module/zygisk', 'state/logs', 'proc/1/fd'):
            (root / name).mkdir(parents=True)
        (root / 'proc/1/status').write_text('Uid:\t0\t0\t0\t0\n')
        (root / 'proc/1/stat').write_text('1 (init) S ' + '0 ' * 18 + '100\n')
        (root / 'logbuffer').touch()
        (root / 'module/.version').write_text('0.5.57-release\n')
        (root / 'module/zygisk/arm64-v8a.so').write_bytes(b'fixture')
        for key, value in {'log.tag': 'S', **(properties or {})}.items():
            (root / 'props' / key).write_text(value)
        source = (ROOT / 'collect-diagnostics.sh').read_text(encoding='utf-8')
        source = source.replace('NP_PROC=/proc', 'NP_PROC=' + BASE.shell_path(root / 'proc'))
        for original, replacement in (
            ('/data/adb/modules/native_profile', '/module'),
            ('/data/nativeprofile-state', '/state'),
            ('/sdcard/Download', '/exports'),
        ):
            source = source.replace(original, BASE.shell_path(root) + replacement)
        (root / 'collector.sh').write_text(source, encoding='utf-8', newline='\n')
        BASE.script(root / 'mockbin/id', 'echo 0\n')
        BASE.script(root / 'mockbin/uname', 'case "$1" in -m) echo aarch64 ;; *) echo 6.1.90-android14-11-fixture ;; esac\n')
        BASE.script(root / 'mockbin/getenforce', 'echo Permissive\n')
        BASE.script(root / 'mockbin/pidof', 'exit 1\n')
        BASE.script(root / 'mockbin/dumpsys', 'echo versionName=1.2.0\n')
        BASE.script(root / 'mockbin/ps', '''
[ "${TEST_PS_FAILURE:-0}" = 0 ] || exit 1
printf 'PID UID ARGS\\n'
echo '1 0 /system/bin/init'
[ "${TEST_NO_COMPANION:-0}" = 0 ] || exit 0
echo '42 0 zygisk-companion64 native_profile'
echo '999 0 zygisk-companion64 unrelated_module'
''')
        BASE.script(root / 'mockbin/ls', '''
printf 'ls:%s\\n' "$*" >> "$TEST_ROOT/events"
case "$2" in
  "$TEST_ROOT"/proc/*/fd)
    if [ -f "$2-list" ]; then cat "$2-list"; exit 0; fi ;;
esac
exec /bin/ls "$@"
''')
        BASE.script(root / 'mockbin/getprop', '''
if [ -s "$TEST_ROOT/props/$1" ]; then cat "$TEST_ROOT/props/$1"; else printf '%s\\n' "${2:-}"; fi
''')
        BASE.script(root / 'mockbin/setprop', '''
printf 'setprop:%s:%s\\n' "$1" "$2" >> "$TEST_ROOT/events"
if [ "$2" = V ]; then
  [ "${TEST_SET_FAILURE:-}" != "$1" ] || exit 1
  [ "${TEST_SET_IGNORED:-}" != "$1" ] || exit 0
else
  [ "${TEST_RESTORE_FAILURE:-}" != "$1" ] || exit 1
fi
printf '%s' "$2" > "$TEST_ROOT/props/$1"
''')
        BASE.script(root / 'mockbin/log', '''
shift 2
tag=$2
shift 2
[ "${TEST_DROP_MARKERS:-0}" = 0 ] || exit 0
level=$(getprop "persist.log.tag.$tag")
[ -n "$level" ] || level=$(getprop "log.tag.$tag")
[ -n "$level" ] || level=$(getprop log.tag)
case "$level" in V|D|I) printf '%s: %s\\n' "$tag" "$*" >> "$TEST_ROOT/logbuffer" ;; esac
''')
        BASE.script(root / 'mockbin/logcat', '''
case " $* " in *' -g '*|*' -d '*|*' -S '*) exit 0 ;; esac
/usr/bin/tail -n +1 -f --sleep-interval=0.02 "$TEST_ROOT/logbuffer"
''')
        BASE.script(root / 'mockbin/sleep', '/usr/bin/sleep 0.06\n')
        BASE.script(root / 'mockbin/timeout', '''
duration=$1
shift
if [ "${TEST_INTERRUPT:-0}" = 1 ] && [ "$1" = am ]; then kill -TERM "$PPID"; exit 0; fi
if [ "$duration" = 45 ]; then duration=2; fi
exec /usr/bin/timeout "$duration" "$@"
''')
        BASE.script(root / 'mockbin/am', '''
printf 'am:%s\\n' "$*" >> "$TEST_ROOT/events"
if [ "$1" = start ]; then log -p i -t NATIVEPROFILE 'ready pid=42 cpu_setup=-33 cpu_verified=0'; fi
''')
        BASE.script(root / 'mockbin/cmd', 'echo com.liuzh.deviceinfo/io.nativeprofile.detector.MainActivity\n')
        BASE.script(root / 'module/bin/nativeprofile-status-arm64', '''
printf 'status:%s\\n' "$*" >> "$TEST_ROOT/events"
case "$1" in
  --backend) echo 'cpu_backend=available version=v2.3.0' ;;
  --diagnostic-health) echo '{"ok":true,"status":{"cpu_condition_met":true}}' ;;
  --auth-status) echo '{"ok":true,"authorized":true}' ;;
esac
''')

    # Execute within the fixture and return the complete persisted report plus external side effects.
    def collect(self, root, snapshot=False, **environment):
        result = subprocess.run(
            [BASE.SH, '-c', 'export PATH="$TEST_ROOT/mockbin:/usr/bin:/bin"; exec sh "$TEST_ROOT/collector.sh"' +
             (' --snapshot-only' if snapshot else '')],
            env={**os.environ, 'TEST_ROOT': BASE.shell_path(root), **environment},
            capture_output=True, timeout=15,
        )
        reports = list((root / 'exports').glob('*.txt'))
        self.assertEqual(len(reports), 1, result.stderr.decode(errors='replace'))
        return result, reports[0].read_text(encoding='utf-8'), (root / 'events').read_text()

    # Global silence must be overridden at the producer and restored after a recorded application error.
    def test_global_silent_collects_cpu_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture(root)
            result, report, events = self.collect(root)
            self.assertEqual(result.returncode, 0, report)
            self.assertIn('log_probe=passed', report)
            self.assertIn('cpu_setup=-33 cpu_verified=0', report)
            self.assertIn('report_complete=1', report)
            self.assertIn('CPU references before restart', report)
            self.assertIn('CPU references after restart', report)
            self.assertIn('status:--diagnostic-health', events)
            self.assertEqual((root / 'props/log.tag').read_text(), 'S')
            for tag in TAGS:
                self.assertEqual((root / 'props' / ('log.tag.' + tag)).read_text(), '')
                self.assertFalse((root / 'props' / ('persist.log.tag.' + tag)).exists())

    # Existing persistent tag levels must not suppress capture and all original levels must return.
    def test_existing_tag_levels_restored(self):
        originals = {prefix + tag: level for tag in TAGS for prefix, level in
                     (('log.tag.', 'W'), ('persist.log.tag.', 'S'))}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture(root, originals)
            result, report, _ = self.collect(root)
            self.assertEqual(result.returncode, 0, report)
            self.assertIn('cpu_setup=-33', report)
            for key, value in originals.items():
                self.assertEqual((root / 'props' / key).read_text(), value)

    # Failed writes and successful-but-ignored writes must be diagnosed before app restart.
    def test_setprop_failures_still_collect_health(self):
        for failure in ('TEST_SET_FAILURE', 'TEST_SET_IGNORED'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.fixture(root, {'log.tag.NATIVEPROFILE': 'W'})
                result, report, events = self.collect(root, **{failure: 'log.tag.NATIVEPROFILE_DIAG'})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('log_property_enable_failed=', report)
                self.assertNotIn('am:', events)
                self.assertIn('status:--diagnostic-health', events)
                self.assertEqual((root / 'props/log.tag.NATIVEPROFILE').read_text(), 'W')

    # Marker write success alone cannot prove that logd or its reader delivered any bytes.
    def test_missing_marker_is_visible(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture(root)
            result, report, events = self.collect(root, TEST_DROP_MARKERS='1')
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('log_probe=failed', report)
            self.assertNotIn('am:', events)
            self.assertIn('status:--diagnostic-health', events)

    # TERM during restart must stop capture and restore producer settings through the exit trap.
    def test_signal_restores_levels(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture(root, {'log.tag.NATIVEPROFILE': 'W'})
            result, report, _ = self.collect(root, TEST_INTERRUPT='1')
            self.assertEqual(result.returncode, 143, report)
            self.assertIn('report_complete=0', report)
            self.assertEqual((root / 'props/log.tag.NATIVEPROFILE').read_text(), 'W')

    # A restore refusal must not be reported as a clean successful collection.
    def test_restore_failure_is_visible(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture(root)
            result, report, _ = self.collect(root, TEST_RESTORE_FAILURE='log.tag.NATIVEPROFILE')
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('log_property_restore_failed=log.tag.NATIVEPROFILE', report)

    # Exercise the production inventory function against synthetic proc metadata, never host processes.
    def scan_pins(self, root, pins=2, missing_info=False):
        process = root / 'proc/42'
        (process / 'fdinfo').mkdir(parents=True)
        (process / 'fd').mkdir()
        (process / 'status').write_text('Uid:\t0\t0\t0\t0\n')
        (process / 'comm').write_text('zygiskd64\n')
        (process / 'stat').write_text('42 (zygiskd64) S ' + '0 ' * 18 + '12345\n')
        listing = []
        for index in range(pins + 2):
            target = '/proc/cpuinfo' if index <= pins else '/tmp/cpuinfo'
            listing.append(f'l--------- 1 root root 0 Nov 8 17:00 {index + 10} -> {target}\n')
            if missing_info and index == 0:
                continue
            flags = '012000000' if index != pins else '0100000'
            (process / 'fdinfo' / str(index + 10)).write_text(
                f'flags:\t{flags}\nmnt_id:\t{index + 100}\nino:\t4026532000\n')
        (process / 'fd-list').write_text(''.join(listing))
        source = (root / 'collector.sh').read_text(encoding='utf-8')
        start = source.index('# Observe only NA companions')
        end = source.index('# Stop the bounded reader', start)
        BASE.script(root / 'scan-pins.sh', 'np_heading() { printf "%s\\n" "$1"; }\n' + source[start:end] + '\nnp_cpu_pins before\n')
        result = subprocess.run(
            [BASE.SH, '-c', 'export PATH="$TEST_ROOT/mockbin:/usr/bin:/bin"; exec sh "$TEST_ROOT/scan-pins.sh"'],
            env={**os.environ, 'TEST_ROOT': BASE.shell_path(root)}, capture_output=True, timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return result.stdout.decode()

    # Count CPU O_PATH descriptors per process, excluding ordinary reads and similarly named files.
    def test_pin_inventory_counts_capacity_without_conflating_fds(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture(root)
            report = self.scan_pins(root, pins=512)
            self.assertIn('cpuinfo_opath_fds=512 unique_mount_inode_pairs=512', report)
            self.assertIn('cpuinfo_fd_candidates=513', report)
            self.assertIn('process_start_ticks_before=12345 after=12345 identity_stable=1', report)
            self.assertIn('fd_scan_failures=0', report)
            self.assertIn('na_companions_scanned=1', report)
            events = (root / 'events').read_text()
            self.assertNotIn('/proc/1/fd', events)
            self.assertNotIn('/proc/999/fd', events)

    # A descriptor disappearing between enumeration and fdinfo read must leave incomplete-read evidence.
    def test_pin_inventory_reports_disappearing_descriptor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture(root)
            report = self.scan_pins(root, missing_info=True)
            self.assertIn('cpuinfo_fd_candidates=3', report)
            self.assertIn('fd_scan_failures=1', report)
            self.assertIn('cpu_pin_scan=partial', report)
            self.assertIn('cpu_pin_scan_exit=1', report)

    # Silent logd cannot prevent a targeted CPU snapshot or cause app restart/property changes in this mode.
    def test_snapshot_captures_pins_with_silent_logging(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture(root)
            self.scan_pins(root, pins=512)
            result, report, events = self.collect(root, snapshot=True, TEST_DROP_MARKERS='1')
            self.assertEqual(result.returncode, 0, report)
            self.assertIn('cpuinfo_opath_fds=512', report)
            self.assertIn('capture_status=snapshot_only', report)
            self.assertIn('report_complete=1', report)
            self.assertIn('Log transport observations', report)
            self.assertNotIn('am:', events)
            self.assertNotIn('setprop:', events)

    # Process-list rejection and an unidentified companion must not be reported as zero CPU usage.
    def test_snapshot_rejects_missing_companion_evidence(self):
        for failure in ('TEST_PS_FAILURE', 'TEST_NO_COMPANION'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.fixture(root)
                result, report, events = self.collect(root, snapshot=True, **{failure: '1'})
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn('cpuinfo_fd_candidates=0', report)
                self.assertIn('capture_status=snapshot_only', report)
                self.assertNotIn('am:', events)


if __name__ == '__main__':
    unittest.main()
