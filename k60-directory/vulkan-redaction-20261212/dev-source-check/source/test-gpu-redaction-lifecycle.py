"""Exercise the production installer and retirement decisions at their actual OS boundaries."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
SH = 'C:/Program Files/Git/bin/bash.exe' if os.name == 'nt' else '/bin/sh'
PREFIX = 'io.nativeprofile.gpuredaction.runtime.h'


def shell_path(path):
    """Translate only fixture locations for the native Git shell on Windows."""
    value = Path(path).resolve().as_posix()
    return '/' + value[0].lower() + value[2:] if os.name == 'nt' else value


class LifecycleTests(unittest.TestCase):
    """Keep the production control flow and substitute PackageManager, procfs and root ownership."""

    def setUp(self):
        """Create an isolated namespace with no connection to a phone or real package manager."""
        temporary = tempfile.TemporaryDirectory(prefix='na-redaction-life-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state = self.root / 'state'
        self.module = self.root / 'active'
        self.staged = self.root / 'staged'
        self.apps = self.root / 'apps'
        self.proc = self.root / 'proc'
        self.job = self.root / 'service.d/job.sh'
        self.commands = self.root / 'commands'
        for directory in (self.state / 'packages', self.module / 'bin', self.staged / 'bin',
                          self.apps, self.proc / '1', self.job.parent, self.commands):
            directory.mkdir(parents=True)
        (self.proc / '1/maps').write_text('')
        (self.root / 'events').write_text('')
        self.command('id', 'echo 0')
        self.command('chown', ':')
        self.command('uname', 'echo aarch64')
        self.command('sleep', ':')
        self.command('stat', '''
if [ "$1" = -c ] && [ "$2" = %u ]; then
  [ ! -f "$FIXTURE/bad-owner" ] && echo 0 || echo 10000
elif [ "$1" = -c ] && [ "$2" = %a ] && [ -f "$FIXTURE/writable" ]; then cat "$FIXTURE/writable"
elif [ "$1" = -c ] && [ "$2" = '%d %i' ] && [ -f "$FIXTURE/fail-stat" ]; then exit 1
else exec /usr/bin/stat "$@"; fi
''')
        self.command('pm', r'''
case "$1" in
  path)
    if [ "$2" = android ]; then echo package:/system/framework/framework-res.apk; exit 0; fi
    [ "$2" = --user ] && [ "$3" = 0 ] || exit 2
    [ -f "$FIXTURE/apps/$4/installed" ] || exit 1
    printf 'package:%s/apps/%s/base.apk\n' "$FIXTURE" "$4" ;;
  list)
    [ "$2" = packages ] && [ "$3" = --user ] && [ "$4" = 0 ] || exit 2
    for p in "$FIXTURE"/apps/*; do
      [ -f "$p/installed" ] || continue
      case "${p##*/}" in "$5"*) printf 'package:%s\n' "${p##*/}" ;; esac
    done ;;
  install) echo install >> "$FIXTURE/events"; exit 70 ;;
  uninstall)
    [ "$#" = 2 ] || exit 2
    rm -f "$FIXTURE/apps/$2/installed"
    echo "uninstall $2" >> "$FIXTURE/events" ;;
  *) echo forbidden >> "$FIXTURE/events"; exit 99 ;;
esac
''')
        self.package_name = PREFIX + 'a' * 20
        self.directory = self.apps / self.package_name
        (self.directory / 'lib/arm64').mkdir(parents=True)
        (self.directory / 'lib/arm').mkdir()
        (self.directory / 'base.apk').write_bytes(b'authentic native-only APK')
        for abi in ('arm64', 'arm'):
            (self.directory / 'lib' / abi / 'libnativeprofile_gpu_redaction.so').write_bytes(b'authentic callback')
        (self.directory / 'installed').touch()
        self.configuration = (
            'REDACTION_PACKAGE=' + self.package_name + '\nREDACTION_APK_SHA256=' +
            hashlib.sha256((self.directory / 'base.apk').read_bytes()).hexdigest() + '\n' +
            ''.join('REDACTION_' + abi + '_SHA256=' + hashlib.sha256(b'authentic callback').hexdigest() + '\n'
                    for abi in ('ARM64', 'ARMV7')))
        self.record = self.state / 'packages' / (self.package_name + '.conf')
        self.record.write_text(self.configuration, newline='\n')
        self.script = self.root / 'gpu-redaction.sh'
        text = (ROOT / 'module/gpu-redaction.sh').read_text(encoding='utf-8')
        for original, substitute in (
            ('/data/nativeprofile-state/gpu-redaction', shell_path(self.state)),
            ('/data/adb/service.d/nativeprofile-gpu-redaction-cleanup.sh', shell_path(self.job)),
            ('NP_R_PROC=/proc', 'NP_R_PROC="' + shell_path(self.proc) + '"'),
            ('/data/adb/modules_update/native_profile', shell_path(self.staged)),
            ('/data/adb/modules/native_profile', shell_path(self.module)),
            ('/data/app/', shell_path(self.apps) + '/'),
        ):
            text = text.replace(original, substitute)
        self.script.write_text(text, encoding='utf-8', newline='\n')
        (self.state / 'cleanup.sh').write_text(text, encoding='utf-8', newline='\n')

    def command(self, name, body):
        """Create one explicit simulated Android boundary executable."""
        destination = self.commands / name
        destination.write_text('#!/bin/sh\n' + body + '\n', encoding='utf-8', newline='\n')
        destination.chmod(0o755)

    def run_script(self, mode='--prune'):
        """Run the actual script in a bounded fixture shell, preserving stdout and exit status."""
        arguments = [SH, '-c', 'export PATH="$1:/usr/bin:/bin"; exec sh "$2" "$3" "$4"',
                     'redaction', shell_path(self.commands), shell_path(self.script), mode,
                     shell_path(self.module)]
        result = subprocess.run(arguments, env={**os.environ, 'FIXTURE': shell_path(self.root)},
                                capture_output=True, text=True, timeout=15)
        self.assertNotIn('forbidden', (self.root / 'events').read_text())
        return result

    def assert_preserved(self):
        """Ensure neither uninstall nor receipt removal occurred after an uncertain decision."""
        self.assertTrue((self.directory / 'installed').exists())
        self.assertTrue(self.record.exists())
        self.assertNotIn('uninstall', (self.root / 'events').read_text())

    def test_idle_authenticated_package_is_retired(self):
        """An unused exact package is removed normally and its receipt is retired."""
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.directory / 'installed').exists())
        self.assertFalse(self.record.exists())
        self.assertTrue((self.directory / 'base.apk').exists())

    def test_live_inode_reader_is_preserved_then_retired(self):
        """A mapped genuine callback survives until its last reader exits."""
        image = self.directory / 'lib/arm64/libnativeprofile_gpu_redaction.so'
        row = subprocess.check_output([SH, '-c', '''
set -- $(stat -c '%d %i' "$1")
printf '1000-2000 r-xp 00000000 %02x:%02x %s /genuine/library\\n' \
 "$((($1 >> 8) & 4095))" "$((($1 & 255) | (($1 >> 12) & 0xffffff00)))" "$2"
''', 'maps', shell_path(image)], text=True)
        (self.proc / '1/maps').write_text(row)
        self.assertEqual(self.run_script().returncode, 0)
        self.assert_preserved()
        (self.proc / '1/maps').write_text('')
        self.assertEqual(self.run_script().returncode, 0)
        self.assertFalse((self.directory / 'installed').exists())

    def test_unreadable_live_proc_entry_is_preserved(self):
        """Incomplete live-reader information cannot authorize removal."""
        (self.proc / '20').mkdir()
        self.run_script()
        self.assert_preserved()

    def test_failed_inode_inventory_is_preserved(self):
        """A failed stat must survive newline normalization and prevent any uninstall."""
        (self.root / 'fail-stat').touch()
        self.run_script()
        self.assert_preserved()

    def test_changed_apk_is_preserved(self):
        """A package replaced after its authenticated receipt is never uninstalled."""
        (self.directory / 'base.apk').write_bytes(b'foreign replacement')
        self.run_script()
        self.assert_preserved()

    def test_malformed_receipt_is_preserved(self):
        """Duplicate or injected configuration cannot grant ownership."""
        self.record.write_text(self.configuration + 'REDACTION_PACKAGE=foreign\n')
        self.run_script()
        self.assert_preserved()

    def test_untrusted_record_owner_is_preserved(self):
        """A record writable by an ordinary identity never grants ownership."""
        (self.root / 'bad-owner').touch()
        self.run_script()
        self.assert_preserved()

    def test_writable_record_is_preserved(self):
        """World-writable metadata cannot authorize PackageManager changes."""
        (self.root / 'writable').write_text('666\n', newline='\n')
        self.run_script()
        self.assert_preserved()

    def test_active_and_staged_dependencies_are_preserved(self):
        """Either installed or staged exact module dependency keeps the helper available."""
        for module in (self.module, self.staged):
            with self.subTest(module=module):
                dependency = module / 'bin/nativeprofile-gpu-redaction.conf'
                dependency.write_text(self.configuration, newline='\n')
                self.run_script()
                self.assert_preserved()
                dependency.unlink()

    def test_uninstall_retires_its_own_idle_dependency(self):
        """The normal uninstall entry removes its dependency once it has no live reader."""
        (self.module / 'bin/nativeprofile-gpu-redaction.conf').write_text(self.configuration, newline='\n')
        self.assertEqual(self.run_script('--uninstall').returncode, 0)
        self.assertFalse((self.directory / 'installed').exists())

    def test_install_requires_program_authentication(self):
        """A failed real program-integrity boundary prevents any package-manager mutation."""
        boot = self.module / 'bin/nativeprofile-boot-arm64'
        boot.write_text('#!/bin/sh\nexit 1\n', newline='\n')
        boot.chmod(0o755)
        self.assertNotEqual(self.run_script('--install').returncode, 0)
        self.assertEqual((self.root / 'events').read_text(), '')

    def prepare_installer(self):
        """Provide a verified-program boundary and exact packaged inputs without changing the installer logic."""
        boot = self.module / 'bin/nativeprofile-boot-arm64'
        boot.write_text('#!/bin/sh\nexit 0\n', newline='\n')
        boot.chmod(0o755)
        (self.module / 'bin/nativeprofile-gpu-redaction.conf').write_text(self.configuration, newline='\n')
        (self.module / 'bin/nativeprofile-gpu-redaction.apk').write_bytes((self.directory / 'base.apk').read_bytes())

    def test_existing_exact_package_is_reused_without_install(self):
        """An identical helper reuses its PackageManager image and publishes both exact locations."""
        self.prepare_installer()
        result = self.run_script('--install')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / 'events').read_text(), '')
        for abi, sub in (('arm64', 'arm64'), ('armv7', 'arm')):
            note = self.module / ('bin/.gpu-redaction-' + abi + '.path')
            self.assertEqual(note.read_text().strip(),
                             shell_path(self.directory / 'lib' / sub / 'libnativeprofile_gpu_redaction.so'))

    def test_conflicting_installed_package_is_never_overwritten(self):
        """An unrelated installed APK at the generated name blocks installation rather than being replaced."""
        self.prepare_installer()
        (self.directory / 'base.apk').write_bytes(b'foreign APK')
        self.assertNotEqual(self.run_script('--install').returncode, 0)
        self.assertEqual((self.root / 'events').read_text(), '')

    def test_both_group_and_other_write_bits_are_rejected(self):
        """Check the emitted octal digits directly, including shells with decimal leading-zero arithmetic."""
        self.prepare_installer()
        for mode in ('664', '646', '666', '677'):
            with self.subTest(mode=mode):
                (self.root / 'writable').write_text(mode + '\n', newline='\n')
                self.assertNotEqual(self.run_script('--install').returncode, 0)
                self.assertEqual((self.root / 'events').read_text(), '')


if __name__ == '__main__':
    unittest.main()
