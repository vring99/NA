"""Exercise production upgrade retirement against isolated PackageManager and inode fixtures."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
SH = 'C:/Program Files/Git/bin/bash.exe' if os.name == 'nt' else '/bin/sh'
PREFIX = 'io.nativeprofile.gpu.runtime.h'


def shell_path(path):
    """Translate fixture paths only; production Android decisions remain unchanged."""
    value = Path(path).resolve().as_posix()
    return '/' + value[0].lower() + value[2:] if os.name == 'nt' else value


class RetirementTests(unittest.TestCase):
    """Observe actual uninstall, deferral and retry outcomes without contacting a phone."""

    def setUp(self):
        """Substitute OS boundaries while retaining the production shell control flow."""
        temporary = tempfile.TemporaryDirectory(prefix='na-retire-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.apps = self.root / 'data/app'
        self.module = self.root / 'module'
        self.proc = self.root / 'proc'
        self.state = self.root / 'state'
        self.job = self.root / 'service.d/cleanup.sh'
        self.commands = self.root / 'commands'
        for folder in (self.apps, self.module / 'bin', self.proc / '1', self.job.parent, self.commands):
            folder.mkdir(parents=True, exist_ok=True)
        (self.proc / '1/maps').write_text('')
        (self.module / 'bin/nativeprofile-apps.dex').write_bytes(b'authenticated verifier fixture')
        (self.root / 'discovery').write_text('')
        (self.root / 'events').write_text('')
        self.command('id', 'echo 0')
        self.command('chown', ':')
        self.command('sleep', ':')
        self.command('app_process', '''
echo verifier >> "$FIXTURE/events"
[ ! -f "$FIXTURE/discovery-fail" ] || exit 1
cat "$FIXTURE/discovery"
''')
        self.command('pm', r'''
case "$1" in
  list)
    [ "$2" = packages ] && [ "$3" = --user ] && [ "$4" = 0 ] || exit 2
    for directory in "$FIXTURE"/data/app/*; do
      [ -f "$directory/installed" ] || continue
      name=${directory##*/}
      case "$name" in "$5"*) printf 'package:%s\n' "$name" ;; esac
    done ;;
  path)
    if [ "$2" = android ]; then echo package:/system/framework/framework-res.apk; exit 0; fi
    [ "$2" = --user ] && [ "$3" = 0 ] || exit 2
    [ -f "$FIXTURE/data/app/$4/installed" ] || exit 1
    printf 'package:%s/data/app/%s/base.apk\n' "$FIXTURE" "$4" ;;
  uninstall)
    [ "$#" = 2 ] || exit 2
    [ ! -f "$FIXTURE/uninstall-fail" ] || exit 1
    rm -f "$FIXTURE/data/app/$2/installed"
    echo "uninstall $2" >> "$FIXTURE/events" ;;
  *) echo "forbidden_pm_operation $*" >> "$FIXTURE/events"; exit 99 ;;
esac
''')
        text = (ROOT / 'module/retire-gpu.sh').read_text(encoding='utf-8')
        for old, new in (
            ('RETIRE_PROC=/proc', 'RETIRE_PROC="' + shell_path(self.proc) + '"'),
            ('/data/nativeprofile-state/gpu-retirement', shell_path(self.state)),
            ('/data/nativeprofile-state/gpu-redaction', shell_path(self.root / 'metadata-state')),
            ('/data/adb/service.d/nativeprofile-gpu-redaction-cleanup.sh', shell_path(self.root / 'metadata-job.sh')),
            ('/data/adb/service.d/nativeprofile-gpu-runtime-cleanup.sh', shell_path(self.job)),
            ('/system/bin/app_process', shell_path(self.commands / 'app_process')),
            ('/data/app/', shell_path(self.apps) + '/'),
        ):
            text = text.replace(old, new)
        self.script = self.root / 'retire.sh'
        self.script.write_text(text, encoding='utf-8', newline='\n')

    def command(self, name, body):
        """Provide one explicit Android boundary in the fixture command directory."""
        path = self.commands / name
        path.write_text('#!/bin/sh\n' + body + '\n', encoding='utf-8', newline='\n')
        path.chmod(0o755)

    def package(self, suffix='a', verified=True, prefix=PREFIX):
        """Publish one package; only the verifier's output grants retirement ownership."""
        name = prefix + suffix * 20
        directory = self.apps / name
        (directory / 'lib/arm64').mkdir(parents=True)
        payload = b'old authentic native-only APK'
        (directory / 'base.apk').write_bytes(payload)
        (directory / 'lib/arm64/libnativeprofile_gpu.so').write_bytes(b'old image')
        (directory / 'installed').touch()
        if verified:
            with (self.root / 'discovery').open('a', encoding='utf-8', newline='\n') as output:
                output.write(name + ' ' + hashlib.sha256(payload).hexdigest() + '\n')
        return name

    def run_script(self, mode='--migrate', script=None, module=None):
        """Run one bounded production entrypoint; never replay an unknown device mutation."""
        result = subprocess.run(
            [SH, '-c', 'export PATH="$1:/usr/bin:/bin"; exec sh "$2" "$3" "$4"',
             'retirement', shell_path(self.commands), shell_path(script or self.script),
             mode, shell_path(module or self.module)],
            env={**os.environ, 'FIXTURE': shell_path(self.root)}, capture_output=True, text=True, timeout=15)
        self.assertNotIn('forbidden_pm_operation', (self.root / 'events').read_text())
        return result

    def test_idle_authentic_container_uses_package_manager_uninstall(self):
        """An owned idle package is uninstalled normally, without deleting its APK directory."""
        name = self.package()
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.apps / name / 'installed').exists())
        self.assertTrue((self.apps / name / 'base.apk').exists())
        self.assertIn('uninstall ' + name, (self.root / 'events').read_text())
        self.assertFalse(self.job.exists())

    def test_mapped_inode_defers_then_next_boot_retires(self):
        """A mapped native image survives upgrade and is retired after its last reader exits."""
        name = self.package()
        image = self.apps / name / 'lib/arm64/libnativeprofile_gpu.so'
        row = subprocess.check_output([SH, '-c', '''
set -- $(stat -c '%d %i' "$1")
printf '1000-2000 r-xp 00000000 %02x:%02x %s /alias/image\\n' \
 "$((($1 >> 8) & 4095))" "$((($1 & 255) | (($1 >> 12) & 0xffffff00)))" "$2"
''', 'maps', shell_path(image)], text=True)
        (self.proc / '1/maps').write_text(row)
        first = self.run_script()
        self.assertEqual(first.returncode, 1, first.stderr)
        self.assertTrue((self.apps / name / 'installed').exists())
        self.assertTrue(self.job.exists())
        (self.proc / '1/maps').write_text('')
        second = self.run_script('--boot', self.state / 'cleanup.sh', self.state)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertFalse((self.apps / name / 'installed').exists())
        self.assertFalse(self.job.exists())

    def test_unverified_prefix_match_is_preserved(self):
        """A name match alone never grants permission to uninstall somebody else's package."""
        name = self.package(verified=False)
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.apps / name / 'installed').exists())
        self.assertNotIn('uninstall ', (self.root / 'events').read_text())

    def test_changed_apk_bytes_are_preserved_and_retried(self):
        """Package replacement after discovery must fail the final byte-identity check."""
        name = self.package()
        (self.apps / name / 'base.apk').write_bytes(b'changed APK')
        result = self.run_script()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertTrue((self.apps / name / 'installed').exists())
        self.assertTrue(self.job.exists())

    def test_uninstall_failure_keeps_retry_assets(self):
        """A PackageManager failure preserves a bounded cleanup job for a later boot."""
        name = self.package()
        (self.root / 'uninstall-fail').touch()
        result = self.run_script('--uninstall')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertTrue((self.apps / name / 'installed').exists())
        self.assertTrue((self.state / 'bin/nativeprofile-apps.dex').exists())
        self.assertTrue(self.job.exists())

    def test_discovery_failure_cannot_uninstall_packages(self):
        """An incomplete signature/content scan produces no uninstall operation."""
        name = self.package()
        (self.root / 'discovery-fail').touch()
        result = self.run_script()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertTrue((self.apps / name / 'installed').exists())
        self.assertNotIn('uninstall ', (self.root / 'events').read_text())

    def test_no_packages_needs_no_verifier_or_background_job(self):
        """Ordinary installs after migration have no GPU component or recurring worker."""
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / 'events').read_text(), '')
        self.assertFalse(self.job.exists())
        self.assertFalse(self.state.exists())

    def test_retired_install_entrypoint_is_rejected(self):
        """The retirement script cannot be used to reinstall an auxiliary application."""
        result = self.run_script('--install')
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual((self.root / 'events').read_text(), '')

    def test_both_historical_gpu_app_families_are_removed(self):
        """Installation retires the old identity and metadata applications through PackageManager."""
        old = self.package()
        metadata = self.package(prefix="io.nativeprofile.gpuredaction.runtime.h")
        state = self.root / "metadata-state"
        (state / "packages").mkdir(parents=True)
        (state / "packages" / (metadata + ".conf")).write_text("old receipt")
        (state / "cleanup.sh").write_text("old cleanup")
        job = self.root / "metadata-job.sh"
        job.write_text("exec sh " + shell_path(state) + "/cleanup.sh --prune\n", newline="\n")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.apps / old / "installed").exists())
        self.assertFalse((self.apps / metadata / "installed").exists())
        self.assertFalse(job.exists())
        self.assertFalse(state.exists())

    def test_metadata_package_with_foreign_content_is_preserved(self):
        """A matching metadata namespace never replaces the exact ownership check."""
        name = self.package(prefix="io.nativeprofile.gpuredaction.runtime.h")
        (self.apps / name / "base.apk").write_bytes(b"foreign replacement")
        result = self.run_script()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertTrue((self.apps / name / "installed").exists())
        self.assertNotIn("uninstall ", (self.root / "events").read_text())

    def test_upgrade_installer_never_reinstalls_old_gpu_apps(self):
        """Run the production installer with stale GPU resources and both historical app families."""
        identity = self.package()
        metadata = self.package(prefix="io.nativeprofile.gpuredaction.runtime.h")
        (self.module / "retire-gpu.sh").write_bytes(self.script.read_bytes())
        (self.module / "customize.sh").write_bytes((ROOT / "module/customize.sh").read_bytes())
        (self.module / "module.prop").write_bytes((ROOT / "module/module.prop").read_bytes())
        (self.module / "kernel-modules.sh").write_text("np_prune_backend() { return 0; }\n", newline="\n")
        (self.module / "ko").mkdir()
        for name in ["nativeprofile-status-arm64", "nativeprofile-status-armv7"]:
            path = self.module / "bin" / name
            path.write_text("#!/bin/sh\nexit 0\n", newline="\n")
            path.chmod(0o755)
        old_files = ["gpu-runtime.sh", "gpu-redaction.sh",
                     "bin/nativeprofile-gpu-runtime.apk", "bin/nativeprofile-gpu-runtime.conf",
                     "bin/nativeprofile-gpu-redaction.apk", "bin/nativeprofile-gpu-redaction.conf",
                     "bin/.gpu-redaction-arm64.path", "bin/.gpu-redaction-armv7.path"]
        for name in old_files:
            (self.module / name).write_text('echo forbidden_gpu_install >> "$FIXTURE/events"\n', newline="\n")
        self.command("getprop", "echo 37")
        self.command("uname", 'case "$1" in -m) echo aarch64;; *) echo 6.18.0-android17;; esac')
        wrapper = self.root / "installer.sh"
        wrapper.write_text('MODPATH="$1"\nui_print() { printf "%s\\n" "$*"; }\n'
                           'abort() { echo "$*" >&2; exit 1; }\nset_perm() { :; }\n'
                           'set_perm_recursive() { :; }\n. "$MODPATH/customize.sh"\n', newline="\n")
        result = subprocess.run(
            [SH, "-c", 'export PATH="$1:/usr/bin:/bin"; exec sh "$2" "$3"',
             "install", shell_path(self.commands), shell_path(wrapper), shell_path(self.module)],
            env={**os.environ, "FIXTURE": shell_path(self.root)},
            capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse((self.apps / identity / "installed").exists())
        self.assertFalse((self.apps / metadata / "installed").exists())
        self.assertTrue(all(not (self.module / name).exists() for name in old_files))
        self.assertNotIn("forbidden", (self.root / "events").read_text())



if __name__ == '__main__':
    unittest.main()
