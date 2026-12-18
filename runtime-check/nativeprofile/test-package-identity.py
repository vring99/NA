"""Inspect the delivered 0.5.26 ZIP for the identity/naming contract and signed entries."""
import base64
import hashlib
import json
from pathlib import Path
import unittest
import zipfile

ROOT = Path(__file__).resolve().parent
RELEASE = ROOT / 'build/release-076/NativeProfile-0.5.26-no-webui-release.zip'
DEBUG = ROOT / 'build/release-076/NativeProfile-0.5.26-no-webui-debug.zip'


class PackageIdentityTests(unittest.TestCase):
    """Catch an unsigned identity helper, a leaked state file or a reverted naming contract."""

    def test_release_contains_signed_identity_helpers_and_new_status_modes(self):
        with zipfile.ZipFile(RELEASE) as archive:
            names = set(archive.namelist())
            self.assertIn('identity.sh', names)
            self.assertIn('uninstall.sh', names)
            self.assertNotIn('names.env', names)
            self.assertNotIn('identity.json', names)
            manifest = json.loads(base64.b64decode(json.loads(archive.read('.manifest.json'))['payload']))
            self.assertEqual(manifest['files'].keys() & {'identity.sh', 'uninstall.sh'}, {'identity.sh', 'uninstall.sh'})
            prop = archive.read('module.prop').decode()
            self.assertIn('version=0.5.26', prop)
            self.assertIn('versionCode=76', prop)
            boot = archive.read('post-fs-data.sh').decode()
            self.assertIn('expose_proc=1', boot)
            self.assertIn('--module-name', boot)
            self.assertIn('na_cpu_provider_ctl=', boot)
            self.assertNotIn('/proc/na_cpu_provider_ctl', boot)
            identity = archive.read('identity.sh').decode()
            self.assertIn('nativeprofile-identity-v1', identity)
            self.assertIn('np_generate_identity', identity)
            for abi in ('arm64', 'armv7'):
                status = archive.read('bin/nativeprofile-status-' + abi)
                for token in (b'--install-identity', b'--rule-reaper', b'--rule-clear', b'/data/nativeprofile-state/identity/names.env'):
                    self.assertIn(token, status)

    def test_release_hash_matches_delivery_sums(self):
        sums = (ROOT / 'build/release-076/SHA256SUMS').read_text().splitlines()
        record = next(line for line in sums if line.endswith('NativeProfile-0.5.26-no-webui-release.zip'))
        self.assertEqual(record.split()[0], hashlib.sha256(RELEASE.read_bytes()).hexdigest())

    def test_debug_package_also_carries_identity_helpers(self):
        with zipfile.ZipFile(DEBUG) as archive:
            names = set(archive.namelist())
            self.assertIn('identity.sh', names)
            self.assertIn('uninstall.sh', names)
            self.assertIn('collect-diagnostics.sh', names)


if __name__ == '__main__':
    unittest.main()
