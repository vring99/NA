"""Verify current output excludes SUSFS without weakening checks on historical packages."""
import hashlib
import unittest
from runtime_layout import (GROUPS, LEGACY_GROUPS, checksum_bytes, groups_for_policy,
                            runtime_assets, susfs_runtime_asset)


# Exercise the signed output policy independently of optional archived SUSFS build evidence.
class RuntimeOutputTests(unittest.TestCase):
    # Supply isolated per-backend records, including historical helper assets.
    def records(self):
        records = {group: {'assets': {'lib/' + group + '.ko': hashlib.sha256(group.encode()).hexdigest()}}
                   for group in LEGACY_GROUPS}
        records['susfs-lkm']['assets'] = {
            'lib/susfs_guard_lkm-android16-6.12.ko': '1' * 64,
            'bin/susfs_probe': '2' * 64, 'bin/susfs_insmod': '3' * 64}
        return records

    # Removing the archived SUSFS group cannot prevent the normal runtime output from being assembled.
    def test_current_output_does_not_require_susfs_records(self):
        records = self.records()
        del records['susfs-lkm']
        assets = runtime_assets(records)
        self.assertEqual(len(assets), 4)
        self.assertFalse(any(susfs_runtime_asset(name) for name in assets))
        self.assertEqual(groups_for_policy('external-only'), GROUPS)

    # Old signed output must still require and authenticate all historical SUSFS members.
    def test_historical_output_keeps_complete_susfs_verification(self):
        records = self.records()
        assets = runtime_assets(records, groups_for_policy('bundled'))
        self.assertEqual(len(assets), 7)
        self.assertIn('bin/susfs_probe', assets)
        self.assertIn('bin/susfs_insmod', assets)
        del records['susfs-lkm']
        with self.assertRaises(ValueError):
            runtime_assets(records, LEGACY_GROUPS)

    # Checksums remain exact and cover every selected runtime member.
    def test_current_checksums_exclude_only_the_retired_backend(self):
        records = self.records()
        current = checksum_bytes(records).decode()
        legacy = checksum_bytes(records, LEGACY_GROUPS).decode()
        self.assertEqual(len(current.splitlines()), 4)
        self.assertEqual(len(legacy.splitlines()), 7)
        self.assertNotIn('susfs', current)
        self.assertIn('susfs_guard_lkm', legacy)

    # Unknown policies and arbitrary subsets must never authorize a smaller incomplete package.
    def test_unknown_or_partial_policies_are_rejected(self):
        for value in ('', 'disabled', None):
            with self.subTest(policy=value), self.assertRaises(ValueError):
                groups_for_policy(value)
        with self.assertRaises(ValueError):
            runtime_assets(self.records(), ('cpu-provider',))

    # Stale shared-directory aliases are as invalid as the old standalone runtime directory.
    def test_stale_susfs_payload_names_are_detected(self):
        for name in ('ko/susfs_guard_lkm-android16-6.12.ko', 'bin/susfs_probe',
                     'bin/susfs_insmod', 'susfs-lkm/lib/old.ko', 'licenses/susfs-lkm.txt'):
            with self.subTest(name=name):
                self.assertTrue(susfs_runtime_asset(name))
        for name in ('ko/na_file_view-android16-6.12.ko', 'bin/na_insmod-arm64',
                     'licenses/cpu-provider.txt', 'bin/susfs_probe_readme'):
            with self.subTest(name=name):
                self.assertFalse(susfs_runtime_asset(name))


if __name__ == '__main__':
    unittest.main()
