"""Exercise real file-view install/boot selection while mocking Android and kernel operations only."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("na_file_view_lkm_fixture", ROOT / "test-lkm.py")
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)
CASES = (
    ("5.10.236-android12-9-test", "android12-5.10-9"),
    ("5.15.170-android13-8-test", "android13-5.15"),
    ("6.1.118-android14-11-test", "android14-6.1"),
    ("6.6.89-android15-8-test", "android15-6.6"),
    ("6.12.23-android16-5-test", "android16-6.12"),
    ("6.12.89-android16-6-test", "android16-6.12-6"),
    ("6.18.0-android17-1-test", "android17-6.18"),
)


class FileViewMatrixBootTests(unittest.TestCase):
    """Catch discarded matching artifacts, wrong-generation loads and optional failures blocking boot."""

    # Retain the actual production script while replacing only platform/kernel boundaries.
    def fixture(self, root):
        helper = BASE.LkmTests()
        helper.fixture(root)
        text = (ROOT / "module/file-view.sh").read_text(encoding="utf-8")
        (root / "file-view.sh").write_text(text.replace("/data/nativeprofile-state", BASE.shell_path(root / "state")),
                                         encoding="utf-8", newline="\n")
        directory = root / "ko"
        for _, key in CASES:
            (directory / ("na_file_view-" + key + ".ko")).write_bytes(("fixture-" + key).encode())
        with (directory / "SHA256SUMS").open("a", encoding="ascii", newline="\n") as listing:
            listing.write("".join(
                hashlib.sha256(path.read_bytes()).hexdigest() + "  ko/" + path.name + "\n"
                for path in sorted(directory.glob("na_file_view-*.ko"))))
        BASE.script(root / "bin/na_insmod-arm64", 'echo "file-view-load:$*" >> "$TEST_ROOT/events"\nexit "${TEST_FILE_VIEW_LOAD:-0}"\n')
        return helper

    # Observe external loader calls without treating mocked kernel success as a real loaded module.
    def calls(self, root):
        path = root / "events"
        return [line for line in path.read_text().splitlines() if line.startswith("file-view-load:")] if path.exists() else []

    # Check that optional failures reach the end of the NA chain without invoking retired SUSFS helpers.
    def assert_chain_completed(self, root):
        self.assertIn('susfs_integration=external_only', (root / 'state/logs/susfs-lkm.log').read_text())
        self.assertNotIn('probe', (root / 'events').read_text())

    # Every family survives installation; the reported generation remains the first boot candidate.
    def test_matching_install_artifact_is_the_first_boot_candidate(self):
        for kernel, key in CASES:
            with self.subTest(kernel=kernel), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                helper = self.fixture(root)
                checksum = (root / "ko/SHA256SUMS").read_bytes()
                result = helper.install(root, TEST_KERNEL=kernel)
                self.assertEqual(result.returncode, 0, result.stderr)
                kept = ["na_file_view-" + key + ".ko"]
                if key.startswith('android16-6.12'):
                    kept = ['na_file_view-android16-6.12.ko', 'na_file_view-android16-6.12-6.ko']
                self.assertEqual(sorted(path.name for path in (root / "ko").glob("na_file_view-*.ko")), sorted(kept))
                self.assertEqual((root / "ko/SHA256SUMS").read_bytes(), checksum)
                self.assertEqual(self.calls(root), [], "installation must not load a kernel module")
                boot = helper.boot(root, TEST_KERNEL=kernel, TEST_PROBE="0")
                self.assertEqual(boot.returncode, 0, boot.stderr)
                self.assertEqual(self.calls(root), ["file-view-load:--module-name bbbbbbbbbbbb --params device_name=ffffffffffff " + BASE.shell_path(root / "ko" / ("na_file_view-" + key + ".ko"))])

    # A missing optional backend must not stop the remaining post-fs-data chain.
    def test_absent_matching_backend_continues_existing_chain(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            helper = self.fixture(root)
            (root / "ko/na_file_view-android15-6.6.ko").unlink()
            result = helper.boot(root, TEST_KERNEL="6.6.89-android15-8-test", TEST_PROBE="0")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.calls(root), [])
            self.assert_chain_completed(root)

    # Content corruption must never reach a loader even when its KMI filename matches.
    def test_corrupt_matching_artifact_is_not_loaded(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            helper = self.fixture(root)
            (root / "ko/na_file_view-android12-5.10-9.ko").write_bytes(b"corrupt")
            result = helper.boot(root, TEST_KERNEL="5.10.236-android12-9-test", TEST_PROBE="0")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.calls(root), [])
            self.assertIn("file_view_hash_failed", (root / "state/logs/file-view.log").read_text())
            self.assert_chain_completed(root)

    # Optional load failures retain boot success and complete the remaining NA backend chain.
    def test_optional_loader_rejection_does_not_block_existing_chain(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            helper = self.fixture(root)
            result = helper.boot(root, TEST_KERNEL="5.10.236-android12-9-test", TEST_FILE_VIEW_LOAD="7", TEST_PROBE="0")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(self.calls(root)), 1)
            self.assertIn("file_view_load_failed", (root / "state/logs/file-view.log").read_text())
            self.assert_chain_completed(root)

    # Preserve evidence when the family is absent, and accept supported custom suffixes as before.
    def test_unknown_or_missing_family_preserves_file_view_evidence(self):
        for extra in ({"TEST_KERNEL": "5.10.236-android13-8-test"}, {"TEST_KERNEL": "6.6.89-vendor"}, {"TEST_ARCH": "armv7l"}):
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                helper = self.fixture(root)
                self.assertEqual(helper.install(root, **extra).returncode, 0)
                expected = ["na_file_view-android15-6.6.ko"] if extra.get("TEST_KERNEL") == "6.6.89-vendor" else sorted("na_file_view-" + key + ".ko" for _, key in CASES)
                self.assertEqual(sorted(path.name for path in (root / "ko").glob("na_file_view-*.ko")), expected)
                self.assertEqual(helper.boot(root, TEST_PROBE="0", **extra).returncode, 0)
                expected_calls = ["file-view-load:--module-name bbbbbbbbbbbb --params device_name=ffffffffffff " + BASE.shell_path(root / "ko/na_file_view-android15-6.6.ko")] if extra.get("TEST_KERNEL") == "6.6.89-vendor" else []
                self.assertEqual(self.calls(root), expected_calls)


if __name__ == "__main__":
    unittest.main()
