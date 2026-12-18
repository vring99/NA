"""Exercise namespace-backend reuse with actual boot dispatch and isolated kernel boundaries."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("namespace_reuse_boot_base", ROOT / "test-lkm.py")
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)
CASES = (
    ("5.10.236-android12-9-test", "android12-5.10"),
    ("5.15.170-android13-8-test", "android13-5.15"),
    ("6.1.118-android14-11-test", "android14-6.1"),
    ("6.6.89-android15-8-test", "android15-6.6"),
    ("6.12.23-android16-5-test", "android16-6.12"),
    ("6.12.89-android16-6-test", "android16-6.12-6"),
    ("6.18.0-android17-1-test", "android17-6.18"),
)


class NamespaceReuseLoaderTests(unittest.TestCase):
    """A usable file view replaces the redundant backend while failures retain the old selector."""

    def fixture(self, root, module=False, registered=False):
        """Map kernel existence/type observations, retaining production gates, hashes and KMI dispatch."""
        helper = BASE.LkmTests()
        helper.fixture(root)
        boot = root / "post-fs-data.sh"
        text = boot.read_text()
        text = text.replace("/sys/module/na_file_view", BASE.shell_path(root / "file-view-loaded"))
        text = text.replace("/sys/class/misc/na_file_view/dev", BASE.shell_path(root / "file-view-registration"))
        text = text.replace("/sys/module/na_namespace_verifier", BASE.shell_path(root / "namespace-loaded"))
        text = text.replace("/sys/module/$NP_MODULE_FILE_VIEW", BASE.shell_path(root / "file-view-loaded"))
        text = text.replace("/sys/class/misc/$NP_DEVICE_FILE_VIEW/dev", BASE.shell_path(root / "file-view-registration"))
        text = text.replace("/sys/module/$NP_MODULE_NAMESPACE", BASE.shell_path(root / "namespace-loaded"))
        boot.write_text(text, encoding="utf-8", newline="\n")
        if module:
            (root / "file-view-loaded").mkdir()
        if registered:
            (root / "file-view-registration").write_text("10:86\n", encoding="ascii")
        (root / "ko").mkdir(exist_ok=True)
        records = []
        for _, kmi in CASES:
            name = "ko/na_namespace_verifier-" + kmi + ".ko"
            data = ("fixture-" + kmi).encode()
            (root / name).write_bytes(data)
            records.append(hashlib.sha256(data).hexdigest() + "  " + name + "\n")
        with (root / "ko/SHA256SUMS").open("a", encoding="ascii", newline="\n") as listing:
            listing.write("".join(records))
        BASE.script(root / "bin/na_insmod-arm64", 'echo "namespace-load:$*" >> "$TEST_ROOT/events"\nexit "${TEST_NAMESPACE_LOAD:-0}"\n')
        return helper

    def calls(self, root):
        """Count real dispatch attempts without claiming that a mock loader loaded a kernel module."""
        events = root / "events"
        return [line for line in events.read_text().splitlines() if line.startswith("namespace-load:")] if events.exists() else []

    def test_loaded_file_view_skips_separate_namespace_module(self):
        """All seven branches skip redundant loading even before Android creates the registered device node."""
        for kernel, _ in CASES:
            with self.subTest(kernel=kernel), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                helper = self.fixture(root, True, True)
                result = helper.boot(root, TEST_KERNEL=kernel, TEST_PROBE="0")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.calls(root), [])
                self.assertIn("namespace_verifier_reused_file_view", (root / "state/logs/susfs-lkm.log").read_text())
                self.assertIn("probe", (root / "events").read_text().splitlines())

    def test_missing_backend_signal_retains_exact_fallback(self):
        """Absent registration, absent module and absent backend retain the seven-KMI verifier selector."""
        for module, registered in [(True, False), (False, True), (False, False)]:
            for kernel, kmi in CASES:
                with self.subTest(module=module, registered=registered, kmi=kmi), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    helper = self.fixture(root, module, registered)
                    result = helper.boot(root, TEST_KERNEL=kernel, TEST_PROBE="0")
                    self.assertEqual(result.returncode, 0, result.stderr)
                    expected = "namespace-load:--module-name ddddddddddddddddddddd --params device_name=ggggggggggggggggggggg " + BASE.shell_path(root / "ko" / ("na_namespace_verifier-" + kmi + ".ko"))
                    self.assertEqual(self.calls(root), [expected])

    def test_fallback_hash_and_loader_failures_keep_boot_running(self):
        """The optional backend must retain its integrity gate and leave SUSFS probing reachable on failure."""
        for fault in ["hash", "loader"]:
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                helper = self.fixture(root)
                extra = {}
                if fault == "hash":
                    (root / "ko/na_namespace_verifier-android12-5.10.ko").write_bytes(b"corrupt")
                else:
                    extra["TEST_NAMESPACE_LOAD"] = "7"
                result = helper.boot(root, TEST_KERNEL=CASES[0][0], TEST_PROBE="0", **extra)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(len(self.calls(root)), 0 if fault == "hash" else 1)
                self.assertIn("probe", (root / "events").read_text().splitlines())


if __name__ == "__main__":
    unittest.main()
