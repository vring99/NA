"""Mutation checks against the actual seven-KMI compiler outputs, never synthetic kernel artifacts."""
import json
from pathlib import Path
import subprocess
import sys
import unittest
from cpu_artifacts import elf_sections
from file_view_artifacts import PREFIX, artifact_path, digest, verify_file_view_payloads

ROOT = Path(__file__).resolve().parent


class FileViewArtifactTests(unittest.TestCase):
    # Snapshot the real staged files once so every negative test starts with the same accepted compiler bytes.
    @classmethod
    def setUpClass(cls):
        module = ROOT / "module"
        cls.original = {path.relative_to(module).as_posix(): path.read_bytes()
                        for path in (module / "file-view").rglob("*") if path.is_file()}

    # Isolate edits between cases; only metadata objects are mutable.
    def setUp(self):
        self.files = self.original.copy()
        self.metadata = json.loads(self.files[PREFIX + "provenance.json"])

    # Keep explicitly changed records self-consistent so deeper source/ABI checks must catch a forgery.
    def verify(self):
        self.files[PREFIX + "provenance.json"] = json.dumps(self.metadata).encode()
        signed = {"ko/SHA256SUMS", "identity.sh", "kernel-modules.sh"}
        return verify_file_view_payloads(self.files.__getitem__, self.files.keys(), signed)

    # The unchanged real matrix establishes a positive control for all corruption cases.
    def test_actual_seven_builds_pass(self):
        self.assertEqual(len(self.verify()["builds"]), 7)

    # Exercise the same command-line gate that the standard package builder invokes.
    def test_package_entry_point_accepts_actual_matrix(self):
        result = subprocess.run([sys.executable, str(ROOT / "file_view_artifacts.py")],
                                cwd=ROOT, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("PASS installation file-view matrix", result.stdout)

    # A filename or branch entry cannot substitute for a missing compiler output.
    def test_missing_variant_is_rejected(self):
        self.files.pop(artifact_path("android15-6.6"))
        with self.assertRaises((AssertionError, KeyError)):
            self.verify()

    # Modifying a real imported CRC remains invalid even if the top-level file hashes are refreshed.
    def test_changed_elf_crc_is_rejected_after_rehash(self):
        kmi = "android13-5.15"
        path = artifact_path(kmi)
        data = bytearray(self.files[path])
        _, sections = elf_sections(data)
        versions = sections["__versions"]["data"]
        self.assertEqual(data.count(versions), 1)
        data[data.find(versions)] ^= 1
        self.files[path] = bytes(data)
        changed = digest(data)
        artifact = self.metadata['builds'][kmi]['artifact']
        compiled = 'source/builds/' + kmi + '/na_file_view.ko'
        self.files[PREFIX + compiled] = bytes(data)
        self.metadata['files'][artifact] = changed
        self.metadata['files'][compiled] = changed
        self.metadata['assets'][artifact] = changed
        self.metadata['builds'][kmi]['inspection']['sha256'] = changed
        self.files[PREFIX + 'SHA256SUMS'] = ''.join(sha + '  ' + PREFIX + name + '\n'
            for name, sha in sorted(self.metadata['assets'].items())).encode()
        with self.assertRaisesRegex(AssertionError, "CRC mismatch"):
            self.verify()

    # A correctly hashed provenance record must still refer to the exact reviewed source bytes.
    def test_wrong_compiled_source_is_rejected(self):
        kmi = "android14-6.1"
        relative = self.metadata["current_sources"]["file-view/na_file_view.c"]
        path = PREFIX + relative
        self.files[path] += b"\n/* altered compiler input */\n"
        self.metadata["files"][relative] = digest(self.files[path])
        with self.assertRaisesRegex(AssertionError, "source changed since build"):
            self.verify()

    # Restoring the DDK's disabled validation is required independently of the recorded hash.
    def test_relaxed_modpost_is_rejected(self):
        kmi = "android13-5.15"
        path = PREFIX + "source/builds/" + kmi + "/modpost.c"
        self.files[path] = self.files[path].replace(b"\t\tcheck_exports(mod);", b"//\t\tcheck_exports(mod);")
        self.metadata["files"][path.removeprefix(PREFIX)] = digest(self.files[path])
        with self.assertRaises(AssertionError):
            self.verify()

    # Generation 5 must retain its real official environment instead of being labelled as the OCI generation 6.
    def test_wrong_generation_five_environment_is_rejected(self):
        self.metadata["abi_inputs"]["android16-6.12"] = self.metadata["abi_inputs"]["android16-6.12-6"]
        with self.assertRaisesRegex(AssertionError, "DDK ABI inputs changed"):
            self.verify()

    # An independently rehashed builder must still be an exact reviewed revision.
    def test_unreviewed_per_build_script_is_rejected(self):
        kmi = "android13-5.15"
        relative = self.metadata["current_sources"]["cpu-directory/cloud/build-release.sh"]
        path = PREFIX + relative
        self.files[path] += b"\n# unreviewed alteration\n"
        self.metadata["files"][relative] = digest(self.files[path])
        with self.assertRaisesRegex(AssertionError, "source changed since build"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
