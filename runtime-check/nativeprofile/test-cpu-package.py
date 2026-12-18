"""Reject the historical single-KMI package at the current full-matrix delivery gate."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parent


class CpuPackageTests(unittest.TestCase):
    """Removing the full CPU matrix validation must let this real old package through and fail."""

    def test_single_kmi_candidate_cannot_be_shipped_as_the_full_matrix(self):
        """Exercise the independent package verifier, not a mocked signature or fabricated ELF."""
        package = ROOT / 'build/release-059/NA-059-candidate3-release.zip'
        self.assertTrue(package.is_file(), 'Historical signed regression artifact is required')
        result = subprocess.run([sys.executable, str(ROOT / 'verify-package.py'), str(package)],
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn('CPU provider', result.stderr)


if __name__ == '__main__':
    unittest.main()
