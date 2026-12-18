"""Exercise model-dependent CPU defaults through the real main-module installer functions."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
BASH = Path("C:/Program Files/Git/bin/bash.exe") if os.name == "nt" else Path("/bin/bash")


def shell_path(path):
    """Translate only fixture paths for Git Bash."""
    text = Path(path).resolve().as_posix()
    return f"/{text[0].lower()}{text[2:]}" if os.name == "nt" else text


class IndependentInstallTests(unittest.TestCase):
    """Check module activation and the arguments passed to the signed defaults interface."""

    def test_signed_four_combinations(self):
        """Model-off always disables NA and passes CPU-off to either signed runtime generation."""
        source = (ROOT / "res/install-module.sh").read_text(encoding="utf-8")
        start = source.index("nativeprofile_set_module_state()")
        end = source.index("nativeprofile_reset_install_state()", start)
        with tempfile.TemporaryDirectory(prefix="na-independent-install-") as folder:
            root = Path(folder)
            (root / "bin").mkdir()
            (root / ".manifest.json").write_text("{}")
            status = root / "bin/nativeprofile-status-arm64"
            status.write_text("""#!/bin/sh
printf '%s:%s\\n' "$3" "$4" > "${0%/*}/../choices"
if [ "${NA_LEGACY:-0}" = 1 ]; then echo '{"ok":true}'; exit 0; fi
printf '{"ok":true,"model_enabled":%s,"cpu_enabled":%s}\\n' "$3" "$4"
""", encoding="utf-8", newline="\n")
            status.chmod(0o755)
            script = root / "install.sh"
            script.write_text("uname() { echo aarch64; }\n" + source[start:end] +
                              '\nnativeprofile_write_install_defaults "$1" "$2" "$3"\n',
                              encoding="utf-8", newline="\n")
            for model in ("false", "true"):
                for cpu in ("false", "true"):
                    with self.subTest(model=model, cpu=cpu):
                        result = subprocess.run([BASH, shell_path(script), shell_path(root), model, cpu],
                                                capture_output=True)
                        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
                        effective_cpu = cpu if model == "true" else "false"
                        self.assertEqual((root / "choices").read_text().strip(), model + ":" + effective_cpu)
                        self.assertEqual((root / "disable").exists(), model == "false")
            result = subprocess.run([BASH, shell_path(script), shell_path(root), "false", "true"],
                                    env={**os.environ, "NA_LEGACY": "1"}, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
            self.assertEqual((root / "choices").read_text().strip(), "false:false")
            self.assertTrue((root / "disable").exists())


if __name__ == "__main__":
    unittest.main()
