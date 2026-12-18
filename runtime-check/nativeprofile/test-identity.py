"""Exercise the install-scoped identity generator and its strict loader on a POSIX shell."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
MODULE = Path(os.environ.get('NP_TEST_MODULE_SOURCE', ROOT / 'module'))
SH = 'C:/Program Files/Git/bin/bash.exe' if os.name == 'nt' else '/bin/sh'


def shell_path(path):
    """Translate a Windows fixture path for Git Bash without changing production semantics."""
    text = Path(path).resolve().as_posix()
    return f'/{text[0].lower()}{text[2:]}' if os.name == 'nt' else text


class IdentityTests(unittest.TestCase):
    """Catch a generator/loader drift that would silently load the wrong names."""

    def test_generate_load_and_reject_tamper(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / 'run.sh'
            script.write_text('''
set -eu
NP_STATE_DIR="$1/state"
NP_IDENTITY_DIR="$NP_STATE_DIR/identity"
NP_NAMES_FILE="$NP_IDENTITY_DIR/names.env"
NP_RULES_DIR="$NP_STATE_DIR/rules"
. "$2/identity.sh"
np_generate_identity
np_load_identity
printf '%s %s %s %s %s %s\\n' "${#NP_INSTALL_ID}" "${#NP_CPU_MODULE}" "${#NP_CPU_CONTROL}" \
  "${#NP_CPU_DATA_PREFIX}" "${#NP_NAMESPACE_MODULE}" "${#NP_NAMESPACE_DEVICE}"
printf '%s\\n' "$NP_CPU_CONTROL" "$NP_CPU_DATA_PREFIX" "$NP_NAMESPACE_MODULE"
cp "$NP_NAMES_FILE" "$NP_STATE_DIR/keep"
printf 'cpu_module=short\\n' >> "$NP_NAMES_FILE"
if np_load_identity; then echo TAMPER_ACCEPTED; else echo TAMPER_REJECTED; fi
cp "$NP_STATE_DIR/keep" "$NP_NAMES_FILE"
np_load_identity || exit 7
echo RELOAD_OK
''', encoding='utf-8', newline='\n')
            result = subprocess.run([SH, shell_path(script), shell_path(root), shell_path(MODULE)],
                                    capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            lines = result.stdout.splitlines()
            self.assertEqual(lines[0].split(), ['32', '15', '19', '10', '21', '21'])
            self.assertTrue(lines[1].endswith('_ctl'))
            self.assertIn('TAMPER_REJECTED', result.stdout)
            self.assertIn('RELOAD_OK', result.stdout)

    def test_reinstall_generates_new_mapping_and_retains_one_previous(self):
        """A second installation must change every name, keep exactly one previous generation."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / 'run.sh'
            script.write_text('''
set -eu
NP_STATE_DIR="$1/state"
NP_IDENTITY_DIR="$NP_STATE_DIR/identity"
NP_NAMES_FILE="$NP_IDENTITY_DIR/names.env"
NP_RULES_DIR="$NP_STATE_DIR/rules"
. "$2/identity.sh"
np_generate_identity
first="$NP_INSTALL_ID|$NP_CPU_MODULE|$NP_CPU_CONTROL|$NP_CPU_DATA_PREFIX|$NP_NAMESPACE_MODULE"
np_generate_identity
second="$NP_INSTALL_ID|$NP_CPU_MODULE|$NP_CPU_CONTROL|$NP_CPU_DATA_PREFIX|$NP_NAMESPACE_MODULE"
[ "$first" != "$second" ] || exit 8
[ -f "$NP_IDENTITY_DIR/previous/names.env" ] || exit 9
np_load_identity
printf '%s\\n' "$NP_INSTALL_ID|$NP_CPU_MODULE|$NP_CPU_CONTROL|$NP_CPU_DATA_PREFIX|$NP_NAMESPACE_MODULE" > "$NP_STATE_DIR/current"
np_load_identity "$NP_IDENTITY_DIR/previous"
printf '%s\\n' "$NP_INSTALL_ID|$NP_CPU_MODULE|$NP_CPU_CONTROL|$NP_CPU_DATA_PREFIX|$NP_NAMESPACE_MODULE" > "$NP_STATE_DIR/previous"
[ "$(cat "$NP_STATE_DIR/current")" = "$second" ] || exit 10
[ "$(cat "$NP_STATE_DIR/previous")" = "$first" ] || exit 11
echo REINSTALL_OK
''', encoding='utf-8', newline='\n')
            result = subprocess.run([SH, shell_path(script), shell_path(root), shell_path(MODULE)],
                                    capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('REINSTALL_OK', result.stdout)

    def test_missing_and_corrupt_previous_mapping_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'state/identity').mkdir(parents=True)
            script = root / 'run.sh'
            script.write_text('''
set -eu
NP_STATE_DIR="$1/state"
NP_IDENTITY_DIR="$NP_STATE_DIR/identity"
NP_NAMES_FILE="$NP_IDENTITY_DIR/names.env"
NP_RULES_DIR="$NP_STATE_DIR/rules"
. "$2/identity.sh"
if np_load_identity; then echo ACCEPTED; else echo MISSING_REJECTED; fi
printf 'format=nativeprofile-identity-v1\\n' > "$NP_NAMES_FILE"
printf '0000000000000000000000000000000000000000000000000000000000000000  names.env\\n' > "$NP_NAMES_FILE.sha256"
if np_load_identity; then echo ACCEPTED; else echo CORRUPT_REJECTED; fi
''', encoding='utf-8', newline='\n')
            result = subprocess.run([SH, shell_path(script), shell_path(root), shell_path(MODULE)],
                                    capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('MISSING_REJECTED', result.stdout)
            self.assertIn('CORRUPT_REJECTED', result.stdout)


if __name__ == '__main__':
    unittest.main()
