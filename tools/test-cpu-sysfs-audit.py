"""Exercise the metadata probe against real files and aliases on the cloud runner."""
import errno
import json
import os
from pathlib import Path
import subprocess
import tempfile


# Compile only on an explicitly invoked host test run, with a dedicated temporary fixture root.
def main():
    """Check shared inode identity, precise failure codes, empty bytes and rejected traversal."""
    source = Path(__file__).with_name("cpu-sysfs-audit.c").resolve()
    with tempfile.TemporaryDirectory(prefix="na-cpu-audit-") as directory:
        work = Path(directory)
        root = work / "cpu"
        root.mkdir()
        policy = root / "cpufreq/policy0"
        policy.mkdir(parents=True)
        (policy / "cpuinfo_max_freq").write_text("1600000\n")
        for name in ("cpu0", "cpu1"):
            (root / name).mkdir()
            (root / name / "cpufreq").symlink_to("../cpufreq/policy0")
        (root / "empty").write_bytes(b"")
        (root / "offline").write_bytes(b"\n")
        (root / "blocked").mkdir()
        (root / "blocked/node").write_text("value\n")
        executable = work / "audit"
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
                        '-DNA_CPU_AUDIT_ROOT="' + str(root) + '"', str(source), "-o", str(executable)], check=True)
        paths = ["cpu0/cpufreq/cpuinfo_max_freq", "cpu1/cpufreq/cpuinfo_max_freq", "missing", "empty", "offline"]
        result = subprocess.run([str(executable)], input="\n".join(paths) + "\n", text=True, capture_output=True, check=True)
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        assert rows[0]["kind"] == "header" and len(rows) == len(paths) + 1
        first, alias, missing, empty, offline = rows[1:]
        assert first["stat_errno"] == alias["stat_errno"] == 0
        assert (first["device"], first["inode"]) == (alias["device"], alias["inode"])
        assert first["realpath"] == alias["realpath"]
        assert missing["lstat_errno"] == missing["stat_errno"] == missing["realpath_errno"] == errno.ENOENT
        assert empty["stat_errno"] == 0 and empty["size"] == 0
        assert offline["stat_errno"] == 0 and offline["size"] == 1
        for invalid in ("../outside", "/etc/passwd", "cpu0//online", "cpu0/", "", "a" * 513):
            rejected = subprocess.run([str(executable)], input=invalid + "\n", text=True, capture_output=True)
            assert rejected.returncode == 2, repr(invalid)
        assert subprocess.run([str(executable)], input="empty\n" * 1025, text=True, capture_output=True).returncode == 2
        if os.geteuid() != 0:
            (root / "blocked").chmod(0)
            try:
                denied = subprocess.run([str(executable)], input="blocked/node\n", text=True, capture_output=True, check=True)
                row = json.loads(denied.stdout.splitlines()[1])
                assert row["lstat_errno"] == row["stat_errno"] == row["realpath_errno"] == errno.EACCES
            finally:
                (root / "blocked").chmod(0o700)
        else:
            print("EACCES fixture unavailable under root; not counted as verified")
        print("CPU_AUDIT_HOST_FIXTURES_PASSED")


if __name__ == "__main__":
    main()
