"""Run the independently checked direct-syscall STAGE gate without replacing the installed backend."""
import argparse
import hashlib
import json
import pathlib
import re
import shlex
import struct
import subprocess


def digest(path):
    """Validate delegated executable and snapshot bytes before privileged execution."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    """Exercise only disposable transactions, retaining logs and checking installed-state hashes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial")
    parser.add_argument("job", type=pathlib.Path)
    parser.add_argument("evidence", type=pathlib.Path)
    parser.add_argument("--label", required=True)
    parser.add_argument("--expect-unsupported", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9-]{1,48}", args.label):
        parser.error("A unique lowercase test label is required")
    job = args.job.resolve(strict=True)
    for item in json.loads((job / "inputs.json").read_text(encoding="utf-8-sig")):
        path = (job / "input" / item["path"]).resolve(strict=True)
        if not path.is_relative_to(job / "input") or digest(path) != item["sha256"]:
            raise RuntimeError("Source snapshot mismatch")
    output = job / "output/probe"
    report = json.loads((output / "compile-report.json").read_text(encoding="utf-8-sig"))
    binary = output / "stage-probe-arm64"
    data = binary.read_bytes()
    if report["exit_code"] != 0 or digest(binary) != report["output_sha256"] or data[:6] != b"\x7fELF\x02\x01":
        raise RuntimeError("Rejected delegated probe artifact")
    if struct.unpack_from("<H", data, 18)[0] != 183:
        raise RuntimeError("Probe is not AArch64")
    adb = ["adb", "-s", args.serial]
    remote = "/data/local/tmp/na-stage-probe-" + args.label

    def root(command, timeout=15):
        """Pass one quoted command to the selected device's existing root shell."""
        return subprocess.run(adb + ["shell", "-T", "su -c " + shlex.quote(command)],
                              capture_output=True, timeout=timeout)

    exists = root("test -e " + remote + " || test -e /dev/na_file_view_stage_fixture")
    if exists.returncode != 1:
        raise RuntimeError("The disposable fixture is occupied or root is unavailable")
    state = ("for f in /data/nativeprofile-state/config.enc /data/nativeprofile-state/overrides.enc "
             "/data/adb/modules/native_profile/.version /data/adb/modules/native_profile/zygisk/arm64-v8a.so; "
             "do if [ -f \"$f\" ]; then sha256sum \"$f\"; fi; done")
    before = root(state)
    if before.returncode or not before.stdout:
        raise RuntimeError("Cannot establish installed-state baseline")
    args.evidence.mkdir(parents=True, exist_ok=False)
    try:
        subprocess.run(adb + ["push", str(binary), remote], check=True, capture_output=True, timeout=30)
        prepared = root("chmod 700 " + remote)
        if prepared.returncode:
            raise RuntimeError("Cannot prepare disposable executable")
        result = root("timeout 25 " + remote, timeout=35)
        logs = result.stdout + result.stderr
        (args.evidence / "probe.log").write_bytes(logs)
        after = root(state)
        unchanged = after.returncode == 0 and before.stdout == after.stdout
        expected = ((result.returncode == 1 and b"STAGE_UNSUPPORTED" in logs) if args.expect_unsupported else
                    (result.returncode == 0 and b"RESULT PASS" in logs and b"FAIL " not in logs))
        summary = {"serial": args.serial, "artifact_sha256": digest(binary), "exit_code": result.returncode,
                   "expect_unsupported": args.expect_unsupported, "expected_observed": expected,
                   "installed_state_unchanged": unchanged}
        (args.evidence / "result.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(logs.decode("utf-8", "replace"), end="")
        print("installed_state_unchanged=" + str(unchanged))
        return int(not expected or not unchanged)
    finally:
        cleaned = root("rm -f " + remote)
        if cleaned.returncode:
            raise RuntimeError("Disposable executable cleanup failed")


if __name__ == "__main__":
    raise SystemExit(main())
