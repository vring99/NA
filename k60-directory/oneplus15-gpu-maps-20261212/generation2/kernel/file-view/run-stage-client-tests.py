"""Verify delegated compiler outputs and run only isolated client tests on a selected Android device."""
import argparse
import hashlib
import json
import pathlib
import re
import struct
import subprocess


def sha256(path):
    """Hash an input or executable independently from the compiler's report."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    """Run two verified binaries as Shell and retain their real exit statuses without changing NA."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial")
    parser.add_argument("build", type=pathlib.Path)
    parser.add_argument("evidence", type=pathlib.Path)
    parser.add_argument("--label", required=True)
    parser.add_argument("--expect-fail", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9-]{1,48}", args.label):
        parser.error("A short unique lowercase label is required")
    build = args.build.resolve(strict=True)
    report = json.loads((build / "compile-report.json").read_text(encoding="utf-8"))
    source = pathlib.Path(report["source_root"]).resolve(strict=True)
    for name, expected in report["input_sha256"].items():
        candidate = (source / name).resolve(strict=True)
        if not candidate.is_relative_to(source) or sha256(candidate) != expected:
            raise RuntimeError("Compiler input provenance mismatch: " + name)
    if [item["abi"] for item in report["targets"]] != ["arm64", "armv7"]:
        raise RuntimeError("Both expected ABI outputs are required")
    binaries = []
    for item in report["targets"]:
        binary = (build / ("stage-client-tests-" + item["abi"])).resolve(strict=True)
        data = binary.read_bytes()
        elf_class, machine = (2, 183) if item["abi"] == "arm64" else (1, 40)
        if item["exit_code"] != 0 or sha256(binary) != item["sha256"] or data[:6] != b"\x7fELF" + bytes([elf_class, 1]):
            raise RuntimeError("Invalid delegated artifact: " + item["abi"])
        if struct.unpack_from("<H", data, 18)[0] != machine:
            raise RuntimeError("Unexpected executable architecture")
        binaries.append((item["abi"], binary))
    args.evidence.mkdir(parents=True, exist_ok=False)
    adb = ["adb", "-s", args.serial]
    summary = {"serial": args.serial, "compiler_report_sha256": sha256(build / "compile-report.json"),
               "expected_failure": args.expect_fail, "results": []}
    for abi, binary in binaries:
        remote = "/data/local/tmp/na-stage-client-" + args.label + "-" + abi
        exists = subprocess.run(adb + ["shell", "test", "-e", remote], capture_output=True, timeout=15)
        if exists.returncode != 1:
            raise RuntimeError("Remote path is occupied or unavailable: " + remote)
        try:
            subprocess.run(adb + ["push", str(binary), remote], check=True, capture_output=True, timeout=30)
            subprocess.run(adb + ["shell", "chmod", "700", remote], check=True, capture_output=True, timeout=15)
            result = subprocess.run(adb + ["shell", remote], capture_output=True, timeout=30)
            logs = result.stdout + result.stderr
            (args.evidence / (abi + ".log")).write_bytes(logs)
            match = re.search(rb"RESULT checks=(\d+) failures=(\d+)", logs)
            checks, failures = (int(match[1]), int(match[2])) if match else (0, -1)
            expected = checks > 0 and ((result.returncode == 1 and failures > 0) if args.expect_fail else
                                      (result.returncode == 0 and failures == 0))
            summary["results"].append({"abi": abi, "exit_code": result.returncode, "checks": checks,
                                       "failures": failures, "expected_observed": expected,
                                       "artifact_sha256": sha256(binary)})
            print(abi, "exit=" + str(result.returncode), "checks=" + str(checks), "failures=" + str(failures))
        finally:
            subprocess.run(adb + ["shell", "rm", "-f", remote], check=True, capture_output=True, timeout=15)
    (args.evidence / "result.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return int(not all(item["expected_observed"] for item in summary["results"]))


if __name__ == "__main__":
    raise SystemExit(main())
