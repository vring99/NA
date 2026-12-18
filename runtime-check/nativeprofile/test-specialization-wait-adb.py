"""Run the actual production specialization wait with real cross-process credential transitions."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess

NATIVE = Path(__file__).resolve().parent


def function(source, name):
    """Extract a whole named production function, whose closing brace begins a line."""
    found = re.search(r"(?m)^(?:bool|int|uint64_t) " + re.escape(name) + r"\([^\n]*\) \{.*?^\}", source, re.S)
    if not found:
        raise RuntimeError("Production function missing: " + name)
    return found[0]


def main():
    """Compile both ABIs; retain negative evidence and remove only the exact disposable executables."""
    parser = argparse.ArgumentParser()
    parser.add_argument("serial")
    parser.add_argument("--label", required=True)
    args = parser.parse_args()
    output = NATIVE / "build/oneplus-nd-timing-20261105" / args.label
    output.mkdir(exist_ok=False)
    source = (NATIVE / "runtime/runtime.cpp").read_text(encoding="utf-8")
    tail = (NATIVE / "runtime/runtime_tail.inc").read_text(encoding="utf-8")
    extracted = function(source, "process_uid") + "\n" + function(source, "process_start_time") + "\n"
    legacy = "bool await_app_specialization(" not in tail
    if legacy:
        loop = re.search(r"for \(int attempt = 0; attempt < 400 && process_uid\(request.pid\) != request.uid; \+\+attempt\) usleep\(10000\);", tail)
        if not loop:
            raise RuntimeError("Exact legacy production loop missing")
        extracted += "bool await_app_specialization(const NamespaceRequest &request, SharedStatus *status, int timeout_ms = 4000) {\n"
        extracted += loop[0].replace("attempt < 400", "attempt < timeout_ms / 10")
        extracted += "\nreturn process_uid(request.pid) == request.uid && request.start_time && process_start_time(request.pid) == request.start_time;\n}\n"
    else:
        extracted += function(tail, "await_app_specialization")
    (output / "specialization-test-production.inc").write_text(extracted, encoding="utf-8")
    (output / "source.json").write_text(json.dumps({"legacy": legacy, "runtime_sha256": hashlib.sha256(source.encode()).hexdigest(),
        "tail_sha256": hashlib.sha256(tail.encode()).hexdigest()}, indent=2), encoding="utf-8")
    compiler = NATIVE / "build/toolchains/android-ndk-r27d/toolchains/llvm/prebuilt/windows-x86_64/bin/clang++.exe"
    adb = ["adb", "-s", args.serial]
    failures = 0
    for abi, target in (("arm64", "aarch64-linux-android26"), ("armv7", "armv7a-linux-androideabi26")):
        binary = output / ("specialization-wait-" + abi)
        subprocess.run([str(compiler), "--target=" + target, "-std=c++17", "-O2", "-static-libstdc++", "-fPIE", "-pie",
            "-I", str(NATIVE), "-I", str(output), str(NATIVE / "probe/specialization-wait.cpp"), "-o", str(binary)], check=True)
        remote = "/data/local/tmp/na-specialization-wait-20261105-" + abi
        subprocess.run(adb + ["push", str(binary), remote], check=True, capture_output=True, timeout=25)
        try:
            command = "chmod 755 " + remote + " && " + remote
            result = subprocess.run(adb + ["shell", "-T", "su -c " + shlex.quote(command)], capture_output=True, timeout=25)
            (output / (abi + ".log")).write_bytes(result.stdout + result.stderr)
            print(abi, "legacy=" + str(legacy), "exit=" + str(result.returncode), flush=True)
            print(result.stdout.decode("utf-8", "replace"), flush=True)
            failures += result.returncode != 0
        finally:
            subprocess.run(adb + ["shell", "-T", "su -c " + shlex.quote("rm -f " + remote)], check=True, capture_output=True, timeout=10)
    raise SystemExit(1 if failures else 0)


if __name__ == "__main__":
    main()
