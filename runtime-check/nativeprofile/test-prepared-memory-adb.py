"""Verify real memory preparation on both ABIs without replacing the installed module."""
import argparse
from pathlib import Path
import re
import shlex
import subprocess


def main():
    """Retain failure evidence and remove only the exact temporary executables created by this run."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial")
    parser.add_argument("label")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9-]+", args.label):
        parser.error("Unique lowercase evidence label required")
    native = Path(__file__).resolve().parent
    output = native / "build/oneplus-nd-timing-20261105" / args.label
    output.mkdir(exist_ok=False)
    compiler = native / "build/toolchains/android-ndk-r27d/toolchains/llvm/prebuilt/windows-x86_64/bin/clang++.exe"
    adb = ["adb", "-s", args.serial]
    failures = 0
    for abi, target in [("arm64", "aarch64-linux-android26"), ("armv7", "armv7a-linux-androideabi26")]:
        binary = output / abi
        command = [str(compiler), "--target=" + target, "-std=c++17", "-O2", "-static-libstdc++",
                   "-fno-exceptions", "-DJSON_NOEXCEPTION", "-DNATIVEPROFILE_DEBUG=0",
                   "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections", "-Wl,--wrap=fork"]
        for folder in [native / "runtime", native, native / "third_party/monocypher", native / "third_party/mbedtls/include"]:
            command += ["-I", str(folder)]
        compiled = subprocess.run(command + [str(native / "probe/prepared-memory-device.cpp"), "-o", str(binary), "-llog"],
                                  capture_output=True, timeout=80)
        (output / (abi + "-compile.log")).write_bytes(compiled.stdout + compiled.stderr)
        if compiled.returncode:
            raise RuntimeError(compiled.stderr.decode(errors="replace"))
        remote = "/data/local/tmp/na-prepared-memory-" + args.label + "-" + abi
        subprocess.run(adb + ["push", str(binary), remote], check=True, capture_output=True, timeout=20)
        try:
            payload = "chmod 700 " + remote + " && /data/adb/modules/native_profile/bin/nativeprofile-status-arm64 --web-read | " + remote
            result = subprocess.run(adb + ["shell", "-T", "su -c " + shlex.quote(payload)], capture_output=True, timeout=35)
            (output / (abi + ".log")).write_bytes(result.stdout + result.stderr + ("exit=" + str(result.returncode) + "\n").encode())
            print(abi, result.stdout.decode(errors="replace"), "exit=" + str(result.returncode), flush=True)
            failures += bool(result.returncode)
        finally:
            subprocess.run(adb + ["shell", "-T", "su -c " + shlex.quote("rm -f " + remote)],
                           check=True, capture_output=True, timeout=10)
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
