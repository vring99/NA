"""Validate real property grouping and unsupported/partial-query fallbacks on the selected phone."""
import argparse
from pathlib import Path
import shlex
import subprocess


def main():
    """Compile both ABIs, pass configuration through a root pipe and clean the disposable device executables."""
    parser = argparse.ArgumentParser()
    parser.add_argument("serial")
    parser.add_argument("--label", required=True)
    args = parser.parse_args()
    native = Path(__file__).resolve().parent
    output = native / "build/oneplus-nd-timing-20261105" / args.label
    output.mkdir(exist_ok=False)
    compiler = native / "build/toolchains/android-ndk-r27d/toolchains/llvm/prebuilt/windows-x86_64/bin/clang++.exe"
    adb = ["adb", "-s", args.serial]
    failures = 0
    for abi, target in (("arm64", "aarch64-linux-android26"), ("armv7", "armv7a-linux-androideabi26")):
        binary = output / abi
        command = [str(compiler), "--target=" + target, "-std=c++17", "-O2", "-static-libstdc++", "-fno-exceptions", "-DJSON_NOEXCEPTION", "-DNATIVEPROFILE_DEBUG=0", "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections", "-Wl,--wrap=fopen", "-Wl,--wrap=ioctl"]
        for folder in (native / "runtime", native, native / "third_party/monocypher", native / "third_party/mbedtls/include"):
            command += ["-I", str(folder)]
        result = subprocess.run(command + [str(native / "probe/property-query-device.cpp"), "-o", str(binary), "-llog"], capture_output=True, timeout=80)
        (output / (abi + "-compile.log")).write_bytes(result.stdout + result.stderr)
        if result.returncode:
            raise RuntimeError(result.stderr.decode(errors="replace"))
        remote = "/data/local/tmp/na-property-query-" + abi
        subprocess.run(adb + ["push", str(binary), remote], check=True, capture_output=True, timeout=20)
        try:
            payload = "chmod 700 " + remote + " && /data/adb/modules/native_profile/bin/nativeprofile-status-arm64 --web-read | " + remote
            result = subprocess.run(adb + ["shell", "-T", "su -c " + shlex.quote(payload)], capture_output=True, timeout=30)
            (output / (abi + ".log")).write_bytes(result.stdout + result.stderr)
            print(abi, "exit=", result.returncode, result.stdout.decode(errors="replace"), flush=True)
            failures += bool(result.returncode)
        finally:
            subprocess.run(adb + ["shell", "-T", "su -c " + shlex.quote("rm -f " + remote)], check=True, capture_output=True, timeout=15)
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
