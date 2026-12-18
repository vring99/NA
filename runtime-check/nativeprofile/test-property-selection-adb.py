"""Check selective remapping through real file-view setup, app reads, and rollback on both ABIs."""
import argparse
from pathlib import Path
import shlex
import subprocess


def main():
    """Keep encrypted state intact, reuse the readiness fixture, and remove each temporary executable."""
    parser = argparse.ArgumentParser()
    parser.add_argument("serial")
    parser.add_argument("--label", required=True)
    parser.add_argument("--identity-package", default="com.liuzh.deviceinfo")
    parser.add_argument("--modes", nargs="+", type=int, choices=range(4), default=list(range(4)))
    args = parser.parse_args()
    native = Path(__file__).resolve().parent
    output = native / "build/oneplus-nd-timing-20261105" / args.label
    output.mkdir(exist_ok=False)
    compiler = native / "build/toolchains/android-ndk-r27d/toolchains/llvm/prebuilt/windows-x86_64/bin/clang++.exe"
    adb = ["adb", "-s", args.serial]

    def root(command):
        """Keep the complete root command one ADB argument; return bytes to avoid Windows code-page errors."""
        return subprocess.run(adb + ["shell", "-T", "su -c " + shlex.quote(command)], capture_output=True, timeout=45)

    state_command = "sha256sum /data/nativeprofile-state/config.enc /data/nativeprofile-state/config.key /data/nativeprofile-state/overrides.enc"
    before = root(state_command)
    before.check_returncode()
    pid = subprocess.check_output(adb + ["shell", "pidof", args.identity_package], timeout=10).decode().split()[0]
    failures = 0
    try:
        for abi, target in (("arm64", "aarch64-linux-android26"), ("armv7", "armv7a-linux-androideabi26")):
            binary = output / abi
            command = [str(compiler), "--target=" + target, "-std=c++17", "-O2", "-static-libstdc++", "-fno-exceptions",
                       "-DJSON_NOEXCEPTION", "-DNATIVEPROFILE_DEBUG=0", "-DNA_TEST_MAPPING_SELECTION",
                       "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections", "-fPIE", "-pie"]
            for directory in (native / "runtime", native, native / "third_party/monocypher", native / "third_party/mbedtls/include"):
                command += ["-I", str(directory)]
            result = subprocess.run(command + [str(native / "probe/file-view-readiness-device.cpp"), "-o", str(binary), "-llog"], capture_output=True, timeout=80)
            (output / (abi + "-compile.log")).write_bytes(result.stdout + result.stderr)
            if result.returncode:
                raise RuntimeError(result.stderr.decode(errors="replace"))
            remote = "/data/local/tmp/na-property-selection-" + abi
            subprocess.run(adb + ["push", str(binary), remote], check=True, capture_output=True, timeout=15)
            try:
                for mode in args.modes:
                    result = root("chmod 700 " + remote + " && /data/adb/modules/native_profile/bin/nativeprofile-status-arm64 --web-read | " + remote + " " + pid + " " + str(mode))
                    (output / (abi + "-" + str(mode) + ".log")).write_bytes(result.stdout + result.stderr + ("exit=" + str(result.returncode) + "\n").encode())
                    print(abi, mode, "exit=", result.returncode, flush=True)
                    print("\n".join(line for line in result.stdout.decode(errors="replace").splitlines() if line.startswith(("PERF", "SELECTION", "FAIL", "RESULT"))), flush=True)
                    failures += bool(result.returncode)
            finally:
                root("rm -f " + remote).check_returncode()
    finally:
        after = root(state_command)
        after.check_returncode()
        assert before.stdout == after.stdout, "Encrypted state changed during disposable reader tests"
        (output / "state-check.txt").write_text("encrypted_state_unchanged=true\n", encoding="utf-8")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
