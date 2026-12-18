"""Run bounded immutable-generation regressions on both ABIs without changing installed configuration."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess


def main():
    """Compile the real implementation, mutate only a private source mount, and verify original device state."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial")
    parser.add_argument("label")
    args = parser.parse_args()
    if not re.fullmatch("[a-z0-9-]{1,48}", args.label):
        parser.error("Unique lowercase evidence label required")
    native = Path(__file__).resolve().parent
    output = native / "build/stage-transaction-20261106" / args.label
    output.mkdir(exist_ok=False)
    compiler = native / "build/toolchains/android-ndk-r27d/toolchains/llvm/prebuilt/windows-x86_64/bin/clang++.exe"
    adb = ["adb", "-s", args.serial]

    def root(command):
        """Keep the current encrypted config in a device-local pipe and propagate failures."""
        return subprocess.run(adb + ["shell", "-T", "su -c " + shlex.quote(command)], capture_output=True, timeout=40)

    state = ("sha256sum /data/nativeprofile-state/config.enc /data/nativeprofile-state/config.key "
             "/data/nativeprofile-state/overrides.enc /data/adb/modules/native_profile/.version "
             "/data/adb/modules/native_profile/zygisk/arm64-v8a.so /data/adb/modules/native_profile/zygisk/armeabi-v7a.so; "
             "wc -l /proc/susfs_open_redirect")
    before = root(state)
    before.check_returncode()
    (output / "state-before.txt").write_bytes(before.stdout)
    records = []
    for abi, target in (("arm64", "aarch64-linux-android26"), ("armv7", "armv7a-linux-androideabi26")):
        binary = output / abi
        command = [str(compiler), "--target=" + target, "-std=c++17", "-O2", "-static-libstdc++", "-fno-exceptions",
                   "-DJSON_NOEXCEPTION", "-DNATIVEPROFILE_DEBUG=0", "-ffunction-sections", "-fdata-sections",
                   "-Wl,--gc-sections", "-Wl,--wrap=pthread_create", "-Wl,--wrap=ioctl"]
        for folder in (native / "runtime", native, native / "third_party/monocypher", native / "third_party/mbedtls/include"):
            command += ["-I", str(folder)]
        command += [str(native / "probe/prepared-refresh-device.cpp"), "-o", str(binary), "-llog"]
        compiled = subprocess.run(command, capture_output=True, timeout=90)
        (output / (abi + "-compile.log")).write_bytes(compiled.stdout + compiled.stderr)
        compiled.check_returncode()
        remote = "/data/local/tmp/na-prepared-refresh-" + args.label + "-" + abi
        root("test ! -e " + remote).check_returncode()
        subprocess.run(adb + ["push", str(binary), remote], check=True, capture_output=True, timeout=30)
        try:
            result = root("chmod 700 " + remote + " && /data/adb/modules/native_profile/bin/nativeprofile-status-arm64 --web-read | " + remote)
            (output / (abi + ".log")).write_bytes(result.stdout + result.stderr)
            text = result.stdout.decode(errors="replace")
            summary = re.search(r"RESULT checks=(\d+) failures=(\d+).*", text)
            print(abi, summary[0] if summary else text, flush=True)
            result.check_returncode()
            assert summary and int(summary[1]) >= 20 and summary[2] == "0" and "FAIL " not in text
            records.append({"abi": abi, "checks": int(summary[1]), "sha256": hashlib.sha256(binary.read_bytes()).hexdigest(), "argv": command})
        finally:
            root("rm -f " + remote).check_returncode()
    after = root(state)
    after.check_returncode()
    (output / "state-after.txt").write_bytes(after.stdout)
    assert before.stdout == after.stdout, "Installed state or CPU rule count changed"
    (output / "result.json").write_text(json.dumps({"targets": records, "state_unchanged": True}, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
