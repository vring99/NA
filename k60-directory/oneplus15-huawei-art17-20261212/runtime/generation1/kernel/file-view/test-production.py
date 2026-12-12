"""Exercise the production file-view client on one selected phone; config stays in a phone-local pipe."""
import argparse
import pathlib
import re
import shlex
import subprocess

NATIVE = pathlib.Path(__file__).resolve().parents[1]


# Exercise production preparation and app reads, keeping injected faults inside the disposable executable.
def main():
    """Compile the reviewed runtime probe and retain real results under an exclusive evidence label."""
    parser = argparse.ArgumentParser()
    parser.add_argument("serial")
    parser.add_argument("label")
    faults = parser.add_mutually_exclusive_group()
    faults.add_argument("--capture-fault", action="store_true", help="Inject one transient source-open failure in the test executable only")
    faults.add_argument("--persistent-capture-fault", action="store_true", help="Require persistent source failures to reject a generation within the retry bound")
    faults.add_argument("--unmodified-enumeration-fault", action="store_true", help="Deny unrelated area enumeration while retaining all selected-file checks")
    faults.add_argument("--legacy-preparation", action="store_true", help="Verify the complete-directory fallback when the optional backend is absent")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9-]+", args.label):
        parser.error("Unique lowercase evidence label required")
    output = NATIVE / "build/mountless-view" / args.label
    output.mkdir(exist_ok=False)
    compiler = NATIVE / "build/toolchains/android-ndk-r27d/toolchains/llvm/prebuilt/windows-x86_64/bin/clang++.exe"
    flags = ["--target=aarch64-linux-android26", "-std=c++17", "-O1", "-static-libstdc++", "-fno-exceptions",
             "-DJSON_NOEXCEPTION", "-DNATIVEPROFILE_DEBUG=0", "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections"]
    for directory in [NATIVE / "runtime", NATIVE, NATIVE / "third_party/monocypher", NATIVE / "third_party/mbedtls/include"]:
        flags.extend(["-I", str(directory)])
    binary = output / "production-gate"
    source = NATIVE / ("file-view/legacy-preparation.cpp" if args.legacy_preparation else
                      "file-view/preparation-scope-fault.cpp" if args.unmodified_enumeration_fault else
                      "file-view/capture-fault.cpp" if args.capture_fault or args.persistent_capture_fault else "file-view/production-gate.cpp")
    if args.capture_fault or args.persistent_capture_fault:
        flags.append("-Wl,--wrap=open")
    if args.persistent_capture_fault:
        flags.append("-DNA_TEST_CAPTURE_PERSISTENT")
    if args.unmodified_enumeration_fault:
        flags.append("-Wl,--wrap=opendir")
    if args.legacy_preparation:
        flags.append("-Wl,--wrap=access")
    compiled = subprocess.run([str(compiler), *flags, str(source), "-o", str(binary), "-llog"], capture_output=True, timeout=90)
    (output / "compile.log").write_bytes(compiled.stdout + compiled.stderr)
    if compiled.returncode:
        raise RuntimeError(compiled.stderr.decode("utf-8", "replace"))
    adb = ["adb", "-s", args.serial]
    pid = subprocess.check_output(adb + ["shell", "pidof", "com.liuzh.deviceinfo"], text=True, timeout=15).split()[0]
    remote = "/data/local/tmp/na-file-view-production-gate"
    subprocess.run(adb + ["push", str(binary), remote], check=True, timeout=30)
    try:
        command = "chmod 700 " + remote + " && /data/adb/modules/native_profile/bin/nativeprofile-status-arm64 --web-read | " + remote + " " + pid
        result = subprocess.run(adb + ["shell", "-T", "su -c " + shlex.quote(command)], capture_output=True, timeout=50)
        (output / "result.log").write_bytes(result.stdout + result.stderr + ("\nexit=" + str(result.returncode) + "\n").encode())
        print((result.stdout + result.stderr).decode("utf-8", "replace"), end="")
        return result.returncode
    finally:
        subprocess.run(adb + ["shell", "rm", "-f", remote], check=True, timeout=15)


if __name__ == "__main__":
    raise SystemExit(main())
