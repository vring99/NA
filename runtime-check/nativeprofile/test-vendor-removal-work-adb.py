"""Compare production vendor removal semantics and real enumeration work on both Android ABIs."""
import argparse
from pathlib import Path
import shlex
import subprocess

NATIVE = Path(__file__).resolve().parent


def main():
    """Instrument only derivation counts in a disposable header; the installed module stays untouched."""
    parser = argparse.ArgumentParser()
    parser.add_argument("serial")
    parser.add_argument("--label", required=True)
    args = parser.parse_args()
    output = NATIVE / "build/oneplus-nd-timing-20261105" / args.label
    output.mkdir(exist_ok=False)
    source = (NATIVE / "vendor_identity.hpp").read_text(encoding="utf-8")
    legacy = NATIVE / "build/oneplus-nd-timing-20261105/vendor-identity-before.hpp"
    if not legacy.exists():
        legacy.write_text(source, encoding="utf-8")
    observed = source
    for declaration in ("inline VendorPolicy vendor_policy(const Profile &profile) {", "inline VivoPolicy vivo_policy(const Profile &profile) {", "inline NubiaPolicy nubia_policy(const Profile &profile) {"):
        assert observed.count(declaration) == 1
        observed = observed.replace(declaration, declaration + "\n    ++na_test_policy_calls;")
    (output / "vendor-identity-observed.hpp").write_text(observed, encoding="utf-8")
    legacy_text = legacy.read_text(encoding="utf-8").replace("namespace nativeprofile {", "namespace na_legacy { using nativeprofile::Profile; using nativeprofile::set_property;")
    for name in ("vendor_policy", "vivo_policy", "nubia_policy"):
        legacy_text = legacy_text.replace(name + "(", "legacy_" + name + "(")
    (output / "vendor-identity-legacy.hpp").write_text(legacy_text, encoding="utf-8")
    compiler = NATIVE / "build/toolchains/android-ndk-r27d/toolchains/llvm/prebuilt/windows-x86_64/bin/clang++.exe"
    adb = ["adb", "-s", args.serial]
    failures = 0
    for abi, target in (("arm64", "aarch64-linux-android26"), ("armv7", "armv7a-linux-androideabi26")):
        binary = output / abi
        flags = ["--target=" + target, "-std=c++17", "-O2", "-static-libstdc++", "-fPIE", "-pie"]
        if "struct VendorRemovalPolicy" in source:
            flags.append("-DNA_VENDOR_SNAPSHOT")
        subprocess.run([str(compiler), *flags, "-I", str(NATIVE), "-I", str(output), str(NATIVE / "probe/vendor-removal-work.cpp"), "-o", str(binary)], check=True, timeout=90)
        remote = "/data/local/tmp/na-vendor-removal-work-20261105-" + abi
        subprocess.run(adb + ["push", str(binary), remote], check=True, capture_output=True, timeout=20)
        try:
            result = subprocess.run(adb + ["shell", "-T", "su -c " + shlex.quote("chmod 700 " + remote + " && " + remote)], capture_output=True, timeout=25)
            (output / (abi + ".log")).write_bytes(result.stdout + result.stderr)
            print(abi, "exit=" + str(result.returncode), flush=True)
            print(result.stdout.decode("utf-8", "replace"), flush=True)
            failures += result.returncode != 0
        finally:
            subprocess.run(adb + ["shell", "-T", "su -c " + shlex.quote("rm -f " + remote)], check=True, capture_output=True, timeout=10)
    raise SystemExit(1 if failures else 0)


if __name__ == "__main__":
    main()
