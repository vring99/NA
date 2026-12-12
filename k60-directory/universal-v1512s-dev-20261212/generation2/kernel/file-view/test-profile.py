"""Compile and run real profile-selection regressions on an explicitly selected Android device."""
import argparse
import pathlib
import subprocess

NATIVE = pathlib.Path(__file__).resolve().parents[1]


def main():
    """Use only this test executable; never read or modify the phone's installed configuration."""
    parser = argparse.ArgumentParser()
    parser.add_argument("serial")
    parser.add_argument("label")
    arguments = parser.parse_args()
    output = NATIVE / "build" / "mountless-view" / arguments.label
    output.mkdir(exist_ok=False)
    compiler = NATIVE / "build/toolchains/android-ndk-r27d/toolchains/llvm/prebuilt/windows-x86_64/bin/clang++.exe"
    binary = output / "profile-tests"
    subprocess.run([str(compiler), "--target=aarch64-linux-android26", "-std=c++17", "-O1",
                    "-static-libstdc++", "-I", str(NATIVE / "runtime"), "-I", str(NATIVE), str(NATIVE / "file-view/profile_tests.cpp"),
                    "-o", str(binary)], check=True)
    remote = "/data/local/tmp/na-file-view-profile-test"
    adb = ["adb", "-s", arguments.serial]
    subprocess.run(adb + ["push", str(binary), remote], check=True, timeout=30)
    try:
        result = subprocess.run(adb + ["shell", "-T", "chmod 700 " + remote + " && " + remote],
                                capture_output=True, text=True, timeout=30)
        (output / "result.log").write_text("exit=" + str(result.returncode) + "\n" + result.stdout + result.stderr,
                                         encoding="utf-8")
        print(result.stdout + result.stderr, end="")
        return result.returncode
    finally:
        subprocess.run(adb + ["shell", "rm", "-f", remote], check=True, timeout=15)


if __name__ == "__main__":
    raise SystemExit(main())
