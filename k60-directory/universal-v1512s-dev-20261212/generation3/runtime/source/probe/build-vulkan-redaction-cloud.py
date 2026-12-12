"""Compile metadata boundary regressions on Linux without presenting them as device acceptance."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]


def execute(command, log):
    """Retain exact compiler/runtime diagnostics and fail before any unsuccessful result can be accepted."""
    result = subprocess.run([str(value) for value in command], capture_output=True, text=True)
    log.write_text(result.stdout + result.stderr, encoding="utf-8")
    if result.returncode:
        print(result.stdout + result.stderr, flush=True)
        raise RuntimeError("Vulkan policy regression failed: " + log.name)
    return result.stdout


def main():
    """Use the pinned NDK's public Vulkan declarations with the host compiler and compile both real Android ABIs."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ndk", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if sys.platform != "linux":
        raise SystemExit("Vulkan C++ compilation is performed only on the authorized Linux cloud runner")
    args.output.mkdir(parents=True, exist_ok=False)
    toolchain = args.ndk / "toolchains/llvm/prebuilt/linux-x86_64"
    include = args.output / "include"
    include.mkdir()
    public = toolchain / "sysroot/usr/include"
    for name in ("vulkan", "vk_video"):
        if (public / name).is_dir():
            shutil.copytree(public / name, include / name)
    executable = args.output / "policy-host"
    source = ROOT / "probe/vulkan-redaction-policy-host.cpp"
    execute(["g++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
             "-I", include, source, "-o", executable], args.output / "host-build.log")
    print(execute([executable], args.output / "host-result.log"), end="", flush=True)
    for label, target in (("arm64", "aarch64-linux-android26"), ("armv7", "armv7a-linux-androideabi26")):
        execute([toolchain / "bin/clang++", "--target=" + target, "-std=c++17", "-O2",
                 "-Wall", "-Wextra", "-Werror", "-static-libstdc++",
                 source, "-o", args.output / ("policy-" + label)], args.output / (label + "-build.log"))
    (args.output / "scope.json").write_text(json.dumps({
        "cloud_host_policy_executed": True, "android_abis_compiled": ["arm64", "armv7"],
        "live_GPU_tested": False, "ART_tested": False, "production_installed": False,
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
