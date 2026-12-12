"""Compile isolated protocol tests without installing, running or packaging a module."""
import argparse
import hashlib
import json
import pathlib
import subprocess


def digest(path):
    """Record the exact file bytes used by this compiler invocation."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    """Build both Android clients from a supplied snapshot and retain complete provenance."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True, type=pathlib.Path)
    parser.add_argument("--source-root", required=True, type=pathlib.Path)
    parser.add_argument("--output", required=True, type=pathlib.Path)
    args = parser.parse_args()
    root = args.source_root.resolve(strict=True)
    compiler = args.compiler.resolve(strict=True)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    names = ["file-view/stage-client-tests.cpp", "runtime/file-view.hpp",
             "file-view/na_file_view_protocol.h", "file-view/cpu-path.h", "file-view/build-stage-tests.py"]
    inputs = {name: digest(root / name) for name in names}
    version = subprocess.run([str(compiler), "--version"], capture_output=True, timeout=30)
    (output / "compiler.txt").write_bytes(version.stdout + version.stderr)
    if version.returncode:
        raise SystemExit(version.returncode)
    report = {"source_root": str(root), "input_sha256": inputs, "targets": []}
    for abi, target in [("arm64", "aarch64-linux-android26"), ("armv7", "armv7a-linux-androideabi26")]:
        binary = output / ("stage-client-tests-" + abi)
        command = [str(compiler), "--target=" + target, "-std=c++17", "-O1", "-static-libstdc++",
                   "-Wall", "-Wextra", "-Werror", "-ffunction-sections", "-fdata-sections",
                   "-Wl,--gc-sections", "-Wl,--wrap=open", "-Wl,--wrap=fstat",
                   "-Wl,--wrap=close", "-Wl,--wrap=ioctl", "-Wl,--wrap=syscall", "-Wl,--wrap=fcntl",
                   str(root / names[0]), "-o", str(binary)]
        compiled = subprocess.run(command, capture_output=True, timeout=120)
        (output / (abi + ".stdout.log")).write_bytes(compiled.stdout)
        (output / (abi + ".stderr.log")).write_bytes(compiled.stderr)
        report["targets"].append({"abi": abi, "command": command, "exit_code": compiled.returncode,
                                  "binary": str(binary),
                                  "sha256": digest(binary) if compiled.returncode == 0 and binary.is_file() else None})
        (output / "compile-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if any(digest(root / name) != expected for name, expected in inputs.items()):
        raise RuntimeError("Source changed while compiling; reject these outputs")
    return int(any(item["exit_code"] != 0 for item in report["targets"]))


if __name__ == "__main__":
    raise SystemExit(main())
