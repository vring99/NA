"""Compile and run the production GPU pathname helpers on the cloud worker."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess


def main():
    """Keep compiler diagnostics and normal/sanitized results distinct from device acceptance."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).with_name("gpu-maps-tests.c")
    compiler = shutil.which("clang") or shutil.which("gcc")
    if not compiler:
        raise RuntimeError("No native cloud compiler")
    results = []
    for name, flags in (
        ("normal", ["-O2"]),
        ("sanitized", ["-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]),
    ):
        target = (args.output / name).resolve()
        command = [compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", *flags, str(source), "-o", str(target)]
        build = subprocess.run(command, text=True, capture_output=True)
        (args.output / (name + "-build.log")).write_text(build.stdout + build.stderr)
        build.check_returncode()
        run = subprocess.run([str(target)], text=True, capture_output=True)
        (args.output / (name + ".log")).write_text(run.stdout + run.stderr)
        print(run.stdout + run.stderr, end="", flush=True)
        run.check_returncode()
        results.append({"variant": name, "exit_code": run.returncode, "output": run.stdout.strip()})
    (args.output / "results.json").write_text(json.dumps({
        "results": results, "device_acceptance": False, "source": source.name,
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
