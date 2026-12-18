"""Connect the production C++ boot-plan producer to the actual shell parser; never load a kernel module."""
import argparse
import copy
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent


def config(cpu=False, directory=False):
    """Supply a valid independent model/CPU fixture without reading or changing a phone configuration."""
    profile = {"properties": {"ro.product.model": "Protocol fixture"}, "cpu": "fixture_cpu" if cpu else ""}
    if directory:
        profile["cpu_sysfs"] = {"online": "0-7\n"}
    return {"schema": 1, "enabled": True, "profiles": {"p": profile},
            "targets": [{"package": "com.example.protocol", "profile": "p"}]}


def execute(arguments, log, **kwargs):
    """Keep real compiler/producer diagnostics and preserve their exit status."""
    result = subprocess.run([str(a) for a in arguments], capture_output=True, timeout=90, **kwargs)
    log.write_bytes(result.stdout + result.stderr)
    return result


def consume(plan, name, output, bash, expected, failure=False):
    """Pass exact produced bytes to the unchanged loader boundary and check authorization and feature values."""
    payload = output / (name + ".plan")
    payload.write_bytes(plan)
    environment = dict(os.environ, NP_WIRE_PARSER=(ROOT / "module/kernel-modules.sh").as_posix(),
                       NP_WIRE_STATUS=(output / "status-fixture.sh").as_posix(),
                       NP_WIRE_FILE=payload.as_posix(), NP_WIRE_FAIL="1" if failure else "0")
    result = execute([bash, "-c", '. "$NP_WIRE_PARSER"; NP_ID_STATUS="$NP_WIRE_STATUS"; np_load_backend_plan'],
                     output / (name + "-parser.log"), cwd=output, env=environment)
    if expected is None:
        assert result.returncode != 0, name + ": invalid requirements authorized loading"
        assert b"backend_plan_invalid" in result.stdout or b"backend_plan_unavailable" in result.stdout, name
    else:
        cpu, view, directory = expected
        wanted = f"backend_plan cpu={cpu} file_view={view} cpu_directory={directory}\n".encode()
        assert result.returncode == 0 and result.stdout == wanted, (
            name, result.returncode, result.stdout.decode(errors="replace"), result.stderr.decode(errors="replace"))
    assert not (output / "wire-injection").exists(), "shell content was executed"
    return {"case": name, "accepted": result.returncode == 0, "expected": expected}


def main():
    """Exercise valid production selections, unavailable producers and malformed/dependent field rejections."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--compiler", default="D:/mingw64/bin/g++.exe" if os.name == "nt" else "g++")
    parser.add_argument("--bash", default="C:/Program Files/Git/bin/bash.exe" if os.name == "nt" else "bash")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    (output / "status-fixture.sh").write_text(
        '#!/bin/sh\n[ "$NP_WIRE_FAIL" = 0 ] || exit 7\ncat "$NP_WIRE_FILE"\n', encoding="utf-8", newline="\n")
    (output / "status-fixture.sh").chmod(0o755)
    binary = output / ("producer.exe" if os.name == "nt" else "producer")
    built = execute([args.compiler, "-std=c++17", "-O1", "-Wall", "-Wextra", "-Werror",
                     *(["-static"] if os.name == "nt" else []), "-I", ROOT,
                     ROOT / "probe/backend-plan-wire-host.cpp", "-o", binary], output / "compile.log")
    assert built.returncode == 0, (output / "compile.log").read_text(errors="replace")
    scenarios = []
    off = config(True); off["enabled"] = False
    scenarios.append(("disabled", off, (0, 0, 0)))
    scenarios.append(("model", config(), (0, 1, 0)))
    scenarios.append(("model-cpu", config(True), (1, 1, 0)))
    scenarios.append(("model-cpu-directory", config(True, True), (1, 1, 1)))
    off = config(True); off["cpu_enabled"] = False
    scenarios.append(("cpu-off", off, (0, 1, 0)))
    off = config(True); off["profiles"]["p"]["cpu_enabled"] = False
    scenarios.append(("profile-cpu-off", off, (0, 1, 0)))
    off = config(True); off["targets"][0]["enabled"] = False
    scenarios.append(("target-off", off, (0, 0, 0)))
    off = config(True); off["targets"] = []
    scenarios.append(("no-targets", off, (0, 0, 0)))
    rows = []
    good = b""
    for name, document, expected in scenarios:
        produced = execute([binary], output / (name + "-producer.log"),
                           input=json.dumps(document).encode("utf-8"))
        assert produced.returncode == 0, name
        assert b"\r" not in produced.stdout and b"gpu=" not in produced.stdout, name
        rows.append(consume(produced.stdout, name, output, args.bash, expected))
        if name == "model-cpu":
            good = produced.stdout
    invalid_document = execute([binary], output / "invalid-document-producer.log", input=b"{}")
    assert invalid_document.returncode != 0 and not invalid_document.stdout, "invalid config emitted a plan"
    malformed = {
        "empty": b"",
        "missing-version": good.replace(b"backend_plan=3\n", b""),
        "missing-cpu": good.replace(b"cpu=1\n", b""),
        "missing-view": good.replace(b"file_view=1\n", b""),
        "missing-directory": good.replace(b"cpu_directory=0\n", b""),
        "duplicate-cpu": good + b"cpu=1\n",
        "unknown-field": good + b"unknown=1\n",
        "retired-field": good + b"gpu=0\n",
        "old-protocol": good.replace(b"backend_plan=3\n", b"backend_plan=2\n"),
        "invalid-cpu": good.replace(b"cpu=1\n", b"cpu=2\n"),
        "cpu-without-view": good.replace(b"file_view=1\n", b"file_view=0\n"),
        "directory-without-cpu": good.replace(b"cpu=1\n", b"cpu=0\n").replace(b"cpu_directory=0\n", b"cpu_directory=1\n"),
        "shell-content": good.replace(b"cpu=1\n", b"cpu=$(touch wire-injection)\n"),
    }
    for name, data in malformed.items():
        rows.append(consume(data, name, output, args.bash, None))
    rows.append(consume(good, "unavailable", output, args.bash, None, failure=True))
    report = {"passed": len(rows) + 1, "production_selections": len(scenarios),
              "rejections": len(malformed) + 2, "kernel_loaded": False, "phone_contacted": False, "cases": rows}
    (output / "receipt.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"PASS backend-plan contract: {len(scenarios)} production selections, {len(malformed) + 2} rejection controls")


if __name__ == "__main__":
    main()
