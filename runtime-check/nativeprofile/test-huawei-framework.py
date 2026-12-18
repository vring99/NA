"""Verify public DEX provenance and run production selection checks only on the cloud compiler."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zlib


ROOT = Path(__file__).resolve().parent


def verify_inputs():
    """Bind the embedded DEX to the public Java closure and validate its complete checksum and SHA1 header."""
    header = (ROOT / "runtime/huawei-framework-dex.hpp").read_text(encoding="utf-8")
    record = json.loads(header.splitlines()[2][3:])
    data = bytes(int(value, 16) for value in re.findall(r"0x([0-9a-f]{2})", header))
    assert data.startswith(b"dex\n") and len(data) == record["dex_bytes"] < 65536
    assert hashlib.sha256(data).hexdigest() == record["dex_sha256"]
    assert int.from_bytes(data[8:12], "little") == zlib.adler32(data[12:])
    assert data[12:32] == hashlib.sha1(data[32:]).digest()
    for name, expected in record["java_sources"].items():
        assert hashlib.sha256((ROOT / "huawei-framework" / name).read_bytes()).hexdigest() == expected
    assert hashlib.sha256((ROOT / "huawei-framework/build-cloud.py").read_bytes()).hexdigest() == record["builder_sha256"]
    assert record["defined_classes"] == sorted((
        "Lcom/huawei/system/BuildEx;", "Lcom/huawei/android/os/BuildEx;",
        "Lcom/huawei/android/os/BuildEx$VERSION;", "Lio/nativeprofile/framework/CapturedClasses;",
    ))
    tests = record["initialization_tests"]
    assert set(tests) == {"tests/MetadataInitializationTest.java"}
    for name, expected in tests.items():
        assert hashlib.sha256((ROOT / "huawei-framework" / name).read_bytes()).hexdigest() == expected
    for descriptor in (b"Lcom/huawei/system/BuildEx;", b"Lcom/huawei/android/os/BuildEx;",
                       b"Lcom/huawei/android/os/BuildEx$VERSION;",
                       b"Lio/nativeprofile/framework/CapturedClasses;"):
        assert descriptor in data
    print("PASS Huawei DEX public sources, exact embedded bytes and integrity", flush=True)
    return record


def main():
    """Allow source/integrity checks locally, while all C++ compilation remains on the Linux cloud runner."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path)
    args = parser.parse_args()
    verify_inputs()
    if args.compiler is None:
        return
    if sys.platform != "linux":
        raise SystemExit("Production selection binaries are compiled only on the authorized cloud runner")
    with tempfile.TemporaryDirectory(prefix="na-huawei-host-") as temporary:
        image = Path(temporary) / "selection"
        subprocess.run([str(args.compiler), "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                        "-I", str(ROOT), str(ROOT / "probe/huawei-framework-selection.cpp"),
                        "-o", str(image)], check=True)
        subprocess.run([str(image)], check=True)


if __name__ == "__main__":
    main()
