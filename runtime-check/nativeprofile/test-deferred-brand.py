"""Check production startup selection and the exact Java-to-DEX source binding."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import zlib

ROOT = Path(__file__).resolve().parent


def main():
    """Run the real native policies and reject stale generated Java bytecode; this is not an ART/UI acceptance test."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=Path("D:/mingw64/bin/g++.exe"))
    args = parser.parse_args()
    header = (ROOT / "runtime/deferred-brand-dex.hpp").read_text(encoding="utf-8")
    record = json.loads(header.splitlines()[2][3:])
    source = ROOT / "brand-startup/src/io/nativeprofile/startup/DeferredBrand.java"
    assert hashlib.sha256(source.read_bytes()).hexdigest() == record["java_sha256"], "Stale embedded Java source"
    data = bytes(int(value, 16) for value in re.findall(r"0x([0-9a-f]{2})", header))
    assert len(data) == record["dex_bytes"] and data.startswith(b"dex\n")
    assert hashlib.sha256(data).hexdigest() == record["dex_sha256"]
    assert int.from_bytes(data[8:12], "little") == zlib.adler32(data[12:])
    assert data[12:32] == hashlib.sha1(data[32:]).digest()
    output = ROOT / "build/deferred-brand-tests"
    output.mkdir(parents=True, exist_ok=True)
    executable = output / "selection.exe"
    subprocess.run([str(args.compiler), "-std=c++17", "-O0", "-static", "-I", str(ROOT),
                    str(ROOT / "probe/deferred-brand-selection.cpp"), "-o", str(executable)], check=True)
    subprocess.run([str(executable)], check=True)
    print("PASS embedded DEX matches the exact public Java source")


if __name__ == "__main__":
    main()
