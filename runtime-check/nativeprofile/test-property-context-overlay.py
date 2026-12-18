"""Replay the IQ profile against dense property metadata using the production overlay."""
import argparse
import json
from pathlib import Path
import struct
import subprocess

ROOT = Path(__file__).resolve().parent


def metadata_fixture(branches):
    """Build tightly packed AOSP metadata with shared names and repeated typed rules."""
    data = bytearray(24)
    strings = {}

    def allocate(content):
        """Append an aligned object without reserving unused file capacity."""
        offset = len(data)
        data.extend(content)
        data.extend(b"\0" * (-len(data) % 4))
        return offset

    def words(*values):
        """Encode the independently generated little-endian metadata fields."""
        return struct.pack("<" + "I" * len(values), *values)

    def text(value):
        """Intern strings as in a compact source image, without interning rule records."""
        if value not in strings:
            strings[value] = allocate(value.encode() + b"\0")
        return strings[value]

    def rule(name, context, kind):
        """Keep context and type indexes distinct even when names are equal."""
        return allocate(words(text(name), len(name), context, kind))

    def node(name, context, children=(), exact=()):
        """Create a trie node with sorted exact rules and no spare padding."""
        entry = rule(name, context, 0xffffffff)
        entries = [rule(*item) for item in sorted(exact)]
        return allocate(words(entry, len(children), allocate(words(*children)),
                              0, allocate(b""), len(entries), allocate(words(*entries))))

    contexts = [text(name) for name in (
        "u:object_r:default_prop:s0", "u:object_r:build_prop:s0",
        "u:object_r:vendor_prop:s0")]
    context_table = allocate(words(len(contexts), *contexts))
    types = [text(name) for name in ("string", "bool", "int")]
    type_table = allocate(words(len(types), *types))
    children = [node(f"branch{i:04d}", 0xffffffff, exact=[
        ("flag", 2, i % 3), ("name", i % 2, 0),
        ("state", 2, 0), ("version", 2, 0)]) for i in range(branches)]
    children.append(node("ro", 2, exact=[("product.model", 1, 0)]))
    root = node("", 0, children=children)
    data[:24] = words(1, 1, len(data), context_table, type_table, root)
    return bytes(data)


def main():
    """Require dense routing to fit while retaining refusal of irreducible overflow."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=Path("D:/mingw64/bin/g++.exe"))
    parser.add_argument("--output", type=Path, default=ROOT / "build/property-context-overlay-tests")
    parser.add_argument("--captured-info", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    catalog = json.loads((ROOT.parents[1] / "res/nativeprofile/config.json").read_text(encoding="utf-8"))
    profile = catalog["config"]["profiles"]["vivo_v2564a_iqoo15t_kirin9000s_android17"]
    keys = sorted(set(profile.get("properties", {})) | set(profile.get("long_properties", {})))
    key_file = args.output / "iq-keys.txt"
    key_file.write_text("\n".join(keys) + "\n", encoding="utf-8")
    binary = args.output / "property-context-overlay.exe"
    command = [str(args.compiler)]
    if args.compiler.stem.lower() == "zig":
        command.append("c++")
    subprocess.run(command + ["-std=c++17", "-O0", "-static", "-I", str(ROOT),
                             str(ROOT / "probe/property-context-overlay-host.cpp"),
                             "-o", str(binary)], check=True)
    for name, branches, expected in (("dense", 512, "fit"), ("tight", 0, "reject")):
        path = args.output / (name + ".bin")
        path.write_bytes(metadata_fixture(branches))
        subprocess.run([str(binary), str(path), str(key_file), expected], check=True)
    if args.captured_info:
        subprocess.run([str(binary), str(args.captured_info), str(key_file), "fit"], check=True)


if __name__ == "__main__":
    main()
