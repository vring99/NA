"""Compile the production CPU validator and check original catalog bytes without Android or test hooks."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
CATALOG = ROOT.parents[1] / "res/nativeprofile/config.json"
ORIGINALS = {
    "kirin_9030s": (3235, "70c80400de9dcab501616d45e6c1529582cc680240ab8a983dbf439c306f193a"),
    "kirin9000s_bra_al00": (2776, "92b1d0aec0984c24fb0a39231651c2cdde56537d15387600f3b613ffac2f5912"),
    "mt6993_v2564a": (4048, "2ca3134daa9a451e124a069247dacb103e96e7469185111a821f03372d72ddbe"),
}


def main():
    """Verify real captured bytes and exercise production acceptance, immutability and malformed-input rejection."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default=shutil.which("g++") or shutil.which("clang++") or "D:/mingw64/bin/g++.exe")
    args = parser.parse_args()
    fixture = r'''
#include "cpu_data.hpp"
#include "json.hpp"
#include <cstdio>
#include <fstream>
#include <iterator>
#include <vector>
unsigned checks = 0, failures = 0;
/** Retain each failed contract instead of allowing subsequent checks to replace its outcome. */
void check(bool success, const char *label) {
    ++checks;
    if (!success) { ++failures; std::fprintf(stderr, "FAIL %s\n", label); }
}
/** Apply the actual inline validator and confirm it never rewrites the captured text. */
void validate(const std::string &bytes, bool expected) {
    const std::string before = bytes;
    check(nativeprofile::valid_cpu_data(bytes) == expected, expected ? "valid CPU text accepted" : "invalid CPU text rejected");
    check(bytes == before, "original bytes retained");
}
/** Exercise new raw and legacy text, bounds, incomplete input and every CPU entry in the actual catalog. */
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    const std::string base = "processor\t: 0\nCPU architecture: 8\nCPU implementer\t: 0x41\n";
    const std::string raw = base + std::string(128 - base.size(), '\n');
    validate(raw, true);
    validate(raw + "Hardware\t: legacy\n", true);
    validate(raw + std::string(65536 - raw.size(), '\n'), true);
    validate("", false);
    validate(raw.substr(0, 127), false);
    validate(raw + std::string(65537 - raw.size(), '\n'), false);
    validate(raw + std::string(1, '\0'), false);
    for (const char *marker : {"processor\t: 0", "CPU architecture: 8", "CPU implementer\t: 0x"}) {
        std::string broken = raw;
        broken[broken.find(marker)] = '?';
        validate(broken, false);
    }
    std::ifstream stream(argv[1], std::ios::binary);
    check(stream.good(), "actual catalog opened");
    const std::string text{std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
    auto catalog = nlohmann::ordered_json::parse(text);
    for (const auto &entry : catalog.at("cpu")) validate(entry.get<std::string>(), true);
    std::printf("CPU data checks=%u failures=%u\n", checks, failures);
    return failures ? 1 : 0;
}
'''
    with tempfile.TemporaryDirectory(prefix="na-original-cpu-") as temporary:
        folder = Path(temporary)
        source, executable = folder / "fixture.cpp", folder / "fixture.exe"
        source.write_text(fixture, encoding="utf-8")
        subprocess.run([args.compiler, "-std=c++17", "-O2", "-static", "-Wall", "-Wextra", "-Werror",
                        "-I", str(ROOT), str(source), "-o", str(executable)], check=True)
        result = subprocess.run([str(executable), str(CATALOG)])
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    failures = 0
    for name, (size, digest) in ORIGINALS.items():
        data = catalog["cpu"][name].encode("utf-8")
        if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
            print("FAIL CPU catalog differs from original capture:", name)
            failures += 1
    return 1 if result.returncode or failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
