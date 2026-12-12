"""Build the independent Huawei framework measurement APK on the Linux cloud runner only."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import struct
import sys
import zipfile

ROOT = Path(__file__).resolve().parent


def dex_classes(data):
    """Decode actual class definitions so compile-only vendor stubs cannot enter the measurement APK."""
    strings_size, strings_offset = struct.unpack_from("<II", data, 56)
    types_size, types_offset = struct.unpack_from("<II", data, 64)
    classes_size, classes_offset = struct.unpack_from("<II", data, 96)
    strings = []
    for index in range(strings_size):
        offset = struct.unpack_from("<I", data, strings_offset + index * 4)[0]
        for _ in range(5):
            byte = data[offset]
            offset += 1
            if byte < 128:
                break
        else:
            raise ValueError("Invalid DEX string length")
        strings.append(data[offset:data.index(b"\0", offset)].decode("utf-8"))
    types = [struct.unpack_from("<I", data, types_offset + index * 4)[0] for index in range(types_size)]
    result = [strings[types[struct.unpack_from("<I", data, classes_offset + index * 32)[0]]]
              for index in range(classes_size)]
    assert result and all(name.startswith("Lio/nativeprofile/hwframeworkfixture/") for name in result)
    assert not any(name.startswith("Lcom/huawei/") for name in result)
    return result


def run(command, log):
    """Keep exact compiler output and fail before packaging any incomplete measurement program."""
    result = subprocess.run([str(value) for value in command], capture_output=True, text=True)
    log.write_text(result.stdout + result.stderr, encoding="utf-8")
    if result.returncode:
        print(result.stdout + result.stderr, flush=True)
        raise RuntimeError("Cloud fixture build failed: " + log.name)


def main():
    """Compile both ABIs and Java, preserve Android resource storage rules, then sign and verify the new APK."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--sdk", type=Path, required=True)
    parser.add_argument("--ndk", type=Path, required=True)
    parser.add_argument("--jdk", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if sys.platform != "linux":
        raise SystemExit("This measurement fixture is built only on the authorized Linux cloud runner")
    output = args.output.resolve()
    if output.exists():
        raise RuntimeError("Use a fresh cloud output directory")
    output.mkdir(parents=True)
    sdk = args.sdk.resolve()
    tools = sdk / "build-tools/36.0.0"
    android = sdk / "platforms/android-35/android.jar"
    jdk = args.jdk.resolve() / "bin"
    toolchain = args.ndk.resolve() / "toolchains/llvm/prebuilt/linux-x86_64/bin"
    images = []
    for abi, triple in (("arm64-v8a", "aarch64-linux-android26"), ("armeabi-v7a", "armv7a-linux-androideabi26")):
        destination = output / ("libcpuregprobe-" + abi + ".so")
        run([toolchain / (triple + "-clang++"), "-std=c++17", "-O2", "-fPIC", "-shared",
             "-fvisibility=hidden", "-static-libstdc++", "-Wl,--build-id=sha1",
             "-Wl,-z,max-page-size=16384", "-Wl,-z,common-page-size=4096",
             ROOT / "probe.cpp", "-o", destination], output / ("native-" + abi + ".log"))
        run([toolchain / "llvm-readelf", "-h", "-l", "--dyn-syms", destination], output / ("elf-" + abi + ".txt"))
        images.append((abi, destination))
    classes = output / "classes"
    classes.mkdir()
    stubs = output / "compile-only-stubs"
    stubs.mkdir()
    run([jdk / "javac", "-encoding", "UTF-8", "-source", "8", "-target", "8",
         "-classpath", android, "-d", stubs, *sorted((ROOT / "compile-only").rglob("*.java"))],
        output / "compile-only-stubs.log")
    run([jdk / "javac", "-encoding", "UTF-8", "-source", "8", "-target", "8",
         "-classpath", str(android) + ":" + str(stubs), "-d", classes, *sorted(ROOT.glob("*.java"))],
        output / "javac.log")
    run([jdk / "javap", "-c", "-classpath", classes, "io.nativeprofile.hwframeworkfixture.DirectProbe"],
        output / "direct-bytecode.txt")
    bytecode = (output / "direct-bytecode.txt").read_text(encoding="utf-8")
    assert bytecode.count("getstatic") == 2 and "EMUI_SDK_INT" in bytecode and "EMUI_SUB_SDK_INT" in bytecode
    dex = output / "dex"
    dex.mkdir()
    run([tools / "d8", "--min-api", "26", "--lib", android, "--output", dex,
         *sorted(classes.rglob("*.class"))], output / "d8.log")
    packaged_classes = dex_classes((dex / "classes.dex").read_bytes())
    base = output / "base.apk"
    run([tools / "aapt2", "link", "-I", android, "--manifest", ROOT / "AndroidManifest.xml",
         "--min-sdk-version", "26", "--target-sdk-version", "35", "-o", base], output / "aapt2.log")
    unsigned = output / "measurement-unsigned.apk"
    with zipfile.ZipFile(base) as linked, zipfile.ZipFile(unsigned, "x", zipfile.ZIP_DEFLATED) as archive:
        for entry in linked.infolist():
            entry.compress_type = zipfile.ZIP_STORED if entry.filename == "resources.arsc" else zipfile.ZIP_DEFLATED
            archive.writestr(entry, linked.read(entry.filename))
        archive.writestr("classes.dex", (dex / "classes.dex").read_bytes())
        for abi, image in images:
            archive.writestr("lib/" + abi + "/libcpuregprobe.so", image.read_bytes())
    aligned = output / "measurement-aligned.apk"
    run([tools / "zipalign", "-p", "4", unsigned, aligned], output / "zipalign.log")
    key = output / "fixture-key.jks"
    run([jdk / "keytool", "-genkeypair", "-keystore", key, "-storepass", "android",
         "-keypass", "android", "-alias", "fixture", "-keyalg", "RSA", "-keysize", "2048",
         "-validity", "3650", "-dname", "CN=NA Huawei Framework Measurement"], output / "key-generation.log")
    apk = output / "NA-Huawei-framework-measurement.apk"
    run([tools / "apksigner", "sign", "--ks", key, "--ks-key-alias", "fixture",
         "--ks-pass", "pass:android", "--key-pass", "pass:android", "--out", apk, aligned], output / "sign.log")
    run([tools / "apksigner", "verify", "--verbose", "--print-certs", apk], output / "signature.txt")
    run([tools / "zipalign", "-c", "-p", "4", apk], output / "alignment-check.log")
    key.unlink()
    sources = {path.relative_to(ROOT).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
               for path in sorted(ROOT.rglob("*")) if path.is_file()}
    receipt = {
        "purpose": "Independent Huawei observations; compile-only vendor stubs are excluded from classes.dex",
        "cloud_platform": sys.platform, "sources": sources,
        "packaged_dex_classes": packaged_classes, "vendor_stubs_packaged": False,
        "apk": {"name": apk.name, "bytes": apk.stat().st_size, "sha256": hashlib.sha256(apk.read_bytes()).hexdigest()},
        "native": [{"abi": abi, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()} for abi, path in images],
    }
    (output / "fixture-build.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(receipt, indent=2), flush=True)


if __name__ == "__main__":
    main()
