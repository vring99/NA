"""Build the independent CPU/system-profile measurement APK on the Linux cloud runner only."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import struct
import zipfile

ROOT = Path(__file__).resolve().parent


def run(command, log):
    """Keep exact compiler output and fail before packaging any incomplete measurement program."""
    result = subprocess.run([str(value) for value in command], capture_output=True, text=True)
    log.write_text(result.stdout + result.stderr, encoding="utf-8")
    if result.returncode:
        print(result.stdout + result.stderr, flush=True)
        raise RuntimeError("Cloud fixture build failed: " + log.name)


def dex_classes(data):
    """List every defined DEX class so a measurement APK cannot silently package production replacement classes."""
    assert data[:4] == b"dex\n"
    strings_size, strings_off = struct.unpack_from("<II", data, 56)
    types_size, types_off = struct.unpack_from("<II", data, 64)
    classes_size, classes_off = struct.unpack_from("<II", data, 96)
    names = []
    for index in range(classes_size):
        type_index = struct.unpack_from("<I", data, classes_off + index * 32)[0]
        assert type_index < types_size
        string_index = struct.unpack_from("<I", data, types_off + type_index * 4)[0]
        assert string_index < strings_size
        cursor = struct.unpack_from("<I", data, strings_off + string_index * 4)[0]
        while data[cursor] & 128:
            cursor += 1
        cursor += 1
        end = data.index(b"\0", cursor)
        names.append(data[cursor:end].decode("ascii"))
    assert all(name.startswith("Lio/nativeprofile/cpuprofilefixture/") for name in names)
    return sorted(names)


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
        destination = output / ("libcpuprofileprobe-" + abi + ".so")
        run([toolchain / (triple + "-clang++"), "-std=c++17", "-O2", "-fPIC", "-shared",
             "-fvisibility=hidden", "-static-libstdc++", "-Wl,--build-id=sha1",
             "-Wl,-z,max-page-size=16384", "-Wl,-z,common-page-size=4096",
             ROOT / "probe.cpp", "-o", destination], output / ("native-" + abi + ".log"))
        run([toolchain / "llvm-readelf", "-h", "-l", "--dyn-syms", destination], output / ("elf-" + abi + ".txt"))
        images.append((abi, destination))
    classes = output / "classes"
    classes.mkdir()
    run([jdk / "javac", "-encoding", "UTF-8", "-source", "8", "-target", "8",
         "-classpath", android, "-d", classes, *sorted(ROOT.glob("*.java"))], output / "javac.log")
    dex = output / "dex"
    dex.mkdir()
    run([tools / "d8", "--min-api", "26", "--lib", android, "--output", dex,
         *sorted(classes.rglob("*.class"))], output / "d8.log")
    base = output / "base.apk"
    run([tools / "aapt2", "link", "-I", android, "--manifest", ROOT / "AndroidManifest.xml",
         "--min-sdk-version", "26", "--target-sdk-version", "35", "-o", base], output / "aapt2.log")
    unsigned = output / "measurement-unsigned.apk"
    with zipfile.ZipFile(base) as linked, zipfile.ZipFile(unsigned, "x", zipfile.ZIP_DEFLATED) as archive:
        for entry in linked.infolist():
            entry.compress_type = zipfile.ZIP_STORED if entry.filename == "resources.arsc" else zipfile.ZIP_DEFLATED
            archive.writestr(entry, linked.read(entry.filename))
        archive.writestr("classes.dex", (dex / "classes.dex").read_bytes())
        archive.writestr("assets/captured-paths.json", (ROOT / "captured-paths.json").read_bytes())
        for abi, image in images:
            archive.writestr("lib/" + abi + "/libcpuprofileprobe.so", image.read_bytes())
    aligned = output / "measurement-aligned.apk"
    run([tools / "zipalign", "-p", "4", unsigned, aligned], output / "zipalign.log")
    key = output / "fixture-key.jks"
    run([jdk / "keytool", "-genkeypair", "-keystore", key, "-storepass", "android",
         "-keypass", "android", "-alias", "fixture", "-keyalg", "RSA", "-keysize", "2048",
         "-validity", "3650", "-dname", "CN=NA CPU Profile Measurement"], output / "key-generation.log")
    apk = output / "NA-CPU-profile-measurement.apk"
    run([tools / "apksigner", "sign", "--ks", key, "--ks-key-alias", "fixture",
         "--ks-pass", "pass:android", "--key-pass", "pass:android", "--out", apk, aligned], output / "sign.log")
    run([tools / "apksigner", "verify", "--verbose", "--print-certs", apk], output / "signature.txt")
    run([tools / "zipalign", "-c", "-p", "4", apk], output / "alignment-check.log")
    key.unlink()
    sources = {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
               for path in sorted(ROOT.iterdir()) if path.is_file()}
    receipt = {
        "purpose": "Read-only ordinary and Android isolated-process observations; contains no replacement implementation",
        "cloud_platform": sys.platform, "sources": sources,
        "replacement_implementation_packaged": False,
        "packaged_dex_classes": dex_classes((dex / "classes.dex").read_bytes()),
        "apk": {"name": apk.name, "bytes": apk.stat().st_size, "sha256": hashlib.sha256(apk.read_bytes()).hexdigest()},
        "native": [{"abi": abi, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()} for abi, path in images],
    }
    (output / "fixture-build.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(receipt, indent=2), flush=True)


if __name__ == "__main__":
    main()
