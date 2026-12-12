"""Build an independent Vulkan/GLES ordinary/isolated observer only on the authorized Linux cloud runner."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import zipfile


ROOT = Path(__file__).resolve().parent


def run(command, log):
    """Retain exact build diagnostics and reject failed compiler, signer or alignment steps."""
    result = subprocess.run([str(value) for value in command], capture_output=True, text=True)
    log.write_text(result.stdout + result.stderr, encoding="utf-8")
    if result.returncode:
        print(result.stdout + result.stderr, flush=True)
        raise RuntimeError("Independent Vulkan observer build failed: " + log.name)


def class_definitions(data):
    """Inspect actual packaged DEX definitions so the measurement APK contains only its own application classes."""
    strings_size, strings_offset = struct.unpack_from("<II", data, 56)
    types_size, types_offset = struct.unpack_from("<II", data, 64)
    classes_size, classes_offset = struct.unpack_from("<II", data, 96)
    strings = []
    for index in range(strings_size):
        offset = struct.unpack_from("<I", data, strings_offset + index * 4)[0]
        for _ in range(5):
            value = data[offset]
            offset += 1
            if value < 128:
                break
        else:
            raise ValueError("Invalid DEX string length")
        strings.append(data[offset:data.index(b"\0", offset)].decode())
    types = [struct.unpack_from("<I", data, types_offset + index * 4)[0] for index in range(types_size)]
    result = [strings[types[struct.unpack_from("<I", data, classes_offset + index * 32)[0]]]
              for index in range(classes_size)]
    assert result and all(name.startswith("Lio/nativeprofile/vulkanfixture/") for name in result)
    return result


def main():
    """Build two real native consumers per ABI, package own Java classes and preserve exact signature/source evidence."""
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("sdk", "ndk", "jdk", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    if sys.platform != "linux":
        raise SystemExit("Vulkan APK and C++ compilation are performed only on the authorized Linux cloud runner")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    tools = args.sdk / "build-tools/36.0.0"
    android = args.sdk / "platforms/android-35/android.jar"
    java = args.jdk / "bin"
    toolchain = args.ndk / "toolchains/llvm/prebuilt/linux-x86_64/bin"
    images = []
    for abi, target in (("arm64-v8a", "aarch64-linux-android29"), ("armeabi-v7a", "armv7a-linux-androideabi29")):
        for role, source in (("vulkanprobe", "observe.cpp"), ("vulkanlate", "late.cpp")):
            image = output / ("lib" + role + "-" + abi + ".so")
            run([toolchain / "clang++", "--target=" + target, "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                 "-fPIC", "-shared", "-fvisibility=hidden", "-static-libstdc++",
                 "-Wl,-z,relro,-z,now", "-Wl,-z,max-page-size=16384",
                 ROOT / source, "-o", image, "-lvulkan", "-ldl", "-lEGL", "-lGLESv2"],
                output / (role + "-" + abi + ".build.log"))
            run([toolchain / "llvm-readelf", "-h", "-l", "--dyn-syms", image],
                output / (role + "-" + abi + ".elf.txt"))
            images.append({"abi": abi, "role": role, "file": image.name,
                           "sha256": hashlib.sha256(image.read_bytes()).hexdigest()})
    classes = output / "classes"
    classes.mkdir()
    run([java / "javac", "-encoding", "UTF-8", "-source", "8", "-target", "8", "-classpath", android,
         "-d", classes, *sorted(ROOT.glob("*.java"))], output / "javac.log")
    dex = output / "dex"
    dex.mkdir()
    run([tools / "d8", "--min-api", "29", "--lib", android, "--output", dex,
         *sorted(classes.rglob("*.class"))], output / "d8.log")
    packaged_classes = class_definitions((dex / "classes.dex").read_bytes())
    base = output / "base.apk"
    run([tools / "aapt2", "link", "-I", android, "--manifest", ROOT / "AndroidManifest.xml", "-o", base],
        output / "manifest.log")
    unsigned = output / "unsigned.apk"
    with zipfile.ZipFile(base) as original, zipfile.ZipFile(unsigned, "x", zipfile.ZIP_DEFLATED) as archive:
        for item in original.infolist():
            item.compress_type = zipfile.ZIP_STORED if item.filename == "resources.arsc" else zipfile.ZIP_DEFLATED
            archive.writestr(item, original.read(item.filename))
        archive.writestr("classes.dex", (dex / "classes.dex").read_bytes())
        for row in images:
            archive.writestr("lib/" + row["abi"] + "/lib" + row["role"] + ".so", (output / row["file"]).read_bytes())
    aligned = output / "aligned.apk"
    run([tools / "zipalign", "-p", "4", unsigned, aligned], output / "alignment.log")
    key = output / "fixture-key.jks"
    run([java / "keytool", "-genkeypair", "-keystore", key, "-storepass", "android", "-keypass", "android",
         "-alias", "fixture", "-keyalg", "RSA", "-keysize", "2048", "-validity", "3650",
         "-dname", "CN=Independent NA Vulkan Measurement"], output / "key-generation.log")
    apk = output / "NA-Vulkan-measurement.apk"
    run([tools / "apksigner", "sign", "--ks", key, "--ks-key-alias", "fixture", "--ks-pass", "pass:android",
         "--key-pass", "pass:android", "--out", apk, aligned], output / "sign.log")
    run([tools / "apksigner", "verify", "--verbose", "--print-certs", apk], output / "signature.txt")
    run([tools / "zipalign", "-c", "-p", "4", apk], output / "alignment-check.log")
    key.unlink()
    receipt = {
        "scope": "Independent actual Vulkan queries and GPU readback; no redaction implementation included",
        "cloud_platform": sys.platform,
        "sources": {path.relative_to(ROOT).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                    for path in sorted(ROOT.rglob("*")) if path.is_file()},
        "packaged_dex_classes": packaged_classes, "replacement_implementation_packaged": False,
        "native": images,
        "apk": {"name": apk.name, "bytes": apk.stat().st_size, "sha256": hashlib.sha256(apk.read_bytes()).hexdigest()},
    }
    (output / "fixture-build.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, indent=2), flush=True)


if __name__ == "__main__":
    main()
