"""Build the signed payload's device-local framework generator with pinned public dependencies."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import urllib.request
import zipfile


def digest(data):
    """Return the exact artifact digest used by the dependency lock and provenance receipt."""
    return hashlib.sha256(data).hexdigest()


def dependency_cache(root, cache):
    """Download only locked HTTPS artifacts and reject a mismatched or incomplete cached file."""
    records = json.loads((root / "framework-compat/dependencies.json").read_text(encoding="utf-8"))
    cache.mkdir(parents=True, exist_ok=True)
    result = []
    for record in records:
        path = cache / record["name"]
        if not path.is_file() or digest(path.read_bytes()) != record["sha256"]:
            if not record["url"].startswith("https://"):
                raise ValueError("Dependency URL must use HTTPS")
            with urllib.request.urlopen(record["url"], timeout=30) as response:
                data = response.read(8 * 1024 * 1024 + 1)
            if len(data) > 8 * 1024 * 1024 or digest(data) != record["sha256"]:
                raise ValueError("Dependency digest mismatch: " + record["name"])
            path.write_bytes(data)
        result.append(path)
    return result


def execute(command):
    """Run a compiler step with explicit arguments and retain its actual failure status."""
    result = subprocess.run([str(value) for value in command], capture_output=True, text=True,
                            encoding="utf-8", errors="replace")
    if result.returncode:
        raise RuntimeError(result.stdout + result.stderr)


def build(root, sdk, jdk, output, cache, platform):
    """Compile the generator into a multidex JAR without reading any device framework or private build headers."""
    suffix = ".exe" if os.name == "nt" else ""
    javac, java = jdk / ("bin/javac" + suffix), jdk / ("bin/java" + suffix)
    tools = sdk / "build-tools/36.0.0/lib/d8.jar"
    android = sdk / "platforms" / platform / "android.jar"
    for required in (javac, java, tools, android):
        if not required.is_file():
            raise ValueError("Missing generator build tool: " + str(required))
    jars = dependency_cache(root, cache)
    source = root / "framework-compat/GenerateNotificationCompat.java"
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="na-framework-generator-") as temporary:
        stage = Path(temporary)
        classes, dex = stage / "classes", stage / "dex"
        classes.mkdir()
        dex.mkdir()
        execute([javac, "--release", "8", "-encoding", "UTF-8", "-cp",
                 os.pathsep.join(str(jar) for jar in jars), "-d", classes, source])
        compiled = sorted(classes.rglob("*.class"))
        if not compiled:
            raise ValueError("Generator produced no classes")
        execute([java, "-Xmx1024m", "-cp", tools, "com.android.tools.r8.D8", "--min-api", "26",
                 "--lib", android, "--output", dex, *compiled, *jars])
        definitions = sorted(dex.glob("classes*.dex"))
        if not definitions:
            raise ValueError("Generator produced no DEX")
        temporary_output = output.with_name(output.name + ".new")
        with zipfile.ZipFile(temporary_output, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
            for definition in definitions:
                info = zipfile.ZipInfo(definition.name, (1980, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                archive.writestr(info, definition.read_bytes())
            archive.writestr("META-INF/nativeprofile-dependencies.json",
                             (root / "framework-compat/dependencies.json").read_bytes())
            for jar in jars:
                with zipfile.ZipFile(jar) as dependency:
                    for name in dependency.namelist():
                        if not name.endswith("/") and any(value in name.upper()
                                                          for value in ("LICENSE", "NOTICE", "COPYING")):
                            target = "META-INF/licenses/" + jar.stem + "/" + name.replace("\\", "/")
                            archive.writestr(target, dependency.read(name))
        temporary_output.replace(output)
    receipt = {
        "file": output.name, "bytes": output.stat().st_size, "sha256": digest(output.read_bytes()),
        "source_sha256": digest(source.read_bytes()),
        "dependencies": json.loads((root / "framework-compat/dependencies.json").read_text(encoding="utf-8")),
        "device_framework_included": False,
    }
    output.with_suffix(".json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print("PASS framework generator " + output.name + " sha256=" + receipt["sha256"], flush=True)


def main():
    """Locate explicit local or CI toolchains and build the same portable generator payload."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", type=Path, required=True)
    parser.add_argument("--jdk", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cache", type=Path)
    parser.add_argument("--platform", default="android-35")
    arguments = parser.parse_args()
    root = Path(__file__).resolve().parent
    cache = arguments.cache or root / "build/framework-compat-dependencies"
    build(root, arguments.sdk, arguments.jdk, arguments.output, cache, arguments.platform)


if __name__ == "__main__":
    main()
