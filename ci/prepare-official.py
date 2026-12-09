"""Restore a hash-pinned official GKI external-module environment on the runner."""
import hashlib
import json
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path


# Return a streaming digest without loading downloaded archives into memory.
def digest(path):
    """Hash one complete local file."""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


# Resolve public CI artifacts without printing their temporary signed URLs.
def download(directory, name, expected, build_id):
    """Publish an official artifact only after its locked SHA-256 matches."""
    target = directory / name
    if target.is_file() and digest(target) == expected:
        return target
    viewer = f"https://ci.android.com/builds/submitted/{build_id}/kernel_aarch64/latest/{name}"
    with urllib.request.urlopen(viewer + "?fresh=" + str(time.time_ns()), timeout=60) as response:
        page = response.read().decode()
    match = re.search(r"var JSVariables = (\{.*?\});", page)
    if match is None:
        raise RuntimeError("Official CI artifact metadata is unavailable: " + name)
    url = json.loads(match.group(1))["artifactUrl"]
    partial = target.with_suffix(target.suffix + ".part")
    with urllib.request.urlopen(url, timeout=120) as response, partial.open("wb") as output:
        while block := response.read(1024 * 1024):
            output.write(block)
    if digest(partial) != expected:
        raise RuntimeError("Official artifact digest mismatch: " + name)
    partial.replace(target)
    print("verified=" + name, flush=True)
    return target


# Extract only hash-verified public build archives into the task's dedicated directory.
def extract(archive, destination, strip=0):
    """Preserve upstream prepared-environment layout with the same GNU tar recipe."""
    destination.mkdir(parents=True, exist_ok=True)
    command = ["tar", "-xzf", str(archive), "-C", str(destination)]
    if strip:
        command.append("--strip-components=" + str(strip))
    subprocess.run(command, check=True)


# Verify the four ABI inputs before allowing either unchanged module builder to run.
def main():
    """Download, restore and compare the original generation-6 environment."""
    checkout = Path(__file__).resolve().parents[1]
    lock = json.loads((checkout / "ci/environment-lock.json").read_text())
    work = Path(sys.argv[1]).resolve()
    work.mkdir(parents=True, exist_ok=True)
    downloads = work / "downloads"
    downloads.mkdir(exist_ok=True)
    files = {row["name"]: download(downloads, row["name"], row["sha256"], lock["build_id"])
             for row in lock["official_artifacts"]}
    extract(files["kernel_aarch64_filegroup_decl.tar.gz"], work / "official")
    prebuilt = work / "official/bazel-out/k8-fastbuild/bin/common"
    extract(prebuilt / "kernel_aarch64/kernel_aarch64_module_env.tar.gz", work)
    extract(files["kernel-headers.tar.gz"], work / "common", strip=1)
    extract(prebuilt / "kernel_aarch64_modules_prepare/modules_prepare_outdir.tar.gz", work / "out")
    for source, destination in (
        (prebuilt / "kernel_aarch64/Module.symvers", work / "out/Module.symvers"),
        (prebuilt / "kernel_aarch64_config/out_dir/.config", work / "out/.config"),
    ):
        destination.write_bytes(source.read_bytes())
    report = {}
    for name, row in lock["abi_inputs"].items():
        actual = digest(work / row["path"])
        if actual != row["sha256"]:
            raise RuntimeError("Original GKI ABI input mismatch: " + name)
        report[name] = actual
    (checkout / "artifacts/environment-verification.json").write_text(json.dumps(report, indent=2) + "\n")
    print("NA_GEN6_ORIGINAL_ENVIRONMENT_VERIFIED", flush=True)


if __name__ == "__main__":
    main()

