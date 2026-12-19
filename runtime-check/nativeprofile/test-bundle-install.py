"""Replay real aggregate download, unpacking and child installation without Android or live network."""
import argparse
import fnmatch
import hashlib
import io
import json
import re
import subprocess
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASH = "C:/Program Files/Git/bin/bash.exe"
NA_NAME = None


# Create inert ZIP metadata; no child module code executes in these fixtures.
def payload(module_id):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("module.prop", "id=" + module_id + "\n")
    return output.getvalue()


# Extract actual production download/unpacking, exclusions, helper and install loop.
def sections(source):
    helper = re.search(r"(?ms)^install_child_module\(\) \{.*?^\}", source)[0]
    start = source.index('ZIP_FILE="$MODPATH/module-temp.zip"')
    end = source.index("##audit 113", start)
    prepare = source[start:end].replace("{%AUTH_PARAM%}", "fixture-auth=1")
    start = source.index('for MODULE_ZIP in "$CLEAN"/module/*.zip; do', end)
    end = source.index("\ndone", start) + len("\ndone")
    return helper + "\n" + prepare + "\n" + source[start:end]


# Execute real statements in one confined fixture and verify the selected release's expected exclusions.
def run_case(base, mode, statements, actual=None, bundle=None, excluded_patterns=("02-LSPosed-*",)):
    folder = base / mode
    folder.mkdir()
    if bundle is None:
        bundled = {
            "01-Zygisk-Next.zip": payload("zygisksu"),
            NA_NAME: actual if actual is not None else payload("native_profile"),
            "11-Other.zip": payload("other"),
        }
        if mode == "excluded-lsposed":
            bundled["02-LSPosed-old.zip"] = payload("lsposed")
        with zipfile.ZipFile(folder / "bundle.zip", "w") as archive:
            for name, raw in bundled.items():
                archive.writestr("module/" + name, raw)
    else:
        (folder / "bundle.zip").write_bytes(bundle)
        with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
            bundled = {
                Path(name).name: archive.read(name)
                for name in archive.namelist()
                if name.startswith("module/") and name.endswith(".zip") and name.count("/") == 1
            }
    expected = {name: raw for name, raw in bundled.items()
                if not any(fnmatch.fnmatchcase(name, pattern) for pattern in excluded_patterns)}
    assert [name for name in expected if name.startswith("09-NativeProfile")] == [NA_NAME]
    wrapper = r'''
CASE_ROOT=$(cd "$1" && pwd)
MODPATH="$CASE_ROOT/stage"
mkdir -p "$MODPATH"
CLEAN="$MODPATH"
server_url=https://fixture.invalid/root
MODE="$2"
ZIPFILE=parent.zip
# Permit only the aggregate request; an NA resource request is an actual failure.
net_get() {
  printf '%s\n' "$*" >> "$CASE_ROOT/requests"
  [ "$#" -eq 2 ] && [ "$1" = "$server_url/down-module" ] &&
    [ "$2" = fixture-auth=1 ] || return 90
  case "$MODE" in
    network-failed) return 91 ;;
    network-partial) head -c 12 "$CASE_ROOT/bundle.zip"; return 92 ;;
    network-empty) return 0 ;;
    *) command cat "$CASE_ROOT/bundle.zip" ;;
  esac
}
# Keep all child effects inert while exercising the real helper's variable isolation.
install_module() {
  case "$ZIPFILE" in "$CASE_ROOT/stage/module/"*.zip) ;; *) return 93 ;; esac
  name=$(basename "$ZIPFILE")
  printf '%s\n' "$name" >> "$CASE_ROOT/installed"
  command cp "$ZIPFILE" "$CASE_ROOT/installed-$name" || return 94
  if [ "$MODE" = install-failed ]; then
    case "$name" in 09-NativeProfile-*.zip) return 95 ;; esac
  fi
  ZIPFILE=child-global
  CLEAN=child-global
}
# Refuse removal outside this fixture, including accidental absolute Android paths.
rm() {
  for path in "$@"; do
    case "$path" in -*) ;; "$CASE_ROOT"/*) ;; *) printf 'OUTSIDE_FIXTURE\n' >&2; return 96 ;; esac
  done
  command rm "$@"
}
# Retain production UI and failure output for assertions.
ui_print() { printf '%s\n' "$*"; }
'''
    script = folder / "run.sh"
    script.write_text(
        wrapper + statements + '\n[ "$ZIPFILE" = parent.zip ] || exit 98\necho INSTALL_DONE\n',
        encoding="utf-8",
        newline="\n",
    )
    result = subprocess.run(
        [BASH, str(script), folder.as_posix(), mode],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert "OUTSIDE_FIXTURE" not in result.stdout + result.stderr
    requests = (folder / "requests").read_text().splitlines()
    assert requests == ["https://fixture.invalid/root/down-module fixture-auth=1"], requests
    if mode.startswith("network-"):
        assert result.returncode == 1, result.stdout + result.stderr
        assert not (folder / "installed").exists()
        assert "INSTALL_DONE" not in result.stdout
    else:
        assert result.returncode == 0, result.stdout + result.stderr
        installed = (folder / "installed").read_text().splitlines()
        assert installed == sorted(expected) and installed.count(NA_NAME) == 1
        for name, raw in expected.items():
            assert (folder / ("installed-" + name)).read_bytes() == raw
        assert "INSTALL_DONE" in result.stdout
        assert not list((folder / "stage/module").glob("*.zip"))
        if mode == "install-failed":
            assert "刷入失败：" + NA_NAME in result.stdout
    return {"case": mode, "passed": True, "requests": requests}


# Cover aggregate failures using the actual package version without requesting any NA single resource.
def main():
    global NA_NAME
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installer", type=Path, default=ROOT / "res/install-module.sh")
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    args = parser.parse_args()
    with zipfile.ZipFile(args.package) as package:
        metadata = dict(line.split("=", 1) for line in package.read("module.prop").decode("utf-8").splitlines() if "=" in line)
    assert metadata.get("id") == "native_profile" and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", metadata["version"])
    NA_NAME = "09-NativeProfile-" + metadata["version"] + ".zip"
    source = args.installer.read_text(encoding="utf-8")
    statements = sections(source)
    rows = []
    args.scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="na-bundled-install-", dir=args.scratch) as directory:
        base = Path(directory)
        for mode in (
            "success", "excluded-lsposed", "network-failed",
            "network-partial", "network-empty", "install-failed",
        ):
            rows.append(run_case(base, mode, statements))
        rows.append(run_case(base, "real-package", statements, actual=args.package.read_bytes()))
        rows.append(run_case(base, "real-bundle", statements, bundle=args.bundle.read_bytes()))
    report = {
        "passed": len(rows), "failed": 0, "scope": "real production shell statements; inert children; no Android or live network",
        "installer_sha256": hashlib.sha256(args.installer.read_bytes()).hexdigest(),
        "package_sha256": hashlib.sha256(args.package.read_bytes()).hexdigest(),
        "package_version": metadata["version"], "package_version_code": metadata["versionCode"],
        "bundle_sha256": hashlib.sha256(args.bundle.read_bytes()).hexdigest(),
        "results": rows,
    }
    with args.report.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2)
        output.write("\n")
    print(json.dumps(report))


if __name__ == "__main__":
    main()
