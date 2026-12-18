"""Exercise first settings reads on a disabled Na module using an explicitly selected phone."""

import argparse
import hashlib
import json
import shlex
import subprocess
import time

MODULE = "/data/adb/modules/native_profile"
STATE = "/data/nativeprofile-state"


def root(serial, script, timeout=30):
    """Run one root command on the selected device without exposing configuration contents."""
    return subprocess.run(
        ["adb", "-s", serial, "exec-out", "su -c " + shlex.quote(script)],
        capture_output=True, timeout=timeout, check=False,
    )


def state_digest(serial):
    """Hash the encrypted settings and disabled marker locally to detect unintended changes."""
    result = root(serial, f"test -f {MODULE}/disable && "
                  f"cat {MODULE}/disable {STATE}/config.enc {STATE}/config.key {STATE}/overrides.enc")
    if result.returncode:
        raise RuntimeError("Requires an installed, disabled module with existing encrypted settings")
    return hashlib.sha256(result.stdout).hexdigest()


def stop_config_service(serial):
    """Stop only Na's exact --for-config executable while its module remains disabled."""
    script = f"""
test -f {MODULE}/disable || exit 10
for entry in /proc/[0-9]*; do
  target=$(readlink "$entry/exe" 2>/dev/null) || continue
  case "$target" in
    {MODULE}/bin/nativeprofile-boot-arm64|{MODULE}/bin/nativeprofile-boot-armv7) ;;
    *) continue ;;
  esac
  args=$(tr '\\000' ' ' < "$entry/cmdline" 2>/dev/null)
  case "$args" in *' --for-config '*) ;; *) exit 11 ;; esac
  kill -TERM "${{entry##*/}}" || exit 12
done
"""
    result = root(serial, script)
    if result.returncode:
        raise RuntimeError(f"Could not stop settings service safely: exit {result.returncode}")
    # TERM is asynchronous; ensure the process and its listening socket are gone before the read.
    for _ in range(50):
        result = root(serial, f"""
for entry in /proc/[0-9]*; do
  target=$(readlink "$entry/exe" 2>/dev/null) || continue
  case "$target" in {MODULE}/bin/nativeprofile-boot-arm64|{MODULE}/bin/nativeprofile-boot-armv7) exit 1 ;; esac
done
""")
        if result.returncode == 0:
            return
        time.sleep(0.02)
    raise RuntimeError("Settings service did not exit")


def read_settings(serial, label):
    """Measure the real WebUI read and expose only its success, flags and error code."""
    started = time.monotonic()
    result = root(serial, f"sh {MODULE}/webui.sh read", timeout=20)
    elapsed = time.monotonic() - started
    response = json.loads(result.stdout)
    config = response.get("config", {})
    status = response.get("status", {})
    print(json.dumps({"case": label, "seconds": round(elapsed, 3),
                      "exit": result.returncode, "ok": response.get("ok"),
                      "code": response.get("code"), "enabled": config.get("enabled"),
                      "cpu_enabled": config.get("cpu_enabled"),
                      "module_enabled": status.get("module_enabled")}))
    return (result.returncode == 0 and response.get("ok") is True
            and status.get("module_enabled") is False)


def main():
    """Repeat cold and warm first reads; fail if any read errors or saved state changes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--cycles", type=int, default=5)
    args = parser.parse_args()
    if not 1 <= args.cycles <= 20:
        parser.error("cycles must be between 1 and 20")
    before = state_digest(args.serial)
    failures = []
    try:
        for cycle in range(args.cycles):
            stop_config_service(args.serial)
            for phase in ("cold", "warm"):
                label = f"{phase}-{cycle + 1}"
                if not read_settings(args.serial, label):
                    failures.append(label)
    finally:
        if state_digest(args.serial) != before:
            raise AssertionError("Encrypted settings or the disabled marker changed")
    if failures:
        raise AssertionError("Settings read failed: " + ", ".join(failures))
    print("PASS: cold/warm settings reads; encrypted settings and disabled marker unchanged")


if __name__ == "__main__":
    main()
