"""Create and independently reproduce the runtime-bound native-only APK on the Linux cloud runner."""

import argparse
from pathlib import Path
import sys
import tempfile

from gpu_redaction_package import build


def main():
    """Keep the ephemeral APK signer outside artifacts and require byte-identical repeated Android packaging."""
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("sdk", "jdk", "runtime", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    if sys.platform != "linux":
        raise SystemExit("This candidate APK is packaged only on the authorized Linux cloud runner")
    platform = args.sdk / "platforms/android-35/android.jar"
    with tempfile.TemporaryDirectory(prefix="na-vulkan-apk-signer-") as temporary:
        signer = Path(temporary)
        first = build(args.sdk, args.jdk, args.runtime, args.output, signer, platform)
        second_path = signer / "reproduced"
        second = build(args.sdk, args.jdk, args.runtime, second_path, signer, platform)
        assert first == second, "Repeated native-only APK build differs from its runtime-bound payload"
    print("PASS runtime-bound Vulkan/GLES native-only APK signature alignment and reproducibility")


if __name__ == "__main__":
    main()
