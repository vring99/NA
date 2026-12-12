"""Rebuild a genuine callback APK twice to guard idempotent PackageManager reuse."""
import argparse
import hashlib
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from gpu_redaction_package import build


def main():
    """Compare actual signed output bytes from the real Android tools, using an explicit matching runtime."""
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('sdk', 'jdk', 'runtime', 'output', 'signing'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--android-platform', type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    first = build(args.sdk, args.jdk, args.runtime, args.output / 'first', args.signing, args.android_platform)
    second = build(args.sdk, args.jdk, args.runtime, args.output / 'second', args.signing, args.android_platform)
    if first != second:
        raise AssertionError('Identical native bytes and signer produced conflicting package identities')
    print('PASS repeated signed redaction APK is byte-identical sha256=' +
          hashlib.sha256(first['bin/nativeprofile-gpu-redaction.apk']).hexdigest())


if __name__ == '__main__':
    main()
