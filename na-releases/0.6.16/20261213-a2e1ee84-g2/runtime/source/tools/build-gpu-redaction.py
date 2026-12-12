"""Prepare the same independent callback artifacts for the existing runtime/package entrypoints."""
import argparse
import importlib.util
import json
from pathlib import Path
import tempfile
from gpu_redaction_package import build as package


def main():
    """Generate public hash bindings and exact module assets without installing or publishing anything."""
    parser = argparse.ArgumentParser(description=__doc__)
    root = Path(__file__).resolve().parents[1]
    parser.add_argument('--root', type=Path, default=root)
    parser.add_argument('--ndk', type=Path, required=True)
    parser.add_argument('--binding', type=Path, required=True)
    parser.add_argument('--sdk', type=Path, default=Path.home() / 'AppData/Local/Android/Sdk')
    parser.add_argument('--jdk', type=Path, default=Path('C:/Program Files/Java/jdk-17'))
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location('na_runtime_builder', args.root / 'tools/cloud-runtime-build.py')
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    with tempfile.TemporaryDirectory(prefix='na-gpu-redaction-') as temporary:
        output = Path(temporary)
        rows = builder.build_redaction(args.root, args.ndk / 'toolchains/llvm/prebuilt/windows-x86_64/bin',
                                       output, {})
        (output / 'runtime-build.json').write_text(json.dumps({'redaction': rows}), encoding='utf-8')
        payload = package(args.sdk, args.jdk, output, output / 'package',
                          args.root / 'build/signing/gpu-redaction')
        for name, data in payload.items():
            (args.root / 'module' / name).write_bytes(data)
        binding = '#pragma once\n' + ''.join(
            '#define NATIVEPROFILE_GPU_REDACTION_' + row['abi'].upper() + '_SHA256 "' + row['sha256'] + '"\n'
            for row in rows)
        args.binding.parent.mkdir(parents=True, exist_ok=True)
        args.binding.write_text(binding, encoding='utf-8')
    print('PASS independent GPU redaction callbacks and authenticated native-only package')


if __name__ == '__main__':
    main()
