"""Replay observed Java cache differences using the actual reviewed runtime setters."""
import argparse
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent


def main():
    """Extract production mappings and setters, then run a native JNI-boundary regression fixture."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=Path('D:/mingw64/bin/g++.exe'))
    parser.add_argument('--output', type=Path, default=ROOT / 'build/build-identity-tests')
    args = parser.parse_args()
    output = args.output
    output.mkdir(parents=True, exist_ok=True)
    source = (ROOT / 'runtime/runtime_tail.inc').read_text(encoding='utf-8')
    mappings_start = source.index('const std::pair<const char *, const char *> build[]')
    version_start = source.index('const std::pair<const char *, const char *> version[]', mappings_start)
    mappings_end = source.index('};', version_start) + 2
    setter_start = source.index('/** Set only known string fields;')
    setter_end = source.index('/** Keep system_server outside per-app spoofing.', setter_start)
    metadata_call = next(line.strip() for line in source.splitlines()
                         if 'const auto metadata = nativeprofile::build_identity::apply(' in line)
    metadata_call = metadata_call.split(' = ', 1)[1]
    guard = next(line.strip() for line in source.splitlines()
                 if line.strip().startswith('if (property_verified && (!profile_.properties.empty()'))
    entry = source[mappings_start:mappings_end] + '\n' + guard + '\n' + (
        'set_build_strings("android/os/Build", build, sizeof(build) / sizeof(build[0]));\n'
        'set_build_strings("android/os/Build$VERSION", version, sizeof(version) / sizeof(version[0]));\n'
        'set_build_sdk();\n'
    )
    if metadata_call in source:
        entry += metadata_call + '\n'
    entry += '}\n'
    extracted = source[setter_start:setter_end] + '\n/** Exercise the actual production metadata call path and verification guard. */\nvoid apply(bool property_verified = true) {\n' + entry + '}\n'
    (output / 'build-identity-under-test.inc').write_text(extracted, encoding='utf-8')
    runtime = (ROOT / 'runtime/runtime.cpp').read_text(encoding='utf-8')
    optional_start = runtime.index('void omit_unavailable_version_aliases(')
    optional_end = runtime.index('/** Validate configured values', optional_start)
    (output / 'build-optional-properties-under-test.inc').write_text(runtime[optional_start:optional_end], encoding='utf-8')
    executable = output / 'build-identity.exe'
    subprocess.run([str(args.compiler), '-std=c++17', '-O0', '-static', '-I', str(ROOT), '-I', str(output),
                    str(ROOT / 'probe/build-identity-host.cpp'), '-o', str(executable)], check=True)
    subprocess.run([str(executable)], check=True)


if __name__ == '__main__':
    main()
