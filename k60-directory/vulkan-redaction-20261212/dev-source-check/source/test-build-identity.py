"""Replay observed Java cache differences using the actual reviewed runtime setters."""
import argparse
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent


def main():
    """Extract production mappings and setters, then run a native JNI-boundary regression fixture."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=Path('D:/mingw64/bin/g++.exe'))
    args = parser.parse_args()
    output = ROOT / 'build/build-identity-tests'
    output.mkdir(parents=True, exist_ok=True)
    source = (ROOT / 'runtime/runtime_tail.inc').read_text(encoding='utf-8')
    mappings_start = source.index('const std::pair<const char *, const char *> build[]')
    version_start = source.index('const std::pair<const char *, const char *> version[]', mappings_start)
    mappings_end = source.index('};', version_start) + 2
    setter_start = source.index('/** Set only known string fields;')
    setter_end = source.index('/** Keep system_server outside per-app spoofing.', setter_start)
    metadata_call = 'nativeprofile::build_identity::apply(env_, profile_);'
    entry = source[mappings_start:mappings_end] + '\n' + (
        'set_build_strings("android/os/Build", build, sizeof(build) / sizeof(build[0]));\n'
        'set_build_strings("android/os/Build$VERSION", version, sizeof(version) / sizeof(version[0]));\n'
        'set_build_sdk();\n'
    )
    if metadata_call in source:
        entry += metadata_call + '\n'
    extracted = source[setter_start:setter_end] + '\n/** Exercise the actual production metadata call path. */\nvoid apply() {\n' + entry + '}\n'
    (output / 'build-identity-under-test.inc').write_text(extracted, encoding='utf-8')
    executable = output / 'build-identity.exe'
    subprocess.run([str(args.compiler), '-std=c++17', '-O0', '-static', '-I', str(ROOT), '-I', str(output),
                    str(ROOT / 'probe/build-identity-host.cpp'), '-o', str(executable)], check=True)
    subprocess.run([str(executable)], check=True)
    selection = output / 'java-identity-selection.exe'
    subprocess.run([str(args.compiler), '-std=c++17', '-O0', '-static', '-I', str(ROOT),
                    str(ROOT / 'probe/java-identity-selection.cpp'), '-o', str(selection)], check=True)
    subprocess.run([str(selection), str(ROOT.parents[1] / 'res/nativeprofile/config.json')], check=True)


if __name__ == '__main__':
    main()
