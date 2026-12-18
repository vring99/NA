"""Compile native authorization protocol tests and feed receipts signed by the real PHP service."""
import pathlib, subprocess, sys

root = pathlib.Path(__file__).resolve().parent
if not (root / 'auth_protocol.hpp').exists():
    raise SystemExit('FAIL: NativeProfile native receipt verification is not implemented')
output = root / 'build' / 'auth-tests'
output.mkdir(parents=True, exist_ok=True)
php = sys.argv[1] if len(sys.argv) > 1 else r'D:\phpstudy_pro\Extensions\php\php8.0.2nts\php.exe'
zig = root / 'build/toolchains/zig-windows-x86_64-0.13.0/zig.exe'
subprocess.run([php, '-d', 'extension=sodium', str(root.parents[1] / 'tests/nativeprofile_auth_fixture.php'), str(output / 'fixture.json')], check=True)
config = output / 'crypto_config.h'
config.write_text('#define MBEDTLS_SHA256_C\n#define MBEDTLS_MD5_C\n#define MBEDTLS_MD_C\n#define MBEDTLS_PLATFORM_C\n')
third = root / 'third_party'
sources = [root / 'auth_tests.cpp', third / 'monocypher/monocypher.c', third / 'monocypher/monocypher-ed25519.c']
sources += [third / 'mbedtls/library' / (name + '.c') for name in ['sha256', 'md5', 'md', 'platform', 'platform_util']]
flags = ['-O0', '-DMBEDTLS_CONFIG_FILE="crypto_config.h"', '-I', str(root), '-I', str(output),
    '-I', str(third / 'mbedtls/include'), '-I', str(third / 'mbedtls/library'), '-I', str(third / 'monocypher')]
objects = []
for source in sources[1:]:
    obj = output / (source.stem + '.o')
    subprocess.run([str(zig), 'cc', '-std=c99', *flags, '-c', str(source), '-o', str(obj)], check=True)
    objects.append(str(obj))
subprocess.run([str(zig), 'c++', '-std=c++17', *flags, str(sources[0]), *objects,
    '-o', str(output / 'auth-tests.exe')], check=True)
subprocess.run([str(output / 'auth-tests.exe'), str(output / 'fixture.json')], check=True)
