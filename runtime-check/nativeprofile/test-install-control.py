"""Build host contract tests and a static Linux installation lifecycle probe; never touch a device."""
import argparse
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def command(args, log):
    """Preserve the exact diagnostic output and stop on the first failed compiler or test."""
    result = subprocess.run(list(map(str, args)), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    log.write_bytes(result.stdout)
    if result.returncode:
        raise RuntimeError(str(log) + '\n' + result.stdout.decode(errors='replace')[-5000:])


def main():
    """Share production code and crypto with tests; only an unused Android declaration header is stubbed on Linux."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--linux', action='store_true')
    args = parser.parse_args()
    out = ROOT / 'build/install-control-tests'
    out.mkdir(exist_ok=True, parents=True)
    zig = ROOT / 'build/toolchains/zig-windows-x86_64-0.13.0/zig.exe'
    flags = ['-O2', '-ffunction-sections', '-fdata-sections', '-DMBEDTLS_CONFIG_FILE="auth_tls_config.h"']
    for include in ['.', 'runtime', 'build/runtime/release', 'third_party/mbedtls/include', 'third_party/monocypher']:
        flags += ['-I', str(ROOT / include)]
    if args.linux:
        flags += ['-target', 'x86_64-linux-musl', '-static']
        stub = out / 'host-headers/sys'
        stub.mkdir(parents=True, exist_ok=True)
        (stub / 'system_properties.h').write_text('/* Device identity is not called by this filesystem test. */\n')
        flags += ['-I', str(stub.parent)]
    objects = []
    sources = [ROOT / 'third_party/mbedtls/library' / (name + '.c')
               for name in ['sha256', 'md5', 'md', 'platform_util', 'platform']]
    sources += [ROOT / 'third_party/monocypher' / (name + '.c') for name in ['monocypher', 'monocypher-ed25519']]
    label = 'linux' if args.linux else 'host'
    for source in sources:
        obj = out / (label + '-' + source.stem + '.o')
        command([zig, 'cc', *flags, '-c', source, '-o', obj], out / (obj.name + '.log'))
        objects.append(obj)
    source = ROOT / 'probe' / ('install-names-device.cpp' if args.linux else 'install-names-schema.cpp')
    binary = out / ('install-lifecycle-linux' if args.linux else 'install-names-schema.exe')
    extra = [ROOT / 'runtime/auth.cpp', ROOT / 'runtime/auth_device.cpp', '-Wl,--gc-sections'] if args.linux else []
    command([zig, 'c++', '-std=c++17', *flags, '-fno-exceptions', '-DJSON_NOEXCEPTION', source,
             *extra, *objects, '-o', binary], out / (label + '-names-compile.log'))
    if not args.linux:
        command([binary], out / 'schema-test-v2.log')
        for target, arch in [('x86_64-windows-gnu', 'x64'), ('x86-windows-gnu', 'x86')]:
            binary = out / ('susfs-control-' + arch + '.exe')
            command([zig, 'cc', '-std=c11', '-O2', '-target', target,
                     ROOT / 'probe/susfs-control-host.c', '-o', binary], out / ('control-' + arch + '-compile-v2.log'))
            command([binary], out / ('control-' + arch + '-test-v2.log'))
        print('PASS schema and 32/64-bit control dispatcher contracts')
    else:
        print('BUILT isolated Linux lifecycle probe (execution pending)')


if __name__ == '__main__':
    main()
