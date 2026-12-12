"""Build the real runtime on a Linux NDK runner; keep generated headers outside public inputs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def source_inputs(root):
    """Select the same runtime and crypto sources as the existing owning build scripts."""
    runtime = []
    for name in ('runtime.cpp', 'auth.cpp', 'auth_device.cpp', 'auth_boot.cpp', 'cache_client.cpp', 'cache_daemon.cpp'):
        reviewed = root / 'runtime' / name
        runtime.append(reviewed if reviewed.is_file() else root / name)
    crypto = [root / 'third_party/mbedtls/library' / (name + '.c')
              for name in ('sha256', 'md5', 'md', 'platform_util', 'platform')]
    crypto.extend(root / 'third_party/monocypher' / name
                  for name in ('monocypher.c', 'monocypher-ed25519.c'))
    for source in runtime + crypto + [root / 'auth_exports.map']:
        if not source.is_file():
            raise ValueError('Missing public build input: ' + str(source.relative_to(root)))
    return runtime, crypto


def private_headers():
    """Consume only the two generated headers, without leaving their environment value for child processes."""
    raw = os.environ.pop('NA_BUILD_HEADERS', '')
    if not raw or len(raw) > 65536:
        raise ValueError('Generated build headers are unavailable or oversized')
    headers = json.loads(raw)
    if not isinstance(headers, dict) or set(headers) != {'auth_build.hpp', 'config_key.hpp'}:
        raise ValueError('Unexpected generated header set')
    if any(not isinstance(value, str) or not value or len(value) > 16384 or '\0' in value
           for value in headers.values()):
        raise ValueError('Invalid generated header data')
    return headers


def validate_build_metadata(root, variant, headers):
    """Reject generated public version fields that disagree with the package variant before compilation."""
    properties = dict(line.split('=', 1) for line in
                      (root / 'module/module.prop').read_text(encoding='utf-8').splitlines() if '=' in line)
    version = properties['version']
    expected = {
        'NATIVEPROFILE_AUTH_BUILD': version + '-' + variant,
        'NATIVEPROFILE_AUTH_VERSION': version + ('-debug' if variant == 'debug' else ''),
        'NATIVEPROFILE_AUTH_VARIANT': variant,
        'NATIVEPROFILE_AUTH_VERSION_CODE': properties['versionCode'],
    }
    for macro, value in expected.items():
        matches = re.findall(r'^\s*#define\s+' + macro + r'\s+"([^"\n]*)"\s*$',
                             headers['auth_build.hpp'], re.M)
        if matches != [value]:
            raise ValueError('Generated public build metadata differs: ' + macro)
    return {'version': expected['NATIVEPROFILE_AUTH_VERSION'],
            'build': expected['NATIVEPROFILE_AUTH_BUILD'], 'variant': variant,
            'versionCode': int(properties['versionCode'])}


def redact(text, headers):
    """Remove generated header lines and quoted values from diagnostics before storing or displaying them."""
    needles = set()
    for content in headers.values():
        needles.update(line.strip() for line in content.splitlines() if len(line.strip()) >= 8)
        needles.update(re.findall(r'"([^"\n]{8,})"', content))
    for needle in sorted(needles, key=len, reverse=True):
        text = text.replace(needle, '<private build header>')
    return text


def execute(command, log, headers):
    """Run one build step, retain redacted diagnostics, and stop on a real compiler or linker error."""
    result = subprocess.run([str(value) for value in command], capture_output=True, text=True,
                            encoding='utf-8', errors='replace')
    diagnostic = redact(result.stdout + result.stderr, headers)
    log.write_text(diagnostic, encoding='utf-8')
    if result.returncode:
        print(diagnostic, flush=True)
        raise RuntimeError('Build step failed: ' + log.name)


def public_source_hashes(root):
    """Bind runtime outputs to public sources and reviewed pins while excluding generated private headers."""
    sys.path.insert(0, str(root))
    from runtime_baseline import REQUIRED_INPUTS
    runtime, crypto = source_inputs(root)
    sources = {root / name for name in REQUIRED_INPUTS}
    sources.update(runtime + crypto + [root / 'auth_exports.map', root / 'auth_loader.cpp'])
    sources.update(path for path in root.glob('*.hpp') if path.name not in ('auth_build.hpp', 'config_key.hpp'))
    sources.update(root.glob('*.h'))
    for directory in ('runtime', 'cpu-directory', 'third_party/zygisk',
                      'third_party/mbedtls/include', 'third_party/mbedtls/library', 'third_party/monocypher'):
        sources.update(path for path in (root / directory).rglob('*')
                       if path.is_file() and path.suffix in ('.h', '.hpp', '.inc'))
    return {path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(sources)}


def build_redaction(root, toolchain, output, headers):
    """Build callbacks independently and bind the main module to the exact two immutable helper images."""
    suffix = '.exe' if sys.platform == 'win32' else ''
    compiler = toolchain / ('clang++' + suffix)
    records = []
    for abi, target in (('arm64', 'aarch64-linux-android26'), ('armv7', 'armv7a-linux-androideabi26')):
        image = output / ('nativeprofile-gpu-redaction-' + abi + '.so')
        execute([compiler, '--target=' + target, '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror',
                 '-fPIC', '-shared', '-static-libstdc++', '-fno-exceptions', '-fvisibility=hidden',
                 '-ffunction-sections', '-fdata-sections', '-Wl,--gc-sections', '-Wl,--exclude-libs,ALL',
                 '-Wl,--no-undefined', '-Wl,-z,relro,-z,now', '-Wl,-z,max-page-size=16384',
                 root / 'runtime/gpu-redaction-runtime.cpp', '-o', image, '-ldl'],
                output / ('gpu-redaction-' + abi + '.log'), headers)
        execute([toolchain / ('llvm-strip' + suffix), '--strip-unneeded', image],
                output / ('gpu-redaction-strip-' + abi + '.log'), headers)
        records.append({'abi': abi, 'file': image.name, 'bytes': image.stat().st_size,
                        'sha256': hashlib.sha256(image.read_bytes()).hexdigest()})
    return records


def pinned_redaction(root, directory, output):
    """Reuse an accepted helper pair only when its complete public source closure and exact ELF bytes still match."""
    manifest = json.loads((directory / 'manifest.json').read_text(encoding='utf-8'))
    expected_sources = {'runtime/gpu-redaction-runtime.cpp', 'runtime/gpu-redaction-api.hpp',
                        'runtime/gpu-redaction.hpp', 'runtime/gpu-redaction-hooks.hpp',
                        'runtime/gpu-vulkan-redaction.hpp'}
    if set(manifest['public_sources']) != expected_sources:
        raise ValueError('Pinned GPU helper source closure is incomplete')
    for name, expected in manifest['public_sources'].items():
        if hashlib.sha256((root / name).read_bytes()).hexdigest() != expected:
            raise ValueError('Pinned GPU helper source differs: ' + name)
    rows = manifest['images']
    if len(rows) != 2 or {row['abi'] for row in rows} != {'arm64', 'armv7'}:
        raise ValueError('Pinned GPU helper ABI pair is incomplete')
    records = []
    for row in rows:
        filename = 'nativeprofile-gpu-redaction-' + row['abi'] + '.so'
        if row['file'] != filename:
            raise ValueError('Unexpected pinned GPU helper filename')
        image = (directory / filename).read_bytes()
        machine = 183 if row['abi'] == 'arm64' else 40
        if (len(image) != row['bytes'] or hashlib.sha256(image).hexdigest() != row['sha256'] or
                image[:4] != b'\x7fELF' or int.from_bytes(image[18:20], 'little') != machine):
            raise ValueError('Pinned GPU helper bytes or ELF ABI differ: ' + filename)
        (output / filename).write_bytes(image)
        records.append({key: row[key] for key in ('abi', 'file', 'bytes', 'sha256')})
    (output / 'pinned-gpu-origin.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
    return records


def build(root, ndk, output, variant, headers, redaction_directory=None):
    """Link both real ABIs and helpers with original flags, retaining matching public-source and output digests."""
    sys.path.insert(0, str(root))
    from runtime_baseline import verify_baseline
    verify_baseline(root)
    metadata = validate_build_metadata(root, variant, headers)
    public_sources = public_source_hashes(root)
    runtime, crypto = source_inputs(root)
    suffix = '.exe' if sys.platform == 'win32' else ''
    host = 'windows-x86_64' if suffix else 'linux-x86_64'
    toolchain = ndk / 'toolchains/llvm/prebuilt' / host / 'bin'
    cc, cxx, ar = (toolchain / (name + suffix) for name in ('clang', 'clang++', 'llvm-ar'))
    if not all(tool.is_file() for tool in (cc, cxx, ar)):
        raise ValueError('The configured native-host NDK toolchain is unavailable')
    output.mkdir(parents=True, exist_ok=True)
    records, tools = [], []
    with tempfile.TemporaryDirectory(prefix='na-runtime-build-') as temporary:
        private = Path(temporary)
        for name, value in headers.items():
            destination = private / name
            destination.write_text(value, encoding='utf-8')
            destination.chmod(0o600)
        redaction = (pinned_redaction(root, redaction_directory, output) if redaction_directory is not None
                     else build_redaction(root, toolchain, output, headers))
        binding = '#pragma once\n' + ''.join(
            '#define NATIVEPROFILE_GPU_REDACTION_' + row['abi'].upper() + '_SHA256 "' + row['sha256'] + '"\n'
            for row in redaction)
        (private / 'gpu-redaction-binding.hpp').write_text(binding, encoding='utf-8')
        for abi, target, basename in (('arm64', 'aarch64-linux-android26', 'arm64-v8a.so'),
                                      ('armv7', 'armv7a-linux-androideabi26', 'armeabi-v7a.so')):
            objects = []
            common = ['--target=' + target, '-O2', '-fPIC', '-fvisibility=hidden',
                      '-ffunction-sections', '-fdata-sections', '-DMBEDTLS_CONFIG_FILE="auth_tls_config.h"',
                      '-I', root, '-I', root / 'third_party/mbedtls/include',
                      '-I', root / 'third_party/mbedtls/library', '-I', root / 'third_party/monocypher']
            for source in crypto:
                obj = private / (abi + '-' + source.stem + '.o')
                execute([cc, '-std=c99', *common, '-c', source, '-o', obj],
                        output / ('crypto-' + abi + '-' + source.stem + '.log'), headers)
                objects.append(obj)
            archive = private / ('libauthcrypto-' + abi + '.a')
            execute([ar, 'rcs', archive, *objects], output / ('archive-' + abi + '.log'), headers)
            library = output / basename
            flags = ['-std=c++17', '-static-libstdc++', '-fno-exceptions', '-DJSON_NOEXCEPTION',
                     '-I', private, '-I', root / 'runtime', '-Wl,--gc-sections',
                     '-Wl,-z,relro,-z,now', '-Wl,--exclude-libs,ALL', '-Wl,--no-undefined', '-shared',
                     '-Wl,--version-script=' + str(root / 'auth_exports.map'),
                     '-DNATIVEPROFILE_DEBUG=' + ('1' if variant == 'debug' else '0')]
            if abi == 'arm64':
                flags.append('-Wl,-z,max-page-size=16384')
            flags.extend(['-g1'] if variant == 'debug' else ['-flto=thin'])
            execute([cxx, *common, *flags, '-o', library, *runtime, archive, '-llog', '-ldl'],
                    output / ('runtime-' + abi + '-' + variant + '.log'), headers)
            if variant == 'release':
                execute([toolchain / ('llvm-strip' + suffix), '--strip-unneeded', library],
                        output / ('strip-' + abi + '.log'), headers)
            # Every package variant needs helpers with the exact same local build identity as its libraries.
            helper_flags = ['-std=c++17', '-static-libstdc++', '-fno-exceptions', '-DJSON_NOEXCEPTION',
                '-I', private, '-I', root / 'runtime', '-Wl,--gc-sections', '-Wl,-z,relro,-z,now',
                '-Wl,--exclude-libs,ALL', *(['-g1'] if variant == 'debug' else ['-flto=thin'])]
            if abi == 'arm64':
                helper_flags.append('-Wl,-z,max-page-size=16384')
            status_sources = [root / 'runtime' / name for name in (
                'status.cpp', 'auth.cpp', 'auth_device.cpp', 'cache_client.cpp')]
            for role, sources, libraries in (
                    ('status', status_sources, [archive]),
                    ('boot', [root / 'auth_loader.cpp'], ['-ldl'])):
                destination = output / ('nativeprofile-' + role + '-' + abi)
                execute([cxx, *common, *helper_flags, '-o', destination, *sources, *libraries],
                        output / (role + '-' + abi + '-' + variant + '.log'), headers)
                if variant == 'release':
                    execute([toolchain / ('llvm-strip' + suffix), '--strip-unneeded', destination],
                            output / ('strip-' + role + '-' + abi + '.log'), headers)
                tools.append({'abi': abi, 'variant': variant, 'role': role, 'file': destination.name,
                    'bytes': destination.stat().st_size, 'sha256': hashlib.sha256(destination.read_bytes()).hexdigest()})
            records.append({'abi': abi, 'variant': variant, 'file': basename,
                            'bytes': library.stat().st_size,
                            'sha256': hashlib.sha256(library.read_bytes()).hexdigest()})
            print('PASS linked runtime ABI=' + abi + ' variant=' + variant, flush=True)
    verify_baseline(root)
    if public_source_hashes(root) != public_sources:
        raise ValueError('Public runtime sources changed during compilation')
    (output / 'runtime-build.json').write_text(json.dumps(
        {'libraries': records, 'tools': tools, 'redaction': redaction,
         'public_sources': public_sources, 'metadata': metadata}, indent=2) + '\n', encoding='utf-8')
    (output / 'SHA256SUMS').write_text(''.join(row['sha256'] + '  ' + row['file'] + '\n' for row in [*records, *tools, *redaction]), encoding='utf-8')


def main():
    """Validate inputs locally with --check-inputs, or perform the authorized cloud build."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--ndk', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--variant', choices=('debug', 'release'), default='debug')
    parser.add_argument('--redaction-images', type=Path,
                        help='Accepted immutable helper pair plus manifest.json with its full public source hashes')
    parser.add_argument('--check-inputs', action='store_true')
    args = parser.parse_args()
    runtime, crypto = source_inputs(args.root)
    if args.check_inputs:
        print(json.dumps({'runtime': [str(p.relative_to(args.root)) for p in runtime],
                          'crypto': [str(p.relative_to(args.root)) for p in crypto]}, indent=2))
        return
    if args.ndk is None or args.output is None:
        parser.error('--ndk and --output are required for a cloud build')
    build(args.root.resolve(), args.ndk.resolve(), args.output.resolve(), args.variant, private_headers(),
          args.redaction_images.resolve() if args.redaction_images else None)


if __name__ == '__main__':
    main()
