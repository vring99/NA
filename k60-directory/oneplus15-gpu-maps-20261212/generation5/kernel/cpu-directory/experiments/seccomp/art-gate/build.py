"""Build a standalone self-owned ART compatibility fixture; this tool never installs an APK or modifies NA."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import zipfile


def sha256(path):
    """Hash a complete public source or artifact without reading production keys or configuration."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def execute(command, output, name, environment=None):
    """Save exact arguments and compiler diagnostics, while test passwords remain only in an inherited environment."""
    result = subprocess.run([str(part) for part in command], capture_output=True, text=True,
                            encoding='utf-8', errors='replace', timeout=120, env=environment)
    record = {'command': [str(part) for part in command], 'exit_code': result.returncode,
              'stdout': result.stdout, 'stderr': result.stderr}
    (output / (name + '.json')).write_text(json.dumps(record, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    if result.returncode:
        print(result.stdout + result.stderr, end='')
        raise RuntimeError('Fixture build failed: ' + name)
    return record


def build(sdk, ndk, jdk, output):
    """Compile the isolated ARM64 fixture and sign it with a new task-local test key, keeping all production inputs out."""
    source = Path(__file__).resolve().parent
    windows = sys.platform == 'win32'
    suffix = '.exe' if windows else ''
    java, javac, keytool = (jdk / 'bin' / (name + suffix) for name in ('java', 'javac', 'keytool'))
    tools = sdk / 'build-tools/36.0.0'
    platform = sdk / 'platforms/android-37.2/android.jar'
    cc = ndk / ('toolchains/llvm/prebuilt/' + ('windows-x86_64' if windows else 'linux-x86_64') + '/bin/clang++' + suffix)
    for path in (java, javac, keytool, cc, platform, tools / ('aapt2' + suffix), tools / ('zipalign' + suffix),
                 tools / 'lib/d8.jar', tools / 'lib/apksigner.jar'):
        if not path.is_file():
            raise ValueError('Missing explicit fixture tool: ' + str(path))
    if output.exists():
        raise ValueError('Use a new output directory to avoid stale signed test artifacts')
    output.mkdir(parents=True)
    classes, dex = output / 'classes', output / 'dex'
    classes.mkdir(); dex.mkdir()
    library = output / 'libruntimefixture.so'
    execute([cc, '--target=aarch64-linux-android29', '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror',
             '-fPIC', '-fvisibility=hidden', '-static-libstdc++', '-shared', '-Wl,--no-undefined',
             '-Wl,-z,relro,-z,now', '-Wl,-z,max-page-size=16384', source / 'runtime-gate.cpp', '-o', library],
            output, '01-native')
    java_sources = sorted((source / 'src').rglob('*.java'))
    execute([javac, '-encoding', 'UTF-8', '-source', '8', '-target', '8', '-Xlint:-options', '-classpath', platform,
             '-d', classes, *java_sources], output, '02-java')
    execute([java, '-cp', tools / 'lib/d8.jar', 'com.android.tools.r8.D8', '--min-api', '29', '--lib', platform,
             '--output', dex, *sorted(classes.rglob('*.class'))], output, '03-dex')
    base = output / 'base.apk'
    execute([tools / ('aapt2' + suffix), 'link', '-I', platform, '--manifest', source / 'AndroidManifest.xml',
             '--min-sdk-version', '29', '--target-sdk-version', '35', '-o', base], output, '04-manifest')
    unaligned, aligned, signed = (output / name for name in ('unaligned.apk', 'aligned.apk', 'runtime-fixture.apk'))
    with zipfile.ZipFile(base) as original, zipfile.ZipFile(unaligned, 'w') as package:
        for item in original.infolist():
            package.writestr(item, original.read(item.filename))
        package.write(dex / 'classes.dex', 'classes.dex', compress_type=zipfile.ZIP_DEFLATED)
        package.write(library, 'lib/arm64-v8a/libruntimefixture.so', compress_type=zipfile.ZIP_DEFLATED)
    execute([tools / ('zipalign' + suffix), '-P', '16', '-f', '4', unaligned, aligned], output, '05-align')
    environment = os.environ.copy()
    environment['NA_RUNTIME_FIXTURE_PASSWORD'] = secrets.token_hex(24)
    keystore = output / 'fixture-test-key.jks'
    execute([keytool, '-genkeypair', '-alias', 'runtimefixture', '-keyalg', 'RSA', '-keysize', '2048',
             '-validity', '7', '-dname', 'CN=NA Runtime Fixture', '-keystore', keystore,
             '-storepass:env', 'NA_RUNTIME_FIXTURE_PASSWORD', '-keypass:env', 'NA_RUNTIME_FIXTURE_PASSWORD', '-noprompt'],
            output, '06-test-key', environment)
    execute([java, '-jar', tools / 'lib/apksigner.jar', 'sign', '--ks', keystore, '--ks-key-alias', 'runtimefixture',
             '--ks-pass', 'env:NA_RUNTIME_FIXTURE_PASSWORD', '--key-pass', 'env:NA_RUNTIME_FIXTURE_PASSWORD',
             '--out', signed, aligned], output, '07-sign', environment)
    environment.pop('NA_RUNTIME_FIXTURE_PASSWORD', None)
    verification = execute([java, '-jar', tools / 'lib/apksigner.jar', 'verify', '--verbose', '--print-certs', signed],
                           output, '08-verify')
    execute([tools / ('zipalign' + suffix), '-c', '-P', '16', '4', signed], output, '09-verify-alignment')
    receipt = {'kind': 'self-owned-art-compatibility-fixture', 'package': 'io.nativeprofile.runtimefixture',
               'scope': 'getppid notification and thread synchronization only; original parent PID is returned',
               'cpu_routing_tested': False, 'production_integrated': False, 'duck_tested': False,
               'installed': False, 'apk': str(signed), 'apk_sha256': sha256(signed), 'apk_bytes': signed.stat().st_size,
               'source_sha256': {str(path.relative_to(source)): sha256(path) for path in
                                 [source / 'AndroidManifest.xml', source / 'runtime-gate.cpp', source / 'build.py', *java_sources]},
               'signature_verified': verification['exit_code'] == 0}
    (output / 'build-receipt.json').write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(receipt, ensure_ascii=False))


def main():
    """Require explicit Android/JDK toolchains and a new output directory; device operations are outside this script."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sdk', type=Path, required=True)
    parser.add_argument('--ndk', type=Path, required=True)
    parser.add_argument('--jdk', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    build(args.sdk.resolve(), args.ndk.resolve(), args.jdk.resolve(), args.output.resolve())


if __name__ == '__main__':
    main()
