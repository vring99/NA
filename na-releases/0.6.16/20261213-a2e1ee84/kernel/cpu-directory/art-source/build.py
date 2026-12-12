"""Build a self-owned real ART SOURCE fixture, without seccomp or production NA inputs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import zipfile


def execute(command, output, name, environment=None):
    """Retain exact build diagnostics while ephemeral signing passwords remain in child environment only."""
    result = subprocess.run([str(part) for part in command], capture_output=True, text=True,
                            encoding='utf-8', errors='replace', timeout=120, env=environment)
    record = {'command': [str(part) for part in command], 'exit_code': result.returncode,
              'stdout': result.stdout, 'stderr': result.stderr}
    (output / (name + '.json')).write_text(json.dumps(record, ensure_ascii=False, indent=2) + '\n',
                                         encoding='utf-8')
    if result.returncode:
        raise RuntimeError(result.stdout + result.stderr)
    return record


def main():
    """Compile both client ABIs and sign only this disposable package with a fresh local test key."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sdk', type=Path, required=True)
    parser.add_argument('--ndk', type=Path, required=True)
    parser.add_argument('--jdk', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--catalog', type=Path)
    args = parser.parse_args()
    source = Path(__file__).resolve().parent
    output = args.output.resolve()
    if output.exists():
        raise ValueError('Use a fresh output directory')
    output.mkdir(parents=True)
    suffix = '.exe' if sys.platform == 'win32' else ''
    host = 'windows-x86_64' if suffix else 'linux-x86_64'
    tools = args.sdk / 'build-tools/36.0.0'
    platform = args.sdk / 'platforms/android-37.2/android.jar'
    java, javac, keytool = (args.jdk / 'bin' / (name + suffix) for name in ('java', 'javac', 'keytool'))
    compiler = args.ndk / ('toolchains/llvm/prebuilt/' + host + '/bin/clang++' + suffix)
    libraries = {}
    for abi, target in [('arm64-v8a', 'aarch64-linux-android29'),
                        ('armeabi-v7a', 'armv7a-linux-androideabi29')]:
        library = output / ('libsysfsfixture-' + abi + '.so')
        execute([compiler, '--target=' + target, '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror',
                 '-fPIC', '-fvisibility=hidden', '-static-libstdc++', '-shared', '-Wl,--no-undefined',
                 '-Wl,-z,relro,-z,now', '-Wl,-z,max-page-size=16384',
                 source / 'source-jni.cpp', source / 'route-jni.cpp', source / 'runtime-jni.cpp',
                 '-o', library], output, 'native-' + abi)
        libraries[abi] = library
    classes, dex = output / 'classes', output / 'dex'
    classes.mkdir()
    dex.mkdir()
    java_sources = sorted((source / 'src').rglob('*.java'))
    execute([javac, '-encoding', 'UTF-8', '-source', '8', '-target', '8', '-Xlint:-options',
             '-classpath', platform, '-d', classes, *java_sources], output, 'java')
    execute([java, '-cp', tools / 'lib/d8.jar', 'com.android.tools.r8.D8', '--min-api', '29',
             '--lib', platform, '--output', dex, *sorted(classes.rglob('*.class'))], output, 'dex')
    base, unaligned, aligned, signed = (output / name for name in
                                       ('base.apk', 'unaligned.apk', 'aligned.apk', 'source-fixture.apk'))
    execute([tools / ('aapt2' + suffix), 'link', '-I', platform, '--manifest', source / 'AndroidManifest.xml',
             '--min-sdk-version', '29', '--target-sdk-version', '35', '-o', base], output, 'manifest')
    with zipfile.ZipFile(base) as original, zipfile.ZipFile(unaligned, 'w') as package:
        for item in original.infolist():
            package.writestr(item, original.read(item.filename))
        package.write(dex / 'classes.dex', 'classes.dex', compress_type=zipfile.ZIP_DEFLATED)
        for abi, library in libraries.items():
            package.write(library, 'lib/' + abi + '/libsysfsfixture.so', compress_type=zipfile.ZIP_DEFLATED)
        catalog = args.catalog or source.parents[3] / 'res/nativeprofile/config.json'
        package.write(catalog, 'assets/reference.json', compress_type=zipfile.ZIP_DEFLATED)
    execute([tools / ('zipalign' + suffix), '-P', '16', '-f', '4', unaligned, aligned], output, 'align')
    environment = os.environ.copy()
    environment['NA_SOURCE_FIXTURE_PASSWORD'] = secrets.token_hex(24)
    keystore = output / 'fixture-test-key.jks'
    execute([keytool, '-genkeypair', '-alias', 'sourcefixture', '-keyalg', 'RSA', '-keysize', '2048',
             '-validity', '7', '-dname', 'CN=NA SOURCE Fixture', '-keystore', keystore,
             '-storepass:env', 'NA_SOURCE_FIXTURE_PASSWORD', '-keypass:env', 'NA_SOURCE_FIXTURE_PASSWORD',
             '-noprompt'], output, 'test-key', environment)
    execute([java, '-jar', tools / 'lib/apksigner.jar', 'sign', '--ks', keystore,
             '--ks-key-alias', 'sourcefixture', '--ks-pass', 'env:NA_SOURCE_FIXTURE_PASSWORD',
             '--key-pass', 'env:NA_SOURCE_FIXTURE_PASSWORD', '--out', signed, aligned],
            output, 'sign', environment)
    environment.pop('NA_SOURCE_FIXTURE_PASSWORD', None)
    execute([java, '-jar', tools / 'lib/apksigner.jar', 'verify', '--verbose', signed], output, 'verify')
    execute([tools / ('zipalign' + suffix), '-c', '-P', '16', '4', signed], output, 'verify-align')
    receipt = {'package': 'io.nativeprofile.sysfsfixture', 'seccomp_used': False,
               'system_path_routed': False, 'production_integrated': False, 'duck_acceptance': False,
               'apk_sha256': hashlib.sha256(signed.read_bytes()).hexdigest(),
               'inputs': {str(path.relative_to(source)): hashlib.sha256(path.read_bytes()).hexdigest()
                          for path in [source / 'source-jni.cpp', source / 'route-jni.cpp', source / 'AndroidManifest.xml',
                                       source / 'build.py', source / 'runtime-jni.cpp', *java_sources]},
               'catalog_sha256': hashlib.sha256(catalog.read_bytes()).hexdigest()}
    (output / 'build-receipt.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(receipt))


if __name__ == '__main__':
    main()
