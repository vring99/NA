"""Package only the exact independent callback images bound into the matching main runtime."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import zipfile


def digest(path):
    """Hash actual artifact bytes without trusting filenames or an earlier build directory."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def execute(arguments, output, name, environment=None):
    """Run literal Android tools; private signer passwords travel only through the child environment."""
    result = subprocess.run([str(value) for value in arguments], capture_output=True, text=True,
                            encoding='utf-8', errors='replace', env=environment, timeout=120)
    (output / (name + '.log')).write_text(result.stdout + result.stderr, encoding='utf-8')
    if result.returncode:
        raise RuntimeError(name + ' failed:\n' + result.stdout + result.stderr)
    return result.stdout


def write_entry(archive, name, data, compression=zipfile.ZIP_DEFLATED):
    """Fix ZIP metadata so unchanged callback bytes and signer produce the same installable APK on rebuild."""
    entry = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
    entry.compress_type = compression
    entry.create_system = 3
    entry.external_attr = 0o100644 << 16
    archive.writestr(entry, data)


def build(sdk, jdk, runtime, output, signing, platform=None):
    """Create the runtime-bound native-only APK; an explicit Android JAR supports the Linux cloud build."""
    output.mkdir(parents=True, exist_ok=False)
    record = json.loads((runtime / 'runtime-build.json').read_text(encoding='utf-8'))
    rows = record.get('redaction', [])
    if len(rows) != 2 or {row['abi'] for row in rows} != {'arm64', 'armv7'}:
        raise ValueError('Both exact runtime-bound GPU redaction images are required')
    images = {}
    for row in rows:
        image = runtime / row['file']
        if image.parent != runtime or digest(image) != row['sha256']:
            raise ValueError('GPU redaction image differs from the paired runtime receipt')
        images[row['abi']] = image
    tools = sdk / 'build-tools/36.0.0'
    suffix = '.exe' if os.name == 'nt' else ''
    java, keytool = (jdk / 'bin' / (name + suffix) for name in ('java', 'keytool'))
    platform = Path(platform) if platform is not None else sdk / 'platforms/android-37.2/android.jar'
    signing.mkdir(parents=True, exist_ok=True)
    keystore, private_path = signing / 'runtime.jks', signing / 'private.json'
    if keystore.exists() != private_path.exists():
        raise ValueError('Redaction signer is incomplete; preserve the remaining signing file')
    environment = os.environ.copy()
    if not keystore.exists():
        password = secrets.token_hex(32)
        environment['NA_REDACTION_SIGNER_PASSWORD'] = password
        execute([keytool, '-genkeypair', '-alias', 'redaction', '-keyalg', 'RSA', '-keysize', '3072',
                 '-validity', '10000', '-dname', 'CN=NativeProfile GPU Metadata Runtime',
                 '-keystore', keystore, '-storepass:env', 'NA_REDACTION_SIGNER_PASSWORD',
                 '-keypass:env', 'NA_REDACTION_SIGNER_PASSWORD', '-noprompt'], output, 'key', environment)
        private_path.write_text(json.dumps({'password': password}), encoding='utf-8')
    else:
        environment['NA_REDACTION_SIGNER_PASSWORD'] = json.loads(private_path.read_text())['password']
    certificate = output / 'certificate.der'
    execute([keytool, '-exportcert', '-keystore', keystore, '-alias', 'redaction', '-file', certificate,
             '-storepass:env', 'NA_REDACTION_SIGNER_PASSWORD'], output, 'certificate', environment)
    identity = hashlib.sha256(b'nativeprofile-gpu-redaction-v1\0' +
        images['arm64'].read_bytes() + images['armv7'].read_bytes() + certificate.read_bytes()).hexdigest()[:20]
    package = 'io.nativeprofile.gpuredaction.runtime.h' + identity
    manifest = output / 'AndroidManifest.xml'
    manifest.write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="' + package +
        '" android:versionCode="1" android:versionName="' + identity + '" android:installLocation="internalOnly">'
        '<uses-sdk android:minSdkVersion="26" android:targetSdkVersion="35"/>'
        '<application android:label="NativeProfile GPU Metadata Runtime" android:hasCode="false" '
        'android:extractNativeLibs="true" android:multiArch="true" android:allowBackup="false"/></manifest>',
        encoding='utf-8')
    base, unsigned, aligned, signed = (output / name for name in (
        'base.apk', 'unsigned.apk', 'aligned.apk', 'nativeprofile-gpu-redaction.apk'))
    execute([tools / ('aapt2' + suffix), 'link', '-I', platform,
             '--manifest', manifest, '-o', base], output, 'manifest')
    with zipfile.ZipFile(base) as source, zipfile.ZipFile(unsigned, 'w') as archive:
        for item in source.infolist():
            write_entry(archive, item.filename, source.read(item.filename), item.compress_type)
        for abi, android_abi in (('arm64', 'arm64-v8a'), ('armv7', 'armeabi-v7a')):
            write_entry(archive, 'lib/' + android_abi + '/libnativeprofile_gpu_redaction.so',
                        images[abi].read_bytes())
    execute([tools / ('zipalign' + suffix), '-P', '16', '-f', '4', unsigned, aligned], output, 'align')
    execute([java, '-jar', tools / 'lib/apksigner.jar', 'sign', '--v1-signing-enabled', 'false', '--ks', keystore, '--ks-key-alias', 'redaction',
             '--ks-pass', 'env:NA_REDACTION_SIGNER_PASSWORD', '--key-pass', 'env:NA_REDACTION_SIGNER_PASSWORD',
             '--out', signed, aligned], output, 'sign', environment)
    verification = execute([java, '-jar', tools / 'lib/apksigner.jar', 'verify', '--print-certs', signed],
                           output, 'verify')
    execute([tools / ('zipalign' + suffix), '-c', '-P', '16', '4', signed], output, 'verify-alignment')
    if 'Signer #1 certificate SHA-256 digest: ' + digest(certificate) not in verification:
        raise ValueError('Redaction APK signer does not match its content identity')
    with zipfile.ZipFile(signed) as archive:
        expected = {'AndroidManifest.xml', 'resources.arsc', *( 'lib/' + abi + '/libnativeprofile_gpu_redaction.so'
                     for abi in ('arm64-v8a', 'armeabi-v7a'))}
        if set(archive.namelist()) != expected:
            raise ValueError('Unexpected code or resources in the native-only redaction APK')
        if archive.getinfo('resources.arsc').file_size != 40:
            raise ValueError('Expected only the empty resource table emitted by the pinned aapt2')
        if archive.getinfo('resources.arsc').compress_type != zipfile.ZIP_STORED:
            raise ValueError('Android R+ requires an uncompressed resources.arsc')
        for abi, android_abi in (('arm64', 'arm64-v8a'), ('armv7', 'armeabi-v7a')):
            if archive.read('lib/' + android_abi + '/libnativeprofile_gpu_redaction.so') != images[abi].read_bytes():
                raise ValueError('Packaged redaction image changed')
    configuration = ('REDACTION_PACKAGE=' + package + '\nREDACTION_APK_SHA256=' + digest(signed) + '\n' +
        ''.join('REDACTION_' + abi.upper() + '_SHA256=' + digest(images[abi]) + '\n' for abi in ('arm64', 'armv7')))
    (output / 'nativeprofile-gpu-redaction.conf').write_text(configuration, encoding='utf-8', newline='\n')
    (output / 'provenance.json').write_text(json.dumps({
        'package': package, 'apk_sha256': digest(signed), 'certificate_sha256': digest(certificate),
        'helpers': rows, 'native_only': True}, indent=2) + '\n', encoding='utf-8')
    return {'bin/nativeprofile-gpu-redaction.apk': signed.read_bytes(),
            'bin/nativeprofile-gpu-redaction.conf': configuration.encode()}
