"""Independently verify delivered ZIP signatures, file bytes, metadata and actual ELF properties."""
import base64
import os
from contextlib import ExitStack
import hashlib
import io
import json
import pathlib
import re
import subprocess
import sys
import zipfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cpu_artifacts import verify_cpu_payloads
from namespace_artifacts import verify_namespace_payloads
from file_view_artifacts import verify_file_view_payloads
from cpu_directory_artifacts import verify_payloads as verify_cpu_directory_payloads
from policy_artifacts import verify as verify_policy_payloads
from runtime_layout import GROUPS as BACKEND_GROUPS, runtime_name, runtime_assets, checksum_bytes
from runtime_baseline import BASELINE, REQUIRED_INPUTS

root = pathlib.Path(__file__).resolve().parent
public_hex = 'ddf9535af7ae552525696bb0cc363adf6a51985e48178633bd69d3bf894eefa5'
public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))
readelf = pathlib.Path(os.environ.get('ANDROID_NDK_HOME', str(root / 'build/toolchains/android-ndk-r27d'))) / 'toolchains/llvm/prebuilt/windows-x86_64/bin/llvm-readelf.exe'
output = root / 'build/package-verification'
output.mkdir(parents=True, exist_ok=True)
metadata = dict(line.split('=', 1) for line in (root / 'module/module.prop').read_text(encoding='utf-8').splitlines() if '=' in line)
expected_version = metadata['version']
expected_code = metadata['versionCode']


def require(condition, message):
    """Abort delivery checks at the first unsigned, inconsistent or unexpected artifact."""
    if not condition:
        raise AssertionError(message)


def verify_runtime_sources(archive, manifest, source):
    """Verify the model/CPU source companion and reject every retired GPU execution payload."""
    require(source is not None, 'Runtime source companion missing')
    require(manifest.get('features') == {'model': True, 'cpu': True, 'gpu': False, 'gpu_metadata_redaction': True},
            'Unexpected runtime feature set')
    baseline = json.loads(source.read('runtime/source/runtime/RUNTIME_BASELINE.json'))
    require(baseline == json.loads(BASELINE.read_text(encoding='utf-8')), 'Reviewed runtime baseline differs')
    require(set(baseline['files']) == REQUIRED_INPUTS and baseline['gpu_supported'] is False, 'Runtime baseline incomplete')
    main_sources = json.loads(source.read('runtime/main-sources.json'))
    for name, digest in main_sources.items():
        require(hashlib.sha256(source.read('runtime/source/' + name)).hexdigest() == digest, 'Runtime source differs: ' + name)
    for name, digest in baseline['files'].items():
        require(main_sources.get(name) == digest, 'Reviewed runtime pin missing: ' + name)
    names = archive.namelist()
    require(not any((name.endswith('.apk') and name != 'bin/nativeprofile-gpu-redaction.apk') or
                    'libnativeprofile_gpu.so' in name or name.startswith('bin/.gpu-runtime-') for name in names),
            'Retired GPU binary packaged')
    require('gpu-runtime.sh' not in names and 'bin/nativeprofile-gpu-runtime.conf' not in names, 'Retired GPU installer metadata packaged')
    require('retire-gpu.sh' in manifest['files'], 'Legacy retirement helper unsigned')
    dex = archive.read('bin/nativeprofile-apps.dex')
    require(b'io/nativeprofile/apps/RetiredRuntimePackages' in dex, 'Signed legacy retirement verifier missing')
    require(b'io/nativeprofile/apps/GpuRuntimePackages' not in dex, 'Retired discovery class leaked from stale build cache')
    retirement = archive.read('retire-gpu.sh')
    require(b'pm uninstall' in retirement and b'pm install' not in retirement, 'Retirement must use PackageManager uninstall only')
    require(b'setprop' not in retirement and b'zygote' not in retirement, 'Retirement may not alter system startup properties')
    for abi in ('arm64-v8a', 'armeabi-v7a'):
        image = archive.read('zygisk/' + abi + '.so')
        for marker in (b'libnativeprofile_gpu.so', b'gpu_identity scope=', b'gpu_controller_exit', b'gpu_container_failed', b'gpu_path pid='):
            require(marker not in image, 'Retired GPU execution remains: ' + marker.decode())
    verify_redaction_runtime(archive, manifest)


def verify_redaction_runtime(archive, manifest):
    """Verify the independent signed APK, its complete dual-ABI contents and each main-library hash binding."""
    required = {'gpu-redaction.sh', 'bin/nativeprofile-gpu-redaction.apk', 'bin/nativeprofile-gpu-redaction.conf'}
    require(required.issubset(manifest['files']), 'Independent redaction lifecycle or artifacts unsigned')
    rows = archive.read('bin/nativeprofile-gpu-redaction.conf').decode().splitlines()
    require(len(rows) == 4 and all(row.count('=') == 1 for row in rows), 'Invalid redaction config')
    configuration = dict(row.split('=', 1) for row in rows)
    require(set(configuration) == {'REDACTION_PACKAGE', 'REDACTION_APK_SHA256',
            'REDACTION_ARM64_SHA256', 'REDACTION_ARMV7_SHA256'}, 'Unexpected redaction config')
    require(re.fullmatch(r'io\.nativeprofile\.gpuredaction\.runtime\.h[0-9a-f]{20}',
                         configuration['REDACTION_PACKAGE']), 'Invalid redaction package')
    apk = archive.read('bin/nativeprofile-gpu-redaction.apk')
    require(hashlib.sha256(apk).hexdigest() == configuration['REDACTION_APK_SHA256'], 'Redaction APK hash mismatch')
    with zipfile.ZipFile(io.BytesIO(apk)) as container:
        expected = {'AndroidManifest.xml', 'resources.arsc', 'lib/arm64-v8a/libnativeprofile_gpu_redaction.so',
                    'lib/armeabi-v7a/libnativeprofile_gpu_redaction.so'}
        require(set(container.namelist()) == expected, 'Unexpected executable content in redaction APK')
        require(container.getinfo('resources.arsc').file_size == 40, 'Unexpected redaction resources')
        require(container.getinfo('resources.arsc').compress_type == zipfile.ZIP_STORED,
                'Android R+ resource table must be uncompressed')
        for abi, short in (('arm64-v8a', 'ARM64'), ('armeabi-v7a', 'ARMV7')):
            image = container.read('lib/' + abi + '/libnativeprofile_gpu_redaction.so')
            digest = hashlib.sha256(image).hexdigest()
            require(digest == configuration['REDACTION_' + short + '_SHA256'], 'Redaction helper ABI/hash mismatch')
            require(digest.encode() in archive.read('zygisk/' + abi + '.so'), 'Main runtime does not bind exact redaction helper')
            helper = output / ('redaction-' + abi + '.so')
            helper.write_bytes(image)
            elf = subprocess.check_output([str(readelf), '-lW', '--dyn-syms', str(helper)], text=True)
            require('nativeprofile_gpu_redaction_install' in elf, 'Independent redaction export absent')
            for line in elf.splitlines():
                if line.strip().startswith('LOAD'):
                    require(int(line.split()[-1], 16) >= 16384, 'Redaction helper lacks 16 KiB alignment')
    apk_path = output / 'nativeprofile-gpu-redaction.apk'
    apk_path.write_bytes(apk)
    sdk = pathlib.Path(os.environ.get('ANDROID_SDK_ROOT', str(pathlib.Path.home() / 'AppData/Local/Android/Sdk')))
    java = pathlib.Path(os.environ.get('JAVA_HOME', 'C:/Program Files/Java/jdk-17')) / 'bin/java.exe'
    subprocess.check_output([str(java), '-jar', str(sdk / 'build-tools/36.0.0/lib/apksigner.jar'),
                             'verify', '--verbose', str(apk_path)], text=True, stderr=subprocess.STDOUT)
    subprocess.check_output([str(sdk / 'build-tools/36.0.0/zipalign.exe'), '-c', '-P', '16', '4', str(apk_path)],
                            text=True, stderr=subprocess.STDOUT)


def verify_framework_compat(archive, manifest, source):
    """Require the signed device-local generator and its exact public source/dependency provenance."""
    required = {'framework-compat.sh', 'bin/nativeprofile-framework-compiler.jar',
                'bin/nativeprofile-framework-agent-arm64.so', 'bin/nativeprofile-framework-agent-armv7.so'}
    require(required.issubset(manifest['files']), 'Framework compatibility payload unsigned')
    generator = archive.read('bin/nativeprofile-framework-compiler.jar')
    provenance = json.loads(source.read('framework-compat/compiler-build.json'))
    require(provenance['sha256'] == hashlib.sha256(generator).hexdigest() and
            provenance['bytes'] == len(generator) and provenance['device_framework_included'] is False,
            'Framework compiler provenance mismatch')
    source_bytes = source.read('runtime/source/framework-compat/GenerateNotificationCompat.java')
    dependencies = source.read('runtime/source/framework-compat/dependencies.json')
    require(provenance['source_sha256'] == hashlib.sha256(source_bytes).hexdigest() and
            provenance['dependencies'] == json.loads(dependencies), 'Framework compiler source mismatch')
    import io
    with zipfile.ZipFile(io.BytesIO(generator)) as jar:
        require(jar.testzip() is None and len(jar.namelist()) == len(set(jar.namelist())),
                'Invalid framework compiler archive')
        require(json.loads(jar.read('META-INF/nativeprofile-dependencies.json')) ==
                json.loads(dependencies), 'Framework compiler dependency lock differs')
        require(any(name.startswith('classes') and name.endswith('.dex') for name in jar.namelist()),
                'Framework compiler DEX missing')
        require(not any(name in archive.namelist() for name in
                        ('NotificationManager.dex', 'NotificationBuilder.dex', 'framework.jar')),
                'Device framework must be generated locally')
    for short, architecture in (('arm64', 'AArch64'), ('armv7', 'ARM')):
        name = 'bin/nativeprofile-framework-agent-' + short + '.so'
        path = output / ('framework-agent-' + short + '.so')
        path.write_bytes(archive.read(name))
        headers = subprocess.check_output([str(readelf), '-h', '-l', '-W', str(path)], text=True)
        symbols = subprocess.check_output([str(readelf), '--dyn-syms', '-W', str(path)], text=True)
        require(architecture in headers, 'Framework agent ABI mismatch')
        require(re.search(r'\bGLOBAL\s+DEFAULT\s+\d+\s+Agent_OnAttach\b', symbols) is not None,
                'Framework agent attach entry missing')
        if short == 'arm64':
            loads = [line.split() for line in headers.splitlines() if line.strip().startswith('LOAD ')]
            require(loads and all(int(line[-1], 16) >= 16384 for line in loads),
                    'Framework agent alignment below 16 KiB')


def verify_lkm(archive, manifest, read):
    """Check signed SUSFS resources against the selected prebuilt manifest and its corresponding sources."""
    if (root / 'susfs-lifecycle/artifacts.json').is_file():
        from susfs_artifacts import verify_lifecycle_payloads
        verify_lifecycle_payloads(read, manifest['files'])
        return
    pinned = json.loads((root / 'susfs-lkm.lock.json').read_text())
    require({'post-fs-data.sh', 'susfs-lkm/SHA256SUMS'}.issubset(manifest['files']), 'LKM boot entry/checksums unsigned')
    artifacts = {('lib/' if name.endswith('.ko') else 'bin/') + name: digest
                 for name, digest in pinned['assets_sha256'].items()}
    artifacts['bin/susfs_probe'] = pinned['probe_sha256']
    expected = ''.join(f'{digest}  susfs-lkm/{name}\n' for name, digest in sorted(artifacts.items())).encode()
    require(archive.read('susfs-lkm/SHA256SUMS') == expected, 'LKM checksum list mismatch')
    for name, digest in artifacts.items():
        data = archive.read('susfs-lkm/' + name)
        require(hashlib.sha256(data).hexdigest() == digest, 'prebuilt LKM artifact changed: ' + name)
        require(data[:6] == b'\x7fELF\x02\x01' and int.from_bytes(data[18:20], 'little') == 183,
                'LKM artifact is not ARM64 ELF: ' + name)
        if name.endswith('.ko'):
            require(int.from_bytes(data[16:18], 'little') == 1, 'LKM is not an ELF relocatable object')
        require('susfs-lkm/' + name not in manifest['files'], 'large artifact unnecessarily hashed on every config read')
    provenance = json.loads(read('susfs-lkm/provenance.json'))
    require(provenance['wrapper_version'] == '0.3.0' and provenance['commit'] == pinned['commit']
            and provenance['assets_sha256'] == pinned['assets_sha256'], 'LKM provenance mismatch')
    require(hashlib.sha256(read('susfs-lkm/source/upstream-source.tar.gz')).hexdigest()
            == pinned['source_sha256'], 'LKM source mismatch')
    require(len(archive.read('susfs-lkm/LICENSE')) > 10000 and
            b'SPDX-License-Identifier: GPL-2.0-only' in read('susfs-lkm/source/susfs_probe.c'), 'LKM source/license missing')
    require(not {'susfs-lkm/customize.sh', 'susfs-lkm/module.prop', 'susfs-lkm/post-fs-data.sh'}.intersection(archive.namelist()),
            'standalone LKM installer was embedded')


for filename in sys.argv[1:]:
    path = pathlib.Path(filename).resolve()
    with ExitStack() as stack:
        archive = stack.enter_context(zipfile.ZipFile(path))
        names = archive.namelist()
        require(len(names) == len(set(names)), 'duplicate ZIP entry')
        require(not any(name.startswith('/') or '..' in name.split('/') for name in names), 'unsafe ZIP path')
        require(not any(token in name.lower() for name in names for token in ['fixture', 'signing-key', 'config.key', 'identity.json', '.auth_boot', '.auth_status', '.config_integrity', '.lock']), 'private/runtime state was packaged')
        envelope = json.loads(archive.read('.manifest.json'))
        payload = base64.b64decode(envelope['payload'], validate=True)
        public.verify(base64.b64decode(envelope['signature'], validate=True), payload)
        manifest = json.loads(payload)
        require(manifest['protocol'] == 'nativeprofile.manifest.v1' and manifest['module'] == 'native_profile', 'wrong manifest identity')
        source = None
        if 'kernel_sources' in manifest:
            companion = manifest['kernel_sources']
            require(re.fullmatch(r'[A-Za-z0-9._-]+\.zip', companion['name']) is not None, 'unsafe source archive name')
            source_path = path.parent / companion['name']
            require(source_path.is_file() and hashlib.sha256(source_path.read_bytes()).hexdigest() == companion['sha256'],
                    'kernel source archive missing or changed')
            source = stack.enter_context(zipfile.ZipFile(source_path))
            source_names = source.namelist()
            require(len(source_names) == len(set(source_names)) and
                    not any(name.startswith('/') or '..' in name.split('/') for name in source_names), 'unsafe source ZIP')
            require(not any('/source/' in name or pathlib.PurePosixPath(name).suffix.lower() in {'.c','.h','.cpp','.hpp','.md','.gz'} or
                            pathlib.PurePosixPath(name).name in {'Makefile','provenance.json'} for name in names),
                    'development material was installed in the module')

        def read_payload(name):
            """Resolve verified bytes; only development material may come from the paired source archive."""
            if name in names:
                return archive.read(name)
            mapped = runtime_name(name)
            if mapped != name and mapped in names:
                return archive.read(mapped)
            require(source is not None and ('/source/' in name or name.endswith(('/README.md', '/provenance.json', '/SHA256SUMS'))),
                    'missing runtime payload: ' + name)
            return source.read(name)

        combined_names = sorted(set(names) | (set(source.namelist()) if source else set()))
        if 'ko/SHA256SUMS' in names:
            records = {group: json.loads(read_payload(group+'/provenance.json')) for group in BACKEND_GROUPS}
            assets = runtime_assets(records)
            require(archive.read('ko/SHA256SUMS') == checksum_bytes(records), 'unified backend checksums differ from compiler provenance')
            require('ko/SHA256SUMS' in manifest['files'], 'unified backend checksum list is unsigned')
            require(not any(name.split('/')[0] in BACKEND_GROUPS for name in names), 'legacy backend directories were installed')
            require({n for n in names if n.endswith('.ko')} == {n for n in assets if n.endswith('.ko')}, 'missing or extra unified KO')
            for mapped, (original, expected) in assets.items():
                require(hashlib.sha256(archive.read(mapped)).hexdigest() == expected, 'unified backend drift: '+mapped)
            combined_names = sorted(set(combined_names) | {original for original, _ in assets.values()})
        acceptance_kmi = manifest.get('acceptance_kmi')
        require(acceptance_kmi in (None, 'android12-5.10'), 'unknown acceptance scope')
        for group in ['cpu-provider', 'namespace-verifier', 'file-view', 'susfs-lkm']:
            provenance = json.loads(read_payload(group + '/provenance.json'))
            require(provenance.get('acceptance_kmi') in (None, acceptance_kmi), 'signed package and backend scope differ')
        verify_policy_payloads(read_payload)
        verify_cpu_payloads(read_payload, combined_names, manifest['files'])
        verify_namespace_payloads(read_payload, combined_names, manifest['files'])
        verify_file_view_payloads(read_payload, combined_names, manifest['files'])
        verify_cpu_directory_payloads(read_payload, acceptance_kmi)
        build = manifest['build']
        require(build in [expected_version + '-release', expected_version + '-debug'], 'wrong build')
        variant = build.rsplit('-', 1)[1]
        version = expected_version + ('-debug' if variant == 'debug' else '')
        require(archive.read('.version') == f'{version}\nbuild={build}\nbuildType={variant}\nversionCode={expected_code}\nconfigProtocol=server-install-v1\n'.encode(), 'version record mismatch')
        prop = archive.read('module.prop').decode()
        scope_property = re.search(r'^acceptanceKmi=(.*)$', prop, re.M)
        require((scope_property[1] if scope_property else None) == acceptance_kmi, 'package scope metadata mismatch')
        require(f'version={version}\n' in prop and f'versionCode={expected_code}\n' in prop and f'buildType={variant}\n' in prop, 'module.prop mismatch')
        require(not any(pathlib.PurePosixPath(name).name.lower() == 'changelog.md' for name in names), 'source-only changelog was packaged')
        require(not {'module.prop', 'customize.sh'}.intersection(manifest['files']), 'installer-removable file was required')
        require(not any(name.startswith('webroot/') for name in manifest['files']), 'removable WebUI was required')
        require('kernel-modules.sh' in manifest['files'], 'shared kernel selector is unsigned')
        require('cpu-directory.sh' in manifest['files'], 'CPU directory boot entry is unsigned')
        require({'identity.sh', 'uninstall.sh'}.issubset(manifest['files']), 'installation lifecycle helpers are unsigned')
        require('bin/magiskpolicy-arm64' in manifest['files'], 'installation label tool is unsigned')
        require('bin/na-policy-guard-arm64' in manifest['files'], 'network policy guard is unsigned')
        require(source is not None, 'policy guard sources missing')
        guard_provenance = json.loads(source.read('policy-guard/provenance.json'))
        require(hashlib.sha256(archive.read('bin/na-policy-guard-arm64')).hexdigest() ==
                guard_provenance['binary_sha256'], 'policy guard binary provenance mismatch')
        for guard_name, guard_digest in guard_provenance['sources'].items():
            require(hashlib.sha256(source.read('policy-guard/' + guard_name)).hexdigest() ==
                    guard_digest, 'policy guard source mismatch: ' + guard_name)
        guard_binary = output / 'na-policy-guard-arm64'
        guard_binary.write_bytes(archive.read('bin/na-policy-guard-arm64'))
        guard_headers = subprocess.check_output([str(readelf), '-h', '-l', '-W', str(guard_binary)], text=True)
        require('AArch64' in guard_headers, 'policy guard architecture mismatch')
        guard_loads = [line.split() for line in guard_headers.splitlines() if line.strip().startswith('LOAD ')]
        require(guard_loads and all(int(line[-1], 16) >= 16384 for line in guard_loads),
                'policy guard alignment below 16 KiB')
        require(b'"$NP_GUARD" --apply' in archive.read('post-fs-data.sh'), 'boot bypasses policy guard')
        require(b'"$NP_POLICY" --live' not in archive.read('post-fs-data.sh'), 'unsafe direct policy reload remains')
        require(hashlib.sha256(archive.read('bin/magiskpolicy-arm64')).hexdigest() ==
                '83725b7c452c1d441acd851daaf1dffd15ef06d7b8dabac8a1215801d2b40796', 'policy tool differs from pinned official release')
        require('.install-names.json' not in names, 'per-install mapping leaked into shared package')
        require('kernel-diagnostics.sh' in manifest['files'], 'automatic kernel diagnostics is unsigned')
        for name, digest in manifest['files'].items():
            require(hashlib.sha256(archive.read(name)).hexdigest() == digest, 'manifest hash mismatch: ' + name)
        verify_lkm(archive, manifest, read_payload)
        verify_runtime_sources(archive, manifest, source)
        verify_framework_compat(archive, manifest, source)
        for name in names:
            if name.endswith(('.sh', '.prop', '.rule', '/SHA256SUMS')) or name == '.version':
                require(b'\r' not in archive.read(name), 'Android text has CRLF: ' + name)
        for name in ['licenses/json.txt', 'licenses/zygisk.txt', 'licenses/mbedtls.txt', 'licenses/monocypher.txt', 'licenses/magiskpolicy.txt']:
            require(len(archive.read(name)) > 500, 'missing license notice')
        webui = 'webuiVariant=webui\n' in prop
        require(any(name.startswith('webroot/') for name in names) == webui, 'WebUI presence mismatch')
        require(not any(name.startswith('cpu/') or name in ['profiles.json','profiles.previous.json'] for name in names), 'local configuration was packaged')
        require('configMode=server-install\n' in prop,'server install mode metadata missing')
        if webui:
            js = archive.read('webroot/app.js')
            source_js = (root / 'module/webroot/app.js').read_bytes()
            require((js == source_js) == (variant == 'debug'), 'WebUI build variant mismatch')
        require(('collect-diagnostics.sh' in names) == (variant == 'debug'), 'diagnostics variant mismatch')
        for abi, short in [('arm64-v8a', 'arm64'), ('armeabi-v7a', 'armv7')]:
            binaries = ['zygisk/' + abi + '.so', 'bin/nativeprofile-status-' + short, 'bin/nativeprofile-boot-' + short]
            for name in binaries:
                require(name in manifest['files'], 'native binary is unsigned: ' + name)
                binary = output / (variant + '-' + pathlib.Path(name).name)
                binary.write_bytes(archive.read(name))
                if not name.startswith('bin/nativeprofile-boot-'):
                    require(build.encode() in archive.read(name), 'compiled build does not match package metadata: ' + name)
                    require(f'\nversionCode={expected_code}\nconfigProtocol=server-install-v1\n'.encode() in archive.read(name),
                            'compiled version record does not match the signed record: ' + name)
                # Explicit upgrades unlink the obsolete basename; it must never reappear as a data path.
                require(b'/identity.json' not in archive.read(name), 'obsolete device identity path remains: ' + name)
                if not name.startswith('bin/nativeprofile-boot-'):
                    require(b'.install-names.json' in archive.read(name), 'installation name configuration missing: ' + name)
                for retired in (b'nativeprofile.auth.v1', b'.auth_boot.json', b'.auth_status.json', b'/root/nativeprofile', b'/root/auth'):
                    require(retired not in archive.read(name), 'retired boot authorization remains: ' + name)
                all_symbols = subprocess.check_output([str(readelf), '--symbols', '-W', str(binary)], text=True)
                require(not re.search(r'\b(?:mbedtls_ssl_\w+|mbedtls_net_\w+|getaddrinfo|SSL_connect|https_post)(?:@|\b)', all_symbols),
                        'network client linked into local runtime: ' + name)
                headers = subprocess.check_output([str(readelf), '-h', '-l', '-W', str(binary)], text=True)
                require(('AArch64' if short == 'arm64' else 'ARM') in headers, 'ABI mismatch')
                if short == 'arm64':
                    loads = [line.split() for line in headers.splitlines() if line.strip().startswith('LOAD ')]
                    require(loads and all(int(line[-1], 16) >= 16384 for line in loads), 'ARM64 LOAD alignment below 16 KiB')
                if name.endswith('.so'):
                    require(b'nativeprofile.cache.v2' in archive.read(name), 'identity-free local edit protocol missing')
                    require(b'/data/nativeprofile-state' in archive.read(name), 'requested cache directory missing from SO')
                    require(b'/data/adb/nativeprofile-state' not in archive.read(name), 'obsolete cache directory retained')
                    require(b'Hardware\t: HUAWEI Kirin9030S' not in archive.read(name), 'plaintext CPU catalog leaked into SO')
                    require(b'nativeprofile.seed.v1' not in archive.read(name), 'built-in configuration seed remains')
                    require(b'HUAWEI/SCA-AL00/SCA-AL00:15/' not in archive.read(name), 'fixed fingerprint remains in SO')
                    symbols = subprocess.check_output([str(readelf), '--dyn-syms', '-W', str(binary)], text=True)
                    exports = set()
                    for line in symbols.splitlines():
                        fields = line.split()
                        if len(fields) >= 8 and fields[3] == 'FUNC' and fields[4] in ['GLOBAL', 'WEAK'] and fields[5] == 'DEFAULT' and fields[6] != 'UND':
                            exports.add(fields[7].split('@')[0])
                    require(exports == {'zygisk_module_entry', 'zygisk_companion_entry', 'nativeprofile_boot_auth'}, 'unexpected exported function: ' + repr(exports))
                    require(b'net.vring.vjike.cn' not in archive.read(name), 'retired endpoint remains')
        print('PASS:', path.name, 'signed files=' + str(len(manifest['files'])), 'dual ABI, ELF exports, 16KiB, variants, no private state, verified kernel sources')
        print('SHA256:', hashlib.sha256(path.read_bytes()).hexdigest())
require(len(sys.argv) > 1, 'pass release/debug ZIP paths')
