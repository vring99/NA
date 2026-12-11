"""Assemble a signed local K60 acceptance package using the owning package gates, without PowerShell or publication."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from cpu_directory_artifacts import verify_stage
from install_control_artifacts import GROUPS as EXISTING_GROUPS, verify_group
from runtime_baseline import REQUIRED_INPUTS, verify_baseline
from runtime_layout import GROUPS, checksum_bytes, runtime_assets
from gpu_redaction_package import build as build_redaction_package


def digest(data):
    """Hash exact distribution bytes, including normalized Android text."""
    return hashlib.sha256(data).hexdigest()


def execute(arguments, output, name):
    """Retain complete compiler or signing diagnostics and stop on any failure."""
    result = subprocess.run([str(value) for value in arguments], capture_output=True, text=True,
                            encoding='utf-8', errors='replace', timeout=180)
    (output / (name + '.log')).write_text(result.stdout + result.stderr, encoding='utf-8')
    if result.returncode:
        raise RuntimeError(name + ' failed:\n' + result.stdout + result.stderr)


def normalized(path):
    """Keep shell scripts, rule files and metadata on UTF-8/LF, as in the owning package builder."""
    data = path.read_bytes()
    return data.replace(b'\r\n', b'\n') if path.suffix in ('.sh', '.rule', '.prop') else data


def build_apps(sdk, jdk, output):
    """Rebuild the real catalog/retirement DEX in fresh directories rather than reusing stale classes."""
    classes, dex = output / 'classes', output / 'dex'
    classes.mkdir()
    dex.mkdir()
    sources = sorted((ROOT / 'apps/src').rglob('*.java'))
    platform = sdk / 'platforms/android-37.2/android.jar'
    tools = sdk / 'build-tools/36.0.0'
    execute([jdk / 'bin/javac.exe', '-encoding', 'UTF-8', '--release', '8', '-cp', platform,
             '-d', classes, *sources], output, 'catalog-java')
    execute([jdk / 'bin/java.exe', '-cp', tools / 'lib/d8.jar', 'com.android.tools.r8.D8',
             '--min-api', '26', '--lib', platform, '--output', dex, *sorted(classes.rglob('*.class'))],
            output, 'catalog-dex')
    return (dex / 'classes.dex').read_bytes()


def assemble(arguments):
    """Verify full existing backends and the explicit K60-only directory build before signing a local acceptance archive."""
    if arguments.acceptance_kmi != 'android12-5.10':
        raise ValueError('This builder supports only explicit local K60 acceptance')
    baseline = verify_baseline()
    if arguments.output.exists():
        raise ValueError('Use a new output directory')
    arguments.output.mkdir(parents=True)
    module = ROOT / 'module'
    records = {}
    scoped = {'file-view', 'cpu-provider'}
    roots = {group: module / (group + '-k60' if group in scoped else group) for group in GROUPS}
    def read_backend(name):
        """Resolve one verified group while retaining the original full-matrix file-view artifacts untouched."""
        group, relative = name.split('/', 1)
        return (roots[group] / relative).read_bytes()
    names = [group + '/' + path.relative_to(directory).as_posix()
             for group, directory in roots.items() for path in directory.rglob('*') if path.is_file()]
    for group in EXISTING_GROUPS:
        override = json.loads(read_backend(group + '/provenance.json')) if group in scoped else None
        record = verify_group(read_backend, names, group, lock_override=override)
        if record.get('acceptance_kmi') not in (None, arguments.acceptance_kmi):
            raise ValueError('Existing backend has a different acceptance scope')
        records[group] = record
    records['cpu-directory'] = verify_stage(arguments.acceptance_kmi)
    metadata = dict(line.split('=', 1) for line in (module / 'module.prop').read_text(encoding='utf-8').splitlines() if '=' in line)
    version, code = metadata['version'], metadata['versionCode']
    runtime_receipt = json.loads((arguments.runtime / 'runtime-build.json').read_text())
    sources = runtime_receipt.get('public_sources', {})
    if not REQUIRED_INPUTS.issubset(sources) or any(
            Path(name).is_absolute() or '..' in Path(name).parts or
            digest((ROOT / name).read_bytes()) != expected for name, expected in sources.items()):
        raise ValueError('Runtime outputs are not bound to the current reviewed public sources')
    rows = runtime_receipt['libraries'] + runtime_receipt['tools']
    if len(rows) != 6 or any(row['variant'] != 'debug' for row in rows):
        raise ValueError('A complete matching debug runtime and four paired helpers are required')
    for row in rows:
        if digest((arguments.runtime / row['file']).read_bytes()) != row['sha256']:
            raise ValueError('Runtime build receipt differs from exact compiled bytes')
    tools = arguments.ndk / 'toolchains/llvm/prebuilt/windows-x86_64/bin'
    loader = arguments.output / 'na_insmod-arm64'
    execute([tools / 'clang.exe', '--target=aarch64-linux-android26', '-std=c11', '-Oz',
             '-Wall', '-Wextra', '-Werror', '-fPIE', '-pie', '-Wl,-z,max-page-size=16384',
             '-Wl,-z,relro,-z,now', '-o', loader, ROOT / 'cpu-provider/na_insmod.c'],
            arguments.output, 'normal-module-loader')
    execute([tools / 'llvm-strip.exe', '--strip-all', loader], arguments.output, 'strip-module-loader')
    dex = build_apps(arguments.sdk, arguments.jdk, arguments.output)
    payload = {}
    for path in module.iterdir():
        if path.is_file() and path.suffix in ('.sh', '.rule') and path.name != 'gpu-runtime.sh':
            payload[path.name] = normalized(path)
    payload['kernel-diagnostics.sh'] = normalized(ROOT / 'probe/collect-kernel-abi.sh')
    payload['collect-diagnostics.sh'] = normalized(ROOT / 'collect-diagnostics.sh')
    for name in ('magiskpolicy-arm64', 'na-policy-guard-arm64'):
        payload['bin/' + name] = (module / 'bin' / name).read_bytes()
    payload['bin/na_insmod-arm64'] = loader.read_bytes()
    payload['bin/nativeprofile-apps.dex'] = dex
    agents = runtime_receipt.get('framework_agents', [])
    if len(agents) != 2:
        raise ValueError('Both framework attachment agents are required')
    for agent in agents:
        image = (arguments.runtime / agent['file']).read_bytes()
        if digest(image) != agent['sha256']:
            raise ValueError('Framework agent artifact mismatch')
        payload['bin/' + agent['file']] = image
    compiler = (arguments.runtime / 'nativeprofile-framework-compiler.jar').read_bytes()
    compiler_provenance = json.loads((arguments.runtime / 'nativeprofile-framework-compiler.json').read_text())
    if digest(compiler) != compiler_provenance['sha256'] or compiler_provenance['source_sha256'] != digest((ROOT / 'framework-compat/GenerateNotificationCompat.java').read_bytes()):
        raise ValueError('Framework compiler provenance mismatch')
    payload['bin/nativeprofile-framework-compiler.jar'] = compiler
    payload.update(build_redaction_package(arguments.sdk, arguments.jdk, arguments.runtime,
        arguments.output / 'gpu-redaction', arguments.redaction_signing))
    for row in rows:
        name = ('zygisk/' if row.get('role') is None else 'bin/') + row['file']
        payload[name] = (arguments.runtime / row['file']).read_bytes()
    for mapped, (original, expected) in runtime_assets(records).items():
        data = read_backend(original)
        if digest(data) != expected:
            raise ValueError('Backend asset drift: ' + original)
        payload[mapped] = data
    payload['ko/SHA256SUMS'] = checksum_bytes(records)
    for group in GROUPS:
        payload['licenses/' + group + '.txt'] = (roots[group] / 'LICENSE').read_bytes()
    for source, name in (('json/LICENSE', 'json'), ('zygisk/LICENSE', 'zygisk'),
                         ('mbedtls/LICENSE', 'mbedtls'), ('monocypher/LICENCE.md', 'monocypher'),
                         ('magiskpolicy/LICENSE', 'magiskpolicy')):
        payload['licenses/' + name + '.txt'] = (ROOT / 'third_party' / source).read_bytes()
    payload['.version'] = (f'{version}-debug\nbuild={version}-debug\nbuildType=debug\n'
        f'versionCode={code}\nconfigProtocol=server-install-v1\n').encode()
    prop = re.sub(r'(?m)^buildType=[^\n]*\n?', '', (module / 'module.prop').read_text(encoding='utf-8'))
    prop = re.sub(r'(?m)^name=.*$', 'name=NativeProfile Debug (K60 Acceptance)', prop)
    prop = re.sub(r'(?m)^version=.*$', 'version=' + version + '-debug', prop)
    payload['module.prop'] = (prop.rstrip() + '\nbuildType=debug\nconfigMode=server-install\n'
        'webuiVariant=no-webui\nacceptanceKmi=android12-5.10\n').encode()
    public_inputs = set(REQUIRED_INPUTS) | {
        'runtime/RUNTIME_BASELINE.json', 'tools/package-k60.py', 'tools/cloud-runtime-build.py',
        'runtime_baseline.py', 'package.ps1', 'runtime_layout.py', 'cpu_directory_artifacts.py',
        'auth_exports.map', 'auth_loader.cpp', 'cpu-provider/na_insmod.c',
        'apps/src/io/nativeprofile/apps/AppCatalog.java', 'apps/src/io/nativeprofile/apps/RetiredRuntimePackages.java',
        'module/retire-gpu.sh'}
    public_inputs.update({'tools/gpu_redaction_package.py', 'module/gpu-redaction.sh'})
    public_inputs.update(sources)
    main_sources = {name: digest((ROOT / name).read_bytes()) for name in sorted(public_inputs)}
    source_name = f'NativeProfile-{version}-na-k60-kernel-sources.zip'
    source_path = arguments.output / source_name
    with zipfile.ZipFile(source_path, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        for name in sorted(public_inputs):
            archive.writestr('runtime/source/' + name, (ROOT / name).read_bytes())
        archive.writestr('runtime/main-sources.json', json.dumps(main_sources, indent=2) + '\n')
        archive.writestr('framework-compat/compiler-build.json', (arguments.runtime / 'nativeprofile-framework-compiler.json').read_bytes())
        for group in GROUPS:
            for path in sorted(roots[group].rglob('*')):
                if not path.is_file():
                    continue
                relative = path.relative_to(roots[group]).as_posix()
                if relative.startswith('source/') or relative in ('README.md', 'provenance.json', 'LICENSE', 'SHA256SUMS'):
                    archive.writestr(group + '/' + relative, path.read_bytes())
        for path in sorted((ROOT / 'build/magiskpolicy-v31.1/sources').iterdir()):
            archive.writestr('magiskpolicy/source/' + path.name, path.read_bytes())
        archive.writestr('magiskpolicy/provenance.json', (ROOT / 'third_party/magiskpolicy/artifacts.json').read_bytes())
        for name in json.loads((ROOT / 'build/policy-guard/provenance.json').read_text())['sources']:
            archive.writestr('policy-guard/' + name, (ROOT / 'policy-guard' / name).read_bytes())
        archive.writestr('policy-guard/provenance.json', (ROOT / 'build/policy-guard/provenance.json').read_bytes())
    signed = ['.version', 'service.sh', 'action.sh', 'webui.sh', 'post-fs-data.sh', 'file-view.sh',
        'cpu-directory.sh', 'kernel-modules.sh', 'identity.sh', 'uninstall.sh', 'kernel-diagnostics.sh',
        'omk-sync.sh', 'retire-gpu.sh', 'sepolicy.rule', 'bin/nativeprofile-apps.dex', 'bin/na_insmod-arm64',
        'bin/magiskpolicy-arm64', 'bin/na-policy-guard-arm64', 'ko/SHA256SUMS',
        'zygisk/arm64-v8a.so', 'zygisk/armeabi-v7a.so', 'bin/nativeprofile-status-arm64',
        'bin/nativeprofile-status-armv7', 'bin/nativeprofile-boot-arm64', 'bin/nativeprofile-boot-armv7',
        'gpu-redaction.sh', 'bin/nativeprofile-gpu-redaction.apk', 'bin/nativeprofile-gpu-redaction.conf']
    signed += ['framework-compat.sh', 'bin/nativeprofile-framework-compiler.jar',
               'bin/nativeprofile-framework-agent-arm64.so', 'bin/nativeprofile-framework-agent-armv7.so']
    manifest = {'protocol': 'nativeprofile.manifest.v1', 'module': 'native_profile',
        'build': version + '-debug', 'files': {name: digest(payload[name]) for name in signed},
        'features': {'model': True, 'cpu': True, 'gpu': False, 'gpu_metadata_redaction': True},
        'kernel_sources': {'name': source_name, 'sha256': digest(source_path.read_bytes())},
        'acceptance_kmi': arguments.acceptance_kmi}
    manifest_path = arguments.output / 'manifest-payload.json'
    manifest_path.write_text(json.dumps(manifest, separators=(',', ':')), encoding='utf-8')
    signature_path = arguments.output / '.manifest.json'
    execute([arguments.php, '-d', 'extension=sodium',
             ROOT.parents[1] / 'tools/nativeprofile/nativeprofile_auth_key.php', 'sign',
             arguments.signing_key, manifest_path, signature_path], arguments.output, 'sign-manifest')
    payload['.manifest.json'] = signature_path.read_bytes()
    destination = arguments.output / f'NativeProfile-{version}-na-k60-debug-acceptance.zip'
    with zipfile.ZipFile(destination, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in sorted(payload.items()):
            archive.writestr(name, data)
    if verify_baseline() != baseline:
        raise ValueError('Runtime sources changed during package assembly')
    receipt = {'package': destination.name, 'sha256': digest(destination.read_bytes()),
        'kernel_sources': manifest['kernel_sources'], 'scope': arguments.acceptance_kmi,
        'published': False, 'installed': False, 'duck_acceptance': False}
    (arguments.output / 'package-build.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(receipt))


def main():
    """Require explicit local paths and K60 acceptance scope; no installer, device tool or publisher is invoked."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--ndk', type=Path, required=True)
    parser.add_argument('--sdk', type=Path, required=True)
    parser.add_argument('--jdk', type=Path, required=True)
    parser.add_argument('--php', type=Path, required=True)
    parser.add_argument('--signing-key', type=Path, required=True)
    parser.add_argument('--redaction-signing', type=Path, default=ROOT / 'build/signing/gpu-redaction')
    parser.add_argument('--acceptance-kmi', choices=['android12-5.10'], required=True)
    assemble(parser.parse_args())


if __name__ == '__main__':
    main()
