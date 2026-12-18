"""Run production authorization/file code with real files and a host-only Windows syscall adapter."""
import hashlib, json, pathlib, shutil, subprocess, sys

root = pathlib.Path(__file__).resolve().parent
output = root / 'build/auth-files-tests'
output.mkdir(parents=True, exist_ok=True)
run_id = __import__('uuid').uuid4().hex[:12]
module = output / run_id / 'module'
state = output / run_id / 'state'
module.mkdir(parents=True)
state.parent.mkdir(parents=True, exist_ok=True)
php = sys.argv[1] if len(sys.argv) > 1 else r'D:\phpstudy_pro\Extensions\php\php8.0.2nts\php.exe'
subprocess.run([php, '-d', 'extension=sodium', str(root.parents[1] / 'tests/nativeprofile_auth_fixture.php'), str(output / 'fixture.json'), str(output / 'fixture-key.json')], check=True)
fixture = json.loads((output / 'fixture.json').read_text())
(output / 'auth_build.hpp').write_text('#pragma once\n#define NATIVEPROFILE_AUTH_PUBLIC "' + fixture['public'] + '"\n#define NATIVEPROFILE_AUTH_BUILD "0.3.0-release"\n#define NATIVEPROFILE_AUTH_VERSION "0.3.0"\n#define NATIVEPROFILE_AUTH_VARIANT "release"\n#define NATIVEPROFILE_AUTH_VERSION_CODE "56"\n')
(output / 'crypto_config.h').write_text('#define MBEDTLS_SHA256_C\n#define MBEDTLS_MD5_C\n#define MBEDTLS_MD_C\n#define MBEDTLS_PLATFORM_C\n')
subprocess.run([php, '-d', 'extension=sodium', str(root.parents[1] / 'tests/nativeprofile_install_config_fixture.php'), str(output), str(output / 'fixture-key.json')], check=True)
files = ['.version','service.sh','action.sh','webui.sh','post-fs-data.sh','identity.sh','uninstall.sh','susfs-lkm/SHA256SUMS','sepolicy.rule','zygisk/arm64-v8a.so','zygisk/armeabi-v7a.so',
    'bin/nativeprofile-status-arm64','bin/nativeprofile-status-armv7','bin/nativeprofile-boot-arm64','bin/nativeprofile-boot-armv7']
hashes = {}
for name in files:
    target = module / name
    target.parent.mkdir(parents=True, exist_ok=True)
    data = b'0.3.0\nbuild=0.3.0-release\nbuildType=release\nversionCode=56\nconfigProtocol=server-install-v1\n' if name == '.version' else ('fixture ' + name).encode()
    target.write_bytes(data)
    hashes[name] = hashlib.sha256(data).hexdigest()
(module / 'webroot').mkdir()
(module / 'module.prop').write_text('dummy\n')
payload = {'protocol':'nativeprofile.manifest.v1','module':'native_profile','build':'0.3.0-release','files':hashes}
(output / 'manifest-payload.json').write_text(json.dumps(payload, separators=(',', ':')))
subprocess.run([php, '-d', 'extension=sodium', str(root.parents[1] / 'tools/nativeprofile/nativeprofile_auth_key.php'), 'sign', str(output / 'fixture-key.json'), str(output / 'manifest-payload.json'), str(module / '.manifest.json')], check=True)
third = root / 'third_party'
zig = root / 'build/toolchains/zig-windows-x86_64-0.13.0/zig.exe'
def native(path):
    """Pass an absolute path as a subprocess argument, never as executable shell text."""
    return str(path.resolve()).replace('\\', '/')

flags = ['-O0', '-fno-exceptions', '-DJSON_NOEXCEPTION', '-DMBEDTLS_CONFIG_FILE="crypto_config.h"',
    '-DNATIVEPROFILE_AUTH_STATE_DIRECTORY="' + native(state) + '"', '-I', native(output), '-I', native(root),
    '-I', native(third / 'mbedtls/include'), '-I', native(third / 'mbedtls/library'), '-I', native(third / 'monocypher')]
sources = [third / 'monocypher/monocypher.c', third / 'monocypher/monocypher-ed25519.c']
sources += [third / 'mbedtls/library' / (name + '.c') for name in ['sha256', 'md5', 'md', 'platform_util', 'platform']]
objects = []
for source in sources:
    obj = output / (source.stem + '.o')
    subprocess.run([str(zig), 'cc', '-std=c99', *flags, '-c', native(source), '-o', native(obj)], check=True)
    objects.append(native(obj))
# Replace syscall headers only; the production function bodies are compiled unchanged.
text = (root / 'auth.cpp').read_text()
for header in ['fcntl.h','sys/stat.h','sys/file.h','sys/xattr.h','unistd.h','sys/wait.h','signal.h']:
    text = text.replace('#include <' + header + '>', '')
text = text[:text.index('/** Run installation in the sibling SO')] + '}\n'
text = text.replace('namespace nativeprofile::auth {', '#include "probe/auth-files-windows.hpp"\nnamespace nativeprofile::auth {', 1)
store = (root / 'cache_store.hpp').read_text()
for header in ['sys/stat.h','sys/file.h','fcntl.h','unistd.h']:
    store = store.replace('#include <' + header + '>', '')
text = '#include <filesystem>\n#include <fstream>\n#include <iostream>\n' + text + '\n' + store.replace('#pragma once','')
daemon = (root / 'cache_daemon.cpp').read_text()
defaults = daemon[daemon.index('int install('):daemon.index('/** Own decrypted configuration')]
text += '\nnamespace nativeprofile::cache {\n' + defaults + '\n}\n'
text += '\n' + (root / 'probe/install-config-host.cpp').read_text()
(output / 'auth-files-under-test.cpp').write_text(text)
exe = output / 'auth-files-tests.exe'
subprocess.run([str(zig), 'c++', '-std=c++17', *flags, native(output / 'auth-files-under-test.cpp'), *objects, '-o', native(exe)], check=True)
subprocess.run([native(exe), native(module), native(output / 'fixture.json'), native(root.parents[1] / 'res/nativeprofile/config.json'), native(output)], check=True)
