"""Replay the reviewed status resolver through the real boot synchronizer and isolated TOML files."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent


def document(profile, enabled=True):
    """Create an enabled target while varying only its selected profile's configuration format."""
    return {'schema': 1, 'enabled': enabled, 'profiles': {'test': profile},
            'targets': [{'package': 'dev.omk.app', 'profile': 'test'}]}


def main():
    """Check both formats, literal precedence, actual TOML synchronization and bounded failure diagnostics."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--bash', default='C:/Program Files/Git/bin/bash.exe')
    args = parser.parse_args()
    output = ROOT / 'build/omk-sync-tests'
    output.mkdir(parents=True, exist_ok=True)
    status = (ROOT / 'runtime/status.cpp').read_text(encoding='utf-8')
    start = status.index('bool resolve_omk_version(')
    end = status.index('/** Return a readable error', start)
    (output / 'omk-resolver-under-test.inc').write_text(status[start:end], encoding='utf-8')
    resolver = output / 'omk-version.exe'
    compile_command = [str(args.compiler)]
    if args.compiler.name.lower() in ('zig', 'zig.exe'):
        compile_command.append('c++')
    if os.name == 'nt':
        compile_command.append('-static')
    subprocess.run([*compile_command, '-std=c++17', '-O0', '-I', str(ROOT), '-I', str(output),
                    str(ROOT / 'probe/omk-version-host.cpp'), '-o', str(resolver)], check=True)
    script = ROOT / 'module/omk-sync.sh'
    original = '[trust]\nos_version = "auto" # keep comment\nsecurity_patch = "2026-11-01"\n[other]\nos_version = 71\n'
    cases = [
        ('properties', document({'properties': {'ro.build.version.release': '15'}}), '15'),
        ('legacy', document({'device': {'ANDROID_VERSION': '15'}}), '15'),
        ('precedence', document({'properties': {'ro.build.version.release': '15'}, 'device': {'ANDROID_VERSION': '14'}}), '15'),
        ('explicit-empty', document({'properties': {'ro.build.version.release': ''}, 'device': {'ANDROID_VERSION': '14'}}), '"auto"'),
        ('disabled', document({'properties': {'ro.build.version.release': '15'}}, False), '"auto"'),
        ('cpu-only', {**document({'properties': {'ro.build.version.release': '15'}}),
                      'model_enabled': False, 'cpu_enabled': True}, '"auto"'),
    ]
    for name, config, version in cases:
        fixture = Path(tempfile.mkdtemp(prefix=name + ' with spaces ', dir=output))
        (fixture / 'module').mkdir()
        (fixture / 'state').mkdir()
        config_path = fixture / 'config.json'
        config_path.write_text(json.dumps(config), encoding='utf-8')
        helper = fixture / 'status.sh'
        helper.write_text('#!/bin/sh\nexec "$NP_TEST_RESOLVER" "$NP_TEST_CONFIG"\n', encoding='utf-8', newline='\n')
        helper.chmod(0o755)
        toml = fixture / 'config.toml'
        toml.write_text(original, encoding='utf-8', newline='\n')
        env = {**os.environ, 'NP_TEST_RESOLVER': resolver.as_posix(), 'NP_TEST_CONFIG': config_path.as_posix()}
        command = [args.bash, '-c', '. "$1"; nativeprofile_sync_omk_at_boot "$2" "$3" "$4" "$5"',
                   'omk-sync-test', script.as_posix(), helper.as_posix(), (fixture / 'module').as_posix(),
                   toml.as_posix(), (fixture / 'state').as_posix()]
        subprocess.run(command, env=env, check=True, capture_output=True, timeout=15)
        expected = original.replace('os_version = "auto" # keep comment', f'os_version = {version} # keep comment')
        assert toml.read_text(encoding='utf-8') == expected, name
        log = fixture / 'state/logs/omk-sync.log'
        assert f'os_version={version.strip(chr(34))}' in log.read_text(encoding='utf-8'), name
        assert not (fixture / 'state/.omk-sync.lock').exists(), name
        subprocess.run(command, env=env, check=True, capture_output=True, timeout=15)
        assert toml.read_text(encoding='utf-8') == expected, name
        assert 'already_current' in log.read_text(encoding='utf-8'), name
        if name == 'properties':
            helper.write_text('#!/bin/sh\nexit 134\n', encoding='utf-8', newline='\n')
            log.write_text('x' * 32768 + '\n', encoding='utf-8')
            subprocess.run(command, env=env, check=True, capture_output=True, timeout=15)
            assert toml.read_text(encoding='utf-8') == expected
            assert 'status_failed exit=134' in log.read_text(encoding='utf-8')
            assert log.with_name('omk-sync.log.1').is_file() and log.stat().st_size < 1024
            helper.write_text('#!/bin/sh\necho os_version=bad\n', encoding='utf-8', newline='\n')
            subprocess.run(command, env=env, check=True, capture_output=True, timeout=15)
            assert toml.read_text(encoding='utf-8') == expected
            assert 'version_invalid' in log.read_text(encoding='utf-8')
        print('PASS OMK:', name, 'TOML, other fields, idempotence and diagnostics', flush=True)
    print('PASS OMK reviewed resolver and actual boot script; exit 134 remains nonfatal and logged')


if __name__ == '__main__':
    main()
