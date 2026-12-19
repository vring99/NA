"""Exercise the production target resolver and Android switch lifecycle in an isolated directory."""
import argparse
import copy
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent


def main():
    """Verify group boundaries, target precedence, ownership and recovery without using phone settings."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', default='D:/mingw64/bin/g++.exe' if os.name == 'nt' else 'g++')
    parser.add_argument('--bash', default='C:/Program Files/Git/bin/bash.exe' if os.name == 'nt' else 'bash')
    args = parser.parse_args()
    scratch = Path('E:/codex-store') if os.name == 'nt' else Path(tempfile.gettempdir())
    with tempfile.TemporaryDirectory(dir=scratch, prefix='na-cosa-') as stage:
        work = Path(stage)
        env = dict(os.environ, TEMP=stage, TMP=stage, TMPDIR=stage)
        env['PATH'] = str(Path(args.compiler).parent) + os.pathsep + env['PATH']
        exe = work / ('resolve.exe' if os.name == 'nt' else 'resolve')
        subprocess.run([args.compiler, '-std=c++17', '-O0', *(['-static'] if os.name == 'nt' else []),
                        '-I', str(ROOT),
                        str(ROOT / 'probe/cosa-scope-host.cpp'), '-o', str(exe)], env=env, check=True)
        raw = (ROOT.parents[1] / 'res/nativeprofile/config.json').read_text(encoding='utf-8')
        catalog = json.loads(raw)
        rows = [line for line in raw.splitlines() if line.strip().startswith(('"brands":', '"keywords":'))]
        assert len(rows) == len(catalog['property_removal_groups']) * 2
        assert all(line.rstrip(',').endswith(']') for line in rows)
        base = catalog['config']
        iq = 'vivo_v2564a_iqoo15t_kirin9000s_android17'
        other = 'xiaomi_m367fc_pad9_pro_max_android17'
        same = 'oppo_pad4_pro_coloros'
        assert {p['cpu'] for p in base['profiles'].values() if p.get('cpu')} == set(catalog['cpu'])
        assert base['profiles'][other]['cpu'] == 'xring_o3_m367fc'
        assert 'huawei_vyg_al00_meta80_android16_9030s' not in base['profiles']

        def plan(targets, user=0, **flags):
            """Resolve a full validated catalog, including disabled and user-specific overrides."""
            doc = copy.deepcopy(catalog)
            doc['config'].update(targets=targets, **flags)
            return subprocess.run([str(exe), str(user)], input=json.dumps(doc), text=True,
                                  capture_output=True, check=True, env=env).stdout.strip()

        first = dict(package='example.first', profile=iq, user='all')
        second = dict(package='example.second', profile=other, user=0)
        own = dict(package='example.first', profile=same, user=0)
        assert plan(base['targets']) == 'restore'
        assert plan([first]) == plan([second]) == plan([first, second]) == 'pause'
        assert plan([first, own]) == plan([own, first]) == 'restore'
        assert plan([first, own], 10) == 'pause' and plan([second], 10) == 'restore'
        assert plan([dict(first, enabled=False)]) == plan([first], enabled=False) == 'restore'
        assert plan([first], model_enabled=False) == 'restore'
        assert plan([first, dict(own, enabled=False)]) == 'pause'

        for name in ['state', 'bin', 'mock']:
            (work / name).mkdir()
        source = (ROOT / 'module/cosa-sync.sh').read_text(encoding='utf-8')
        (work / 'sync.sh').write_text(source.replace('/data/nativeprofile-state', './state'), encoding='utf-8', newline='\n')
        commands = {
            'mock/getprop': 'case "$1" in ro.product.brand) echo "$HOST_BRAND";; sys.boot_completed) echo 1;; esac',
            'mock/uname': 'echo aarch64',
            'mock/cmd': 'echo 0',
            'mock/timeout': 'shift; exec "$@"',
            'mock/flock': 'test "$1" = -x && test "$2" = 0',
            'bin/nativeprofile-status-arm64': 'test "$1" = --cosa-plan || exit 2; cat plan',
            'mock/content': '''
echo "$*" >> calls
case "$*" in
  *isChecked*) echo "Result: Bundle[{checked_state=$(cat setting)}]" ;;
  *onCheckedChanged*)
    if [ ! -e failed ]; then echo "$* " | sed 's/.*checked_state:b://;s/ $//' >setting; fi
    echo 'Result: Bundle[{set_checked_error=false}]' ;;
  *) exit 1 ;;
esac'''}
        for name, code in commands.items():
            f = work / name
            f.write_text('#!/bin/sh\n' + code + '\n', encoding='utf-8', newline='\n')
            f.chmod(0o755)
        setting = work / 'setting'
        calls = work / 'calls'
        marker = work / 'state/cosa-original.0'
        calls.touch()

        def run(action, expected, host='OnePlus', mode='--sync', success=True):
            """Replay the real shell with one expected status and no real provider access."""
            (work / 'plan').write_text(action, encoding='ascii')
            ret = subprocess.run([args.bash, '-c', 'export PATH="$PWD/mock:$PATH"; sh ./sync.sh ' + mode],
                                 cwd=work, env=dict(env, HOST_BRAND=host), timeout=15, capture_output=True)
            assert (ret.returncode == 0) == success, (action, ret.stderr)
            assert setting.read_text().strip() == expected

        setting.write_text('true')
        for host in ['vivo', 'Xiaomi', 'HUAWEI', 'OnePlusTest', '']:
            run('pause', 'true', host)
        run('restore', 'true')
        assert not calls.read_text()
        run('pause', 'false')
        run('pause', 'false', mode='--boot')
        assert marker.read_text().strip() == 'on' and calls.read_text().count('onCheckedChanged') == 1
        (work / 'failed').touch()
        run('restore', 'false', success=False)
        assert marker.exists()
        (work / 'failed').unlink()
        run('restore', 'true')
        assert not marker.exists()
        setting.write_text('false')
        calls.write_text('')
        run('pause', 'false')
        run('pause', 'false')
        run('restore', 'false')
        assert not marker.exists() and 'onCheckedChanged' not in calls.read_text()
        setting.write_text('unknown')
        run('pause', 'unknown', success=False)
        assert not marker.exists() and 'onCheckedChanged' not in calls.read_text()
        setting.write_text('true')
        (work / 'failed').touch()
        run('pause', 'true', success=False)
        assert not marker.exists()
        (work / 'failed').unlink()
        for flag in ['disable', 'remove']:
            run('pause', 'false', 'OPPO')
            (work / flag).touch()
            run('pause', 'true')
            (work / flag).unlink()
        run('pause', 'false', 'realme')
        run('restore', 'true', mode='--restore')
        assert not marker.exists()
        # A reinstall must not erase a pending user setting or leave unrelated installation state.
        installer = (ROOT.parents[1] / 'res/install-module.sh').read_text(encoding='utf-8')
        reset = installer[installer.index('nativeprofile_reset_install_state()'):]
        reset = reset[:reset.index('\n\n')].replace('/data/nativeprofile-state', './state')
        reset = reset.replace('/data/adb/modules/native_profile/cosa-sync.sh', './sync.sh')
        assert '/data/' not in reset
        reset_cmd = 'export PATH="$PWD/mock:$PATH"\n' + reset + '\nnativeprofile_reset_install_state\n'

        def reinstall():
            """Replay only the state reset in the temporary installation."""
            subprocess.run([args.bash, '-c', reset_cmd], cwd=work, env=dict(env, HOST_BRAND='OnePlus'),
                           timeout=15, capture_output=True, check=True)

        run('pause', 'false')
        (work / 'failed').touch()
        (work / 'state/.old-install').touch()
        (work / 'state/history').mkdir()
        (work / 'state/history/old').touch()
        reinstall()
        assert setting.read_text().strip() == 'false' and marker.read_text().strip() == 'on'
        assert list((work / 'state').iterdir()) == [marker]
        (work / 'failed').unlink()
        reinstall()
        assert setting.read_text().strip() == 'true' and not marker.parent.exists()
        marker.parent.mkdir()
        setting.write_text('false')
        calls.write_text('')
        run('pause', 'false')
        reinstall()
        assert not marker.parent.exists() and setting.read_text().strip() == 'false'
        assert 'onCheckedChanged' not in calls.read_text()
        calls.write_text('')
        reinstall()
        assert not calls.read_text()
        # A manual supplement survives reinstall without causing application-enhancement restoration.
        manual = work / 'state/packages.conf'
        manual.parent.mkdir()
        text = 'com.example.extra=local_kirin_9030s\n'
        manual.write_text(text)
        (manual.parent / 'overrides.enc').write_text('old installation')
        (manual.parent / '.old-install').touch()
        reinstall()
        assert manual.read_text() == text and list(manual.parent.iterdir()) == [manual]
        assert not calls.read_text()
        manual.write_text('')
        reinstall()
        assert manual.exists() and not manual.read_bytes()
        setting.write_text('true')
        run('pause', 'false')
        (work / 'failed').touch()
        reinstall()
        assert marker.exists() and manual.exists()
        (work / 'failed').unlink()
        reinstall()
        assert setting.read_text().strip() == 'true' and not marker.exists() and manual.exists()
        manual.unlink()
        calls.write_text('')
        reinstall()
        assert not manual.parent.exists() and not calls.read_text()
        print('PASS COSA scope, catalog, user precedence, original on/off, errors, disable, uninstall and reinstall')


if __name__ == '__main__':
    main()
