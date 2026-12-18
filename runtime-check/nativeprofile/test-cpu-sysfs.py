"""Exercise the production CPU snapshot selector and tree-building transaction without a phone."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent


# Replay the entire captured SYS tree, including all recorded identification states, in a test-only catalog.
def main():
    catalog = json.loads((ROOT.parents[1] / 'res/nativeprofile/config.json').read_text(encoding='utf-8'))
    profile = catalog['config']['profiles']['vivo_v2564a_iqoo15t_kirin9000s_android17']
    capture = json.loads((ROOT / 'probe/cpu-profile-fixture/captured-paths.json').read_text(encoding='utf-8'))
    prefix = '/sys/devices/system/cpu/'
    profile['cpu_sysfs'] = {path[len(prefix):]: value for path, value in capture.items() if path.startswith(prefix)}
    profile['cpu_sysfs_absent_paths'] = [path for path, value in capture.items()
                                         if path.startswith(('/sys/devices/soc0/','/sys/devices/system/soc/soc0/')) and value is None]
    assert len(profile['cpu_sysfs']) == 198 and len(profile['cpu_sysfs_absent_paths']) == 8
    scratch = Path('E:/codex-store') if os.name == 'nt' else None
    with tempfile.TemporaryDirectory(prefix='na-sysfs-test-', dir=scratch) as output:
        binary = Path(output) / 'cpu-sysfs.exe'
        fixture = Path(output) / 'catalog.json'
        fixture.write_text(json.dumps(catalog), encoding='utf-8')
        compiler = 'D:/mingw64/bin/g++.exe' if os.name == 'nt' else 'g++'
        env = dict(os.environ, TEMP=output, TMP=output, TMPDIR=output)
        subprocess.run([compiler, '-std=c++17', '-O1', '-static', '-I', str(ROOT),
                        str(ROOT / 'probe/cpu-sysfs-host.cpp'), '-o', str(binary)], check=True, env=env)
        subprocess.run([str(binary), str(fixture)], check=True)


if __name__ == '__main__':
    main()
