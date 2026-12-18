"""Check real delivered module ZIPs keep development material in the paired kernel-source archive."""
import base64
import hashlib
import json
from pathlib import Path
import sys
import zipfile


def verify_layout(path):
    """Reject source/docs in an install ZIP and require the signed, complete source companion beside it."""
    with zipfile.ZipFile(path) as module:
        names = module.namelist()
        development = [name for name in names if '/source/' in name or
                       Path(name).suffix.lower() in {'.c', '.h', '.cpp', '.hpp', '.md', '.gz'} or
                       Path(name).name in {'Makefile', 'provenance.json'}]
        assert not development, 'development material in module: ' + ', '.join(development)
        manifest = json.loads(base64.b64decode(json.loads(module.read('.manifest.json'))['payload']))
        companion = manifest['kernel_sources']
        source_path = path.parent / companion['name']
        assert source_path.is_file(), 'kernel-source companion missing'
        assert hashlib.sha256(source_path.read_bytes()).hexdigest() == companion['sha256'], 'source companion hash mismatch'
        with zipfile.ZipFile(source_path) as source:
            required = {'cpu-provider/source/cpu-provider/na_cpu_provider.c',
                        'cpu-provider/source/cpu_provider_protocol.h',
                        'cpu-provider/source/cpu-provider/Makefile',
                        'cpu-provider/source/cpu-provider/ddk-matrix.json',
                        'cpu-provider/provenance.json', 'cpu-provider/README.md', 'cpu-provider/LICENSE',
                        'susfs-lkm/source/upstream-source.tar.gz', 'susfs-lkm/source/susfs_probe.c',
                        'susfs-lkm/provenance.json', 'susfs-lkm/LICENSE'}
            assert set(source.namelist()) == required, 'kernel source/license/provenance set differs'
        for prefix in ('cpu-provider/', 'susfs-lkm/'):
            assert len([name for name in names if name.startswith(prefix) and name.endswith('.ko')]) == 8, 'missing kernel family'
            assert b'GNU GENERAL PUBLIC LICENSE' in module.read(prefix + 'LICENSE'), 'GPL notice missing'
    print('PASS runtime-only module and complete signed source companion:', path.name)


if __name__ == '__main__':
    for filename in sys.argv[1:]:
        verify_layout(Path(filename).resolve())
    if len(sys.argv) < 2:
        raise SystemExit('pass module ZIP paths')
