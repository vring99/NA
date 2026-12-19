"""Map verified backend payloads to one KO directory and the shared executable directory."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parent
LEGACY_GROUPS = ('cpu-provider', 'file-view', 'namespace-verifier', 'susfs-lkm', 'cpu-directory')
GROUPS = tuple(group for group in LEGACY_GROUPS if group != 'susfs-lkm')
SUSFS_INTEGRATION = 'external-only'
CHECKSUMS = 'ko/SHA256SUMS'


# Select a complete current or historical runtime set; arbitrary missing backends are never accepted.
def groups_for_policy(policy):
    """Keep old signed packages verifiable while new output excludes the embedded SUSFS backend."""
    if policy == 'bundled':
        return LEGACY_GROUPS
    if policy == SUSFS_INTEGRATION:
        return GROUPS
    raise ValueError('Unknown SUSFS integration policy')


# Reject both old per-backend paths and shared-directory aliases of the retired payloads.
def susfs_runtime_asset(name):
    """Identify retired SUSFS payloads even when a stale staging directory supplies them."""
    base = name.rsplit('/', 1)[-1]
    return (name.startswith('susfs-lkm/') or name == 'licenses/susfs-lkm.txt' or
            base in ('susfs_probe', 'susfs_insmod') or
            (base.startswith('susfs_guard_lkm-') and base.endswith('.ko')))


# Preserve historical name translation for verification without re-enabling old output.
def runtime_name(name):
    """Translate only backend runtime assets; provenance paths remain in the external source archive."""
    parts = name.split('/')
    if parts[0] not in LEGACY_GROUPS:
        return name
    if name.endswith('.ko') and '/source/' not in name:
        return 'ko/' + parts[-1]
    if len(parts) == 3 and parts[0] == 'susfs-lkm' and parts[1] == 'bin':
        return 'bin/' + parts[-1]
    if len(parts) == 2 and parts[1] == 'LICENSE':
        return 'licenses/' + parts[0] + '.txt'
    return name


# Assemble exactly one supported runtime policy and retain strict provenance/collision checks.
def runtime_assets(records, groups=GROUPS):
    """Reject basename collisions while retaining the original per-family provenance digests."""
    if tuple(groups) not in (GROUPS, LEGACY_GROUPS):
        raise ValueError('Incomplete runtime backend policy')
    assets = {}
    for group in groups:
        if group not in records:
            raise ValueError('Missing verified backend provenance: ' + group)
        for name, digest in records[group]['assets'].items():
            original = group + '/' + name
            if not (name.endswith('.ko') or name.startswith('bin/')):
                continue
            mapped = runtime_name(original)
            assert mapped not in assets, 'runtime filename collision: ' + mapped
            assets[mapped] = (original, digest)
    return assets


# Bind the complete selected runtime set to the signed checksum list.
def checksum_bytes(records, groups=GROUPS):
    """Authenticate exactly the backends selected by the signed runtime integration policy."""
    return ''.join(digest + '  ' + name + '\n' for name, (_, digest) in
                   sorted(runtime_assets(records, groups).items())).encode('ascii')


# Read only the backends that remain in the NA output pipeline.
def backend_sources(acceptance_kmi):
    """Resolve the current verified matrices for both release and explicit acceptance packages."""
    from cpu_directory_artifacts import verify_stage
    catalog = json.loads((ROOT/'susfs-control/artifacts.json').read_text())['groups']
    records = {group: catalog[group] for group in GROUPS if group != 'cpu-directory'}
    roots = {group: ROOT/'module'/group for group in GROUPS}
    records['cpu-directory'] = verify_stage(acceptance_kmi)
    return records, roots


def main():
    """Stage exact verified bytes in a new directory without changing build evidence or old releases."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--acceptance-kmi')
    args = parser.parse_args()
    records, roots = backend_sources(args.acceptance_kmi)
    args.output.mkdir(parents=True, exist_ok=False)
    for mapped, (original, digest) in runtime_assets(records).items():
        group, relative = original.split('/', 1)
        data = (roots[group]/relative).read_bytes()
        assert hashlib.sha256(data).hexdigest() == digest, 'backend asset drift: ' + original
        target = args.output/mapped
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    for group in GROUPS:
        source = roots[group]/'LICENSE'
        if source.is_file():
            target = args.output/'licenses'/(group+'.txt')
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
    (args.output/CHECKSUMS).write_bytes(checksum_bytes(records))
    print('STAGED shared ko/ and bin/:', len(runtime_assets(records)), 'backend assets')


if __name__ == '__main__':
    main()
