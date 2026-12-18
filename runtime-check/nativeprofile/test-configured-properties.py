"""Replay complete server properties through the real selector, vendor policy and Android-area writer."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parent


def contexts_fixture():
    """Serialize independent AOSP context rules covering node, partial-prefix and exact precedence."""
    data = bytearray(24)

    def allocate(content):
        """Append an aligned fixture object and return its absolute offset."""
        offset = len(data)
        data.extend(content)
        data.extend(b'\0' * (-len(data) % 4))
        return offset

    def words(*values):
        """Encode fixture fields in Android's little-endian wire layout."""
        return struct.pack('<' + 'I' * len(values), *values)

    def entry(name, context):
        """Create one property-rule entry without using the production parser."""
        return allocate(words(allocate(name.encode() + b'\0'), len(name), context, 0xffffffff))

    def node(name, context, children=(), prefixes=(), exact=()):
        """Build one serialized trie node and its separately allocated rule tables."""
        prop = entry(name, context)
        prefix_entries = [entry(key, value) for key, value in prefixes]
        exact_entries = [entry(key, value) for key, value in exact]
        return allocate(words(prop, len(children), allocate(words(*children)),
                              len(prefix_entries), allocate(words(*prefix_entries)),
                              len(exact_entries), allocate(words(*exact_entries))))

    names = ['u:object_r:default_prop:s0', 'u:object_r:exported_system_prop:s0',
             'u:object_r:vendor_prop:s0', 'u:object_r:special_prop:s0']
    offsets = [allocate(name.encode() + b'\0') for name in names]
    contexts = allocate(words(len(offsets), *offsets))
    vendor = node('vendor', 2, prefixes=[('oplus.market.', 0xffffffff), ('oplus.', 3)],
                  exact=[('oplus.market.name', 1)])
    ro = node('ro', 1, children=[vendor], exact=[('test', 2)])
    root = node('', 0, children=[ro], exact=[('unscoped', 2)])
    data.extend(b'\0' * (8192 - len(data)))
    data[:24] = words(1, 1, len(data), contexts, contexts, root)
    cases = {'ordinary.key': names[0], 'ro.product.model': names[1], 'ro.test': names[2],
             'ro.vendor.other': names[2], 'ro.vendor.oplus.other': names[3],
             'ro.vendor.oplus.market.other': names[2], 'ro.vendor.oplus.market.name': names[1],
             'unscoped': names[2]}
    return bytes(data), cases


def main():
    """Compare source properties and test production edit functions using stable function boundaries."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path)
    parser.add_argument('--compiler', type=Path, default=Path('D:/mingw64/bin/g++.exe'))
    parser.add_argument('--php', default='D:/phpstudy_pro/Extensions/php/php8.0.2nts/php.exe')
    args = parser.parse_args()
    output = ROOT / 'build/configured-properties-tests'
    output.mkdir(parents=True, exist_ok=True)
    catalog = ROOT.parents[1] / 'res/nativeprofile/config.json'
    payload = json.loads(catalog.read_text(encoding='utf-8'))
    properties = payload['config']['profiles']['oppo_pad4_pro_coloros']['properties']
    if args.archive:
        original = {}
        with zipfile.ZipFile(args.archive) as archive:
            for line in archive.read('system.prop').decode('utf-8-sig').splitlines():
                if not line.strip() or line.lstrip().startswith('#') or '=' not in line:
                    continue
                key, value = line.split('=', 1)
                original[key.strip()] = value
        assert all(key in properties and properties[key] == value for key, value in original.items()), 'server scheme lost an original system.prop assignment'
        print('PASS original archive: all key/value pairs preserved', len(original), 'total=' + str(len(properties)),
              'sha256=' + hashlib.sha256(args.archive.read_bytes()).hexdigest(), flush=True)
    expected = output / 'expected.json'
    expected.write_text(json.dumps(properties, ensure_ascii=False), encoding='utf-8')
    blob, cases = contexts_fixture()
    (output / 'property_info').write_bytes(blob)
    (output / 'contexts.json').write_text(json.dumps(cases), encoding='utf-8')
    fixture = (ROOT / 'property_area_tests.cpp').read_text(encoding='utf-8')
    (output / 'property-area-fixture.inc').write_text(fixture[fixture.index('/** Read a fixture'):fixture.index('/** Model bionic foreach')], encoding='utf-8')
    binary = output / 'configured-properties.exe'
    subprocess.run([str(args.compiler), *(['c++'] if args.compiler.stem.lower() == 'zig' else []), '-std=c++17', '-O0', '-static', '-I', str(ROOT), '-I', str(output),
                    str(ROOT / 'probe/configured-properties-host.cpp'), '-o', str(binary)], check=True)
    subprocess.run([str(binary), str(catalog), str(expected), str(output / 'property_info'), str(output / 'contexts.json')], check=True)
    runtime = (ROOT / 'runtime/runtime.cpp').read_text(encoding='utf-8')
    start = runtime.index('/** Read immutable property contexts once per edit batch;')
    end = runtime.index('bool vendor_properties_match(', start)
    (output / 'configured-property-edits-under-test.inc').write_text(runtime[start:end], encoding='utf-8')
    start = runtime.index('bool write_property(')
    end = runtime.index('/** Copy selected property areas', start)
    (output / 'configured-property-write-under-test.inc').write_text(runtime[start:end], encoding='utf-8')
    edits_binary = output / 'configured-property-edits.exe'
    subprocess.run([str(args.compiler), *(['c++'] if args.compiler.stem.lower() == 'zig' else []), '-std=c++17', '-O0', '-static', '-I', str(ROOT), '-I', str(output),
                    str(ROOT / 'probe/configured-property-edits-host.cpp'), '-o', str(edits_binary)], check=True)
    subprocess.run([str(edits_binary), str(output / 'property_info')], check=True)
    php = """<?php
require 'app/nativeprofile/InstallConfig.php';
$p=json_decode(file_get_contents('res/nativeprofile/config.json'));
$before=json_encode($p, JSON_THROW_ON_ERROR);
app\\nativeprofile\\InstallConfig::validate($p);
if (json_encode($p, JSON_THROW_ON_ERROR)!==$before) throw new LogicException('Validation changed configured properties or legacy aliases');
$gpu=clone $p; $gpu->config=clone $p->config; $gpu->config->profiles=clone $p->config->profiles;
$gpu->config->profiles->oppo_pad4_pro_coloros=clone $p->config->profiles->oppo_pad4_pro_coloros;
$gpu->config->profiles->oppo_pad4_pro_coloros->gpu=(object)['model'=>'Configured GPU','vendor'=>'Configured Vendor'];
app\\nativeprofile\\InstallConfig::validate($gpu);
foreach (['invalid', (object)['model'=>7], (object)['vendor'=>"bad\\nvalue"], (object)['unknown'=>'value']] as $value) {
 $gpu->config->profiles->oppo_pad4_pro_coloros->gpu=$value;
 try { app\\nativeprofile\\InstallConfig::validate($gpu); throw new LogicException('Invalid GPU accepted'); }
 catch (RuntimeException $expected) {}
}
foreach (['bad/key', 'bad..key', '.bad', 'bad.', 'bad key'] as $key) {
 $bad=clone $p; $bad->config=clone $p->config; $bad->config->profiles=clone $p->config->profiles;
 $bad->config->profiles->oppo_pad4_pro_coloros=clone $p->config->profiles->oppo_pad4_pro_coloros;
 $bad->config->profiles->oppo_pad4_pro_coloros->properties=(object)[$key=>'value'];
 try { app\\nativeprofile\\InstallConfig::validate($bad); throw new LogicException('Invalid key accepted'); }
 catch (RuntimeException $expected) {}
}
echo "PASS PHP: full server catalog and invalid-name rejection\\n";
"""
    subprocess.run([args.php], input=php, text=True, cwd=ROOT.parents[1], check=True)


if __name__ == '__main__':
    main()
