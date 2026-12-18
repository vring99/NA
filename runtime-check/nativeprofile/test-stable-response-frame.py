"""Compile exact daemon data/encoding helpers against independent frame and freshness checks."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent


def declaration(source, signature):
    """Extract a complete production declaration without substituting its state or guard logic."""
    begin = source.index(signature)
    end = source.index('{', begin) + 1
    depth = 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[begin:end]


def main():
    """Keep the old-encoding control, host checks and Android compilation independently reproducible."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', default=shutil.which('g++') or 'D:/mingw64/bin/g++.exe')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--fixture', type=Path, required=True)
    parser.add_argument('--baseline', action='store_true')
    parser.add_argument('--emit-only', action='store_true')
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    source = (ROOT / 'runtime/cache_daemon.cpp').read_text(encoding='utf-8')
    ipc = (ROOT / 'runtime/cache_ipc.hpp').read_text(encoding='utf-8')
    crypto = (ROOT / 'runtime/cache_crypto.hpp').read_text(encoding='utf-8')
    constants = '\n'.join(line for line in crypto.splitlines() if line.startswith('constexpr size_t '))
    parts = [constants, declaration(source, 'struct StablePayloadKey {') + ';',
             declaration(source, 'class StablePayloadCache {') + ';']
    if args.baseline:
        parts.append('''
#define NA_RESPONSE_BASELINE 1
class StableResponseFrame {
public:
    /** Old production response encoding always renders both JSON layers afresh. */
    void clear() {}
    /** Reproduce the installed producer's exact response bytes without a data memo. */
    std::string encode(const StablePayloadKey &key, const std::string &installation, const Json &payload) {
        if (!key.valid()) return {};
        const auto wire = Json{{"installation",installation},{"payload",payload}}.dump();
        return Json{{"ok",true},{"envelope",wire},{"state_revision",key.state}}.dump();
    }
};
class StableSnapshotFrame {
public:
    /** The installed companion renders its response each time. */
    void clear() {}
    /** Preserve the exact installed companion response bytes for the control. */
    std::string encode(const std::string &envelope, const std::string &device) {
        if (envelope.empty() || device.size()!=64) return {};
        return Json{{"ok",true},{"envelope",envelope},{"device_hash",device}}.dump();
    }
};
/** Preserve the installed frame writer's exact bounds and prefix for the control. */
bool send_transaction_frame(int fd, std::string &text, int milliseconds) {
    uint32_t size=text.size();
    if (!size || size>kEnvelopeLimit+4096) return false;
    return bytes(fd,&size,sizeof(size),true,milliseconds) && bytes(fd,text.data(),size,true,milliseconds);
}
''')
    else:
        parts += [declaration(source, 'class StableResponseFrame {') + ';',
                  declaration(source, 'class StableSnapshotFrame {') + ';',
                  declaration(source, 'bool send_transaction_frame(')]
        parts.append('#ifndef _WIN32\n' + declaration(source, 'bool send_snapshot_response(') + '\n#endif')
    parts.append(declaration(ipc, 'inline bool send_json(').replace('send_json(', 'send_json_reference(', 1))
    header = args.output / 'stable-response-under-test.inc'
    header.write_text('\n'.join(parts) + '\n', encoding='utf-8')
    receipt = {'sourceSha256': hashlib.sha256((ROOT / 'runtime/cache_daemon.cpp').read_bytes()).hexdigest(),
               'baselineEncodingControl': args.baseline, 'productionDeclarationsExtracted': not args.baseline}
    (args.output / 'source.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
    if args.emit_only:
        return 0
    binary = args.output / 'stable-response-frame.exe'
    command = [args.compiler, '-std=c++17', '-O2', '-static', '-I', str(ROOT), '-I', str(args.output),
               str(ROOT / 'probe/stable-response-frame.cpp'), '-o', str(binary)]
    build = subprocess.run(command, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=120)
    (args.output / 'build.log').write_text(build.stdout + build.stderr, encoding='utf-8')
    if build.returncode:
        print(build.stdout + build.stderr)
        return build.returncode
    result = subprocess.run([str(binary), str(args.fixture)], capture_output=True, text=True,
                            encoding='utf-8', errors='replace', timeout=40)
    (args.output / 'test.log').write_text(result.stdout + result.stderr, encoding='utf-8')
    print(result.stdout + result.stderr, end='')
    return result.returncode


if __name__ == '__main__':
    raise SystemExit(main())
