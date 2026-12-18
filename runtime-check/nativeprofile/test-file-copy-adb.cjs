const fs = require('node:fs');
const path = require('node:path');
const {execFileSync} = require('node:child_process');

/** Run real Android file-copy regressions, with a production-extracted dense-copy baseline. */
function main() {
  const serial = process.argv[2], legacy = process.argv.includes('--legacy');
  if (!serial || serial.startsWith('--')) throw new Error('Explicit ADB serial required');
  const root = __dirname, output = path.join(root, 'build/startup-perf-20261102/file-copy-tests');
  fs.mkdirSync(output, {recursive: true});
  if (legacy) {
    const source = fs.readFileSync(path.join(root, 'runtime_tail.inc'), 'utf8');
    const start = source.indexOf("std::string data(static_cast<size_t>(info.st_size), '\\0');");
    const end = source.indexOf('char area_label[256];', start);
    if (start < 0 || end < start) throw new Error('Production dense copy loop missing');
    fs.writeFileSync(path.join(output, 'file-copy-legacy.inc'), `namespace nativeprofile {
inline bool copy_file_exact(int input, int output, off_t size) {
struct stat info{}; info.st_size = size;
${source.slice(start, end)}
if (done != data.size()) return false;
const ssize_t written = write(output, data.data(), data.size());
return written == static_cast<ssize_t>(data.size());
}
}\n`);
  }
  const compiler = path.join(root, 'build/toolchains/android-ndk-r27d/toolchains/llvm/prebuilt/windows-x86_64/bin/clang++.exe');
  for (const [abi, target] of [['arm64', 'aarch64-linux-android26'], ['armv7', 'armv7a-linux-androideabi26']]) {
    const binary = path.join(output, `file-copy-${abi}${legacy ? '-legacy' : ''}`);
    const args = [`--target=${target}`, '-std=c++17', '-O2', '-static-libstdc++', '-fPIE', '-pie', '-I', root, '-I', output];
    if (legacy) args.push('-DNA_LEGACY_COPY_TEST');
    args.push(path.join(root, 'probe/file-copy.cpp'), '-o', binary);
    execFileSync(compiler, args, {stdio: 'inherit'});
    const remote = `/data/local/tmp/na-file-copy-20261102-${abi}${legacy ? '-legacy' : ''}`;
    execFileSync('adb', ['-s', serial, 'push', binary, remote], {stdio: 'inherit'});
    execFileSync('adb', ['-s', serial, 'shell', 'chmod', '755', remote], {stdio: 'inherit'});
    execFileSync('adb', ['-s', serial, 'shell', remote], {stdio: 'inherit'});
  }
}
main();
