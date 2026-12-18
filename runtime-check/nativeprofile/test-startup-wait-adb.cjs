const fs = require('node:fs');
const path = require('node:path');
const {execFileSync} = require('node:child_process');

/** Build the real helper or an adapter extracted from the current production polling loop. */
function main() {
  const serial = process.argv[2];
  const legacy = process.argv.includes('--legacy');
  if (!serial || serial.startsWith('--')) throw new Error('Explicit ADB serial required');
  const root = __dirname;
  const output = path.join(root, 'build/startup-perf-20261102/startup-wait-tests');
  fs.mkdirSync(output, {recursive: true});
  if (legacy) {
    const source = fs.readFileSync(path.join(root, 'runtime_tail.inc'), 'utf8');
    const match = source.match(/int verification = __atomic_load_n\(&status->property_verified, __ATOMIC_ACQUIRE\);\s*for \(int attempt = 0; attempt < 300 && verification == 0; \+\+attempt\) \{[\s\S]*?\n    \}/);
    if (!match) throw new Error('Legacy production wait loop not found');
    const loop = match[0].replaceAll('&status->property_verified', 'address')
      .replace('attempt < 300', 'attempt < timeout_ms / 10').replace('verification == 0', 'verification == expected');
    fs.writeFileSync(path.join(output, 'startup-wait-legacy.inc'), `namespace nativeprofile::startup {
inline void publish(int32_t *address, int32_t value) { __atomic_store_n(address, value, __ATOMIC_RELEASE); }
inline int32_t await_change(int32_t *address, int32_t expected, int timeout_ms) {
${loop}
return verification;
}
}\n`);
  }
  const compiler = path.join(root, 'build/toolchains/android-ndk-r27d/toolchains/llvm/prebuilt/windows-x86_64/bin/clang++.exe');
  for (const [abi, target] of [['arm64', 'aarch64-linux-android26'], ['armv7', 'armv7a-linux-androideabi26']]) {
    const binary = path.join(output, `startup-wait-${abi}${legacy ? '-legacy' : ''}`);
    const args = [`--target=${target}`, '-std=c++17', '-O2', '-static-libstdc++', '-fPIE', '-pie', '-I', root, '-I', output];
    if (legacy) args.push('-DNA_LEGACY_POLL_TEST');
    args.push(path.join(root, 'probe/startup-wait.cpp'), '-o', binary);
    execFileSync(compiler, args, {stdio: 'inherit'});
    const remote = `/data/local/tmp/na-startup-wait-20261102-${abi}${legacy ? '-legacy' : ''}`;
    execFileSync('adb', ['-s', serial, 'push', binary, remote], {stdio: 'inherit'});
    execFileSync('adb', ['-s', serial, 'shell', 'chmod', '755', remote], {stdio: 'inherit'});
    execFileSync('adb', ['-s', serial, 'shell', remote], {stdio: 'inherit'});
  }
}
main();
