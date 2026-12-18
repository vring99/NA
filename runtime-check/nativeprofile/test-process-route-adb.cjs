const fs = require('node:fs');
const path = require('node:path');
const {execFileSync, spawnSync} = require('node:child_process');

/** Run actual profile-routing cases in both Android ABIs; baseline must expose missing child-zygote coverage. */
function main() {
  const serial = process.argv[2], baseline = process.argv.includes('--baseline');
  if (!serial || !/^[\w.-]+$/.test(serial)) throw new Error('Explicit ADB device required');
  const out = path.join(__dirname, 'build/startup-reuse-20261102/routing-tests');
  fs.mkdirSync(out, {recursive: true});
  const compiler = path.join(__dirname, 'build/toolchains/android-ndk-r27d/toolchains/llvm/prebuilt/windows-x86_64/bin/clang++.exe');
  let failures = 0;
  for (const [abi, target] of [['arm64', 'aarch64-linux-android26'], ['armv7', 'armv7a-linux-androideabi26']]) {
    const binary = path.join(out, `${abi}${baseline ? '-baseline' : ''}`);
    const args = [`--target=${target}`, '-std=c++17', '-O2', '-static-libstdc++', '-fPIE', '-pie', '-I', __dirname];
    if (baseline) args.push('-DNA_ROUTE_BASELINE');
    args.push(path.join(__dirname, 'probe/process-route.cpp'), '-o', binary);
    execFileSync(compiler, args, {stdio: 'inherit'});
    const remote = `/data/local/tmp/na-process-route-20261102-${abi}${baseline ? '-baseline' : ''}`;
    execFileSync('adb', ['-s', serial, 'push', binary, remote], {stdio: 'inherit'});
    execFileSync('adb', ['-s', serial, 'shell', 'chmod', '755', remote], {stdio: 'inherit'});
    const result = spawnSync('adb', ['-s', serial, 'shell', remote], {encoding: 'utf8'});
    process.stdout.write(result.stdout || ''); process.stderr.write(result.stderr || '');
    fs.writeFileSync(path.join(out, `${abi}${baseline ? '-baseline' : ''}.log`), (result.stdout || '') + (result.stderr || ''));
    if (result.error) throw result.error;
    if (result.status !== 0) ++failures;
  }
  process.exitCode = failures ? 1 : 0;
}
main();
