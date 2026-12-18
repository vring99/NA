const fs = require('node:fs');
const path = require('node:path');
const cp = require('node:child_process');

/** Compile real ioctl-boundary probes and remove only their own uploaded executables. */
function main() {
  const serial = process.argv[2], tag = process.argv[3];
  const mode = process.argv[4] || '';
  if (mode && mode !== 'missing-backend') throw new Error('Unsupported probe mode');
  if (!/^[\w.-]+$/.test(serial || '') || !/^[a-z0-9-]+$/.test(tag || '')) throw new Error('Explicit serial and unique tag required');
  const base = __dirname;
  const out = path.join(base, 'build/startup-next-20261103/namespace-ko-lab/tests', tag);
  fs.mkdirSync(out, {recursive: true});
  const compiler = path.join(base, 'build/toolchains/android-ndk-r27d/toolchains/llvm/prebuilt/windows-x86_64/bin/clang++.exe');
  const adb = (...args) => cp.execFileSync('adb', ['-s', serial, ...args], {encoding: 'utf8', timeout: 60000});
  let failures = 0;
  for (const [abi, triple] of [['arm64', 'aarch64-linux-android26'], ['armv7', 'armv7a-linux-androideabi26']]) {
    const binary = path.join(out, abi), remote = '/data/local/tmp/na-namespace-verifier-' + abi;
    cp.execFileSync(compiler, ['--target=' + triple, '-O2', '-std=c++17', '-static-libstdc++', '-Wall', '-Wextra',
      path.join(base, 'probe/namespace-verifier-device.cpp'), '-o', binary], {stdio: 'inherit'});
    adb('push', binary, remote);
    try {
      const run = cp.spawnSync('adb', ['-s', serial, 'shell', '-T', `su -c 'chmod 700 ${remote} && ${remote} ${mode}'`], {encoding: 'utf8', timeout: 60000});
      const log = run.stdout + run.stderr;
      fs.writeFileSync(path.join(out, abi + '.log'), log, {flag: 'wx'});
      process.stdout.write(log);
      if (run.status !== 0 || !/RESULT checks=\d+ failures=0\b/.test(log)) ++failures;
    } finally { adb('shell', 'rm', '-f', remote); }
  }
  process.exitCode = failures ? 1 : 0;
}
main();
