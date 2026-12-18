const fs = require('node:fs');
const path = require('node:path');
const {execFileSync, spawnSync} = require('node:child_process');

/** Exercise the production transaction on real tmpfs mounts, confined to a disposable test directory. */
function main() {
  const [serial, tag, runtimeDirectory = __dirname, mode = 'root'] = process.argv.slice(2);
  if (!/^[A-Za-z0-9._:-]+$/.test(serial || '') || !/^[a-z0-9-]+$/.test(tag || '') || !['root', 'worker'].includes(mode))
    throw new Error('Explicit ADB serial and unique test tag required');
  const output = path.join(__dirname, 'build', 'property-cleanup-tests', tag);
  fs.mkdirSync(output, {recursive: true});
  const source = fs.readFileSync(path.join(runtimeDirectory, 'runtime_tail.inc'), 'utf8');
  const start = source.indexOf('/** Label a freshly created directory');
  const end = source.indexOf('/** Bind spoofed values over', start);
  if (start < 0 || end <= start) throw new Error('Production property transaction not found');
  let transaction = source.slice(start, end);
  for (const [from, to] of [
    ['view.target = "/dev/__properties__";', 'view.target = fixture_target;'],
    ['"/dev/.na_props_"', 'fixture_prefix'],
  ]) {
    if (transaction.split(from).length !== 2) throw new Error(`Expected one path adapter: ${from}`);
    transaction = transaction.replace(from, to);
  }
  fs.writeFileSync(path.join(output, 'property-cleanup-under-test.inc'), transaction);
  const fixture = fs.readFileSync(path.join(__dirname, 'property_area_tests.cpp'), 'utf8');
  fs.writeFileSync(path.join(output, 'property-area-fixture.inc'), fixture.slice(
    fixture.indexOf('/** Read a fixture'), fixture.indexOf('/** Model bionic find')));
  const compiler = path.join(__dirname, 'build/toolchains/android-ndk-r27d/toolchains/llvm/prebuilt/windows-x86_64/bin/clang++.exe');
  for (const [abi, target] of [['arm64', 'aarch64-linux-android26'], ['armv7', 'armv7a-linux-androideabi26']]) {
    const binary = path.join(output, `property-cleanup-${abi}`);
    execFileSync(compiler, [`--target=${target}`, '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror',
      '-static-libstdc++', '-fPIE', '-pie', '-I', __dirname, '-I', output,
      path.join(__dirname, 'probe/property-cleanup-device.cpp'), '-o', binary], {stdio: 'inherit'});
    const remote = `/data/local/tmp/na-property-cleanup-${tag}-${abi}`;
    execFileSync('adb', ['-s', serial, 'push', binary, remote], {stdio: 'inherit'});
    try {
      const command = `chmod 755 ${remote} && ${remote} ${mode} > ${remote}.log 2>&1; test_status=$?; cat ${remote}.log; exit $test_status`;
      const result = spawnSync('adb', ['-s', serial, 'shell', '-T', `su -c '${command}'`],
        {encoding: 'utf8', timeout: 30000});
      if (result.error) throw result.error;
      const log = (result.stdout || '') + (result.stderr || '') + `test_exit=${result.status}\n`;
      fs.writeFileSync(path.join(output, `${abi}.log`), log);
      process.stdout.write(log);
      if (result.status !== 0) process.exitCode = 1;
    } finally {
      execFileSync('adb', ['-s', serial, 'shell', 'rm', '-f', remote, `${remote}.log`], {stdio: 'inherit'});
    }
  }
}
main();
