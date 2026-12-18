const fs = require('node:fs');
const path = require('node:path');
const {execFileSync} = require('node:child_process');

/** Run production remapping/verification fixtures in both Release and Debug compilation modes. */
function main() {
  const root = __dirname;
  const output = path.join(root, 'build', 'property-reload-tests');
  fs.mkdirSync(output, {recursive: true});
  const source = fs.readFileSync(path.join(root, 'runtime.cpp'), 'utf8');
  const start = source.indexOf('/** Omit version aliases absent before specialization');
  const end = source.indexOf('#include "runtime_tail.inc"', start);
  if (start < 0 || end <= start) throw new Error('Production property functions not found');
  fs.writeFileSync(path.join(output, 'property-reload-under-test.inc'), source.slice(start, end));
  const fixture = fs.readFileSync(path.join(root, 'property_area_tests.cpp'), 'utf8');
  fs.writeFileSync(path.join(output, 'property-area-fixture.inc'), fixture.slice(
    fixture.indexOf('/** Read a fixture'), fixture.indexOf('/** Model bionic find')));
  const compiler = process.argv[2] || 'c++';
  for (const variant of ['release', 'debug']) {
    const executable = path.join(output, `property-reload-${variant}${process.platform === 'win32' ? '.exe' : ''}`);
    const args = /[\\/]zig(?:\.exe)?$/.test(compiler) ? ['c++'] : [];
    args.push('-std=c++17', '-O0', `-DNATIVEPROFILE_DEBUG=${variant === 'debug' ? 1 : 0}`, '-I', root, '-I', output,
      path.join(root, 'probe', 'property-reload-host.cpp'), '-o', executable);
    execFileSync(compiler, args, {stdio: 'inherit'});
    console.log(`Property reload: ${variant}`);
    execFileSync(executable, [path.join(root, 'module', 'profiles.json')], {stdio: 'inherit'});
  }
}

main();
