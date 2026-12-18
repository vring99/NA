const fs = require('node:fs');
const path = require('node:path');
const {execFileSync} = require('node:child_process');

/** Exercise the real property staging transaction with a bounded in-memory syscall adapter. */
function main() {
  const root = __dirname;
  const output = path.join(root, 'build', 'property-directory-tests');
  fs.mkdirSync(output, {recursive: true});
  const source = fs.readFileSync(path.join(root, 'runtime_tail.inc'), 'utf8');
  const start = source.indexOf('/** Label a freshly created directory');
  const end = source.indexOf('/** Replace the private proc once', start);
  if (start < 0 || end <= start) throw new Error('Property staging transaction not found');
  fs.writeFileSync(path.join(output, 'property-directory-under-test.inc'), source.slice(start, end));
  const fixture = fs.readFileSync(path.join(root, 'property_area_tests.cpp'), 'utf8');
  fs.writeFileSync(path.join(output, 'property-area-fixture.inc'), fixture.slice(
    fixture.indexOf('/** Read a fixture'), fixture.indexOf('/** Model bionic find')));
  const compiler = process.argv[2] || 'c++';
  const executable = path.join(output, `property-directory${process.platform === 'win32' ? '.exe' : ''}`);
  const args = /[\\/]zig(?:\.exe)?$/.test(compiler) ? ['c++'] : [];
  args.push('-std=c++17', '-O0', '-I', root, '-I', output,
    path.join(root, 'probe', 'property-directory-host.cpp'), '-o', executable);
  execFileSync(compiler, args, {stdio: 'inherit'});
  execFileSync(executable, {stdio: 'inherit'});
}
main();
