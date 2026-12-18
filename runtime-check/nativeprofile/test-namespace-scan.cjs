const fs = require('node:fs');
const path = require('node:path');
const {execFileSync} = require('node:child_process');

/** Exercise the default or explicitly selected runtime's exclusivity scan and bound unrelated-process I/O. */
function main() {
  const root = __dirname;
  const runtimeSource = process.argv[3] || root;
  const output = path.join(root, 'build', 'namespace-scan-tests');
  fs.mkdirSync(output, {recursive: true});
  const source = fs.readFileSync(path.join(runtimeSource, 'runtime.cpp'), 'utf8');
  const start = source.indexOf('bool namespace_is_exclusive(');
  const end = source.indexOf('/** Omit version aliases', start);
  if (start < 0 || end < start) throw new Error('Production scan boundary missing');
  fs.writeFileSync(path.join(output, 'namespace-scan-under-test.inc'), source.slice(start, end));
  const compiler = process.argv[2] || 'c++';
  const executable = path.join(output, `namespace-scan${process.platform === 'win32' ? '.exe' : ''}`);
  const args = /[\\/]zig(?:\.exe)?$/.test(compiler) ? ['c++'] : [];
  args.push('-std=c++17', '-O2', '-I', output, path.join(root, 'probe', 'namespace-scan-host.cpp'), '-o', executable);
  execFileSync(compiler, args, {stdio: 'inherit'});
  execFileSync(executable, {stdio: 'inherit'});
}
main();
