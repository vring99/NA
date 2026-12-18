const path = require('node:path');
const fs = require('node:fs');
const {execFileSync} = require('node:child_process');

/** Compile and execute the real bionic-area transformation against independently traversed binary fixtures. */
function main() {
  const output = path.join(__dirname, 'build', 'property-area-tests');
  fs.mkdirSync(output, {recursive: true});
  const compiler = process.argv[2] || 'c++';
  const executable = path.join(output, `property-area${process.platform === 'win32' ? '.exe' : ''}`);
  const args = /[\\/]zig(?:\.exe)?$/.test(compiler) ? ['c++'] : [];
  args.push('-std=c++17', '-O0', '-I', __dirname, path.join(__dirname, 'property_area_tests.cpp'), '-o', executable);
  execFileSync(compiler, args, {stdio: 'inherit'});
  execFileSync(executable, [], {stdio: 'inherit'});
}

main();
