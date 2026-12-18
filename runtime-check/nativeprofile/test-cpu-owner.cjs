const fs = require('node:fs');
const path = require('node:path');
const {execFileSync} = require('node:child_process');

/** Extract the actual complete predicate, failing closed if the source no longer has the expected function. */
function functionSource(source, name) {
  const start = source.indexOf(`static bool ${name}(`);
  const body = source.indexOf('{', start);
  if (start < 0 || body < 0) throw new Error(`Missing production function: ${name}`);
  let depth = 1, end = body + 1;
  while (end < source.length && depth) {
    if (source[end] === '{') ++depth;
    if (source[end] === '}') --depth;
    ++end;
  }
  if (depth) throw new Error(`Incomplete production function: ${name}`);
  return source.slice(start, end);
}

/** Run the provider's production owner predicate with controlled kernel identity/lifetime inputs; no KO is built. */
function main() {
  const output = path.join(__dirname, 'build', 'cpu-owner-tests');
  fs.mkdirSync(output, {recursive: true});
  const source = fs.readFileSync(path.join(__dirname, 'cpu-provider', 'na_cpu_provider.c'), 'utf8');
  fs.writeFileSync(path.join(output, 'cpu-owner-under-test.inc'),
    ['na_credentials_match', 'na_owner_alive'].map(name => functionSource(source, name)).join('\n'));
  const compiler = process.argv[2] || 'c++';
  const executable = path.join(output, `cpu-owner${process.platform === 'win32' ? '.exe' : ''}`);
  const args = /[\\/]zig(?:\.exe)?$/.test(compiler) ? ['c++'] : [];
  args.push('-std=c++17', '-O0', '-Wall', '-Wextra', '-Werror', '-I', output,
    path.join(__dirname, 'probe', 'cpu-owner-host.cpp'), '-o', executable);
  execFileSync(compiler, args, {stdio: 'inherit'});
  execFileSync(executable, [], {stdio: 'inherit'});
}

main();
