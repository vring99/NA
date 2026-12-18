// Exercise the production control seek callback; never substitute noop_llseek semantics.
const fs = require('node:fs');
const path = require('node:path');
const {execFileSync} = require('node:child_process');

/** Compile the actual production callback with only its kernel type boundary substituted. */
function main() {
  const source = fs.readFileSync(path.join(__dirname, 'cpu-provider/na_cpu_provider.c'), 'utf8');
  const start = source.indexOf('static loff_t na_control_seek(');
  const end = source.indexOf('\nstatic const struct proc_ops na_control_ops', start);
  if (start < 0 || end <= start) throw new Error('Production control seek callback missing');
  const directory = path.join(__dirname, 'build/cpu-provider-seek-tests');
  fs.mkdirSync(directory, {recursive: true});
  const test = '#include <cerrno>\n#include <cstdio>\nusing loff_t = long long;\nstruct file {};\n' +
    source.slice(start, end) + '\n/** Require ESPIPE for all whence/offset inputs, without changing the file. */\n' +
    'int main() { file f; int count=0; for (auto offset : {-7LL, 0LL, 17LL}) for (int whence=0; whence<4; ++whence) {' +
    ' if (na_control_seek(&f, offset, whence) != -ESPIPE) return 1; ++count; }' +
    ' std::printf("PASS control seek: %d non-seekable cases\\n", count); }\n';
  const input = path.join(directory, 'seek.cpp');
  fs.writeFileSync(input, '#include <initializer_list>\n' + test);
  const executable = path.join(directory, 'seek' + (process.platform === 'win32' ? '.exe' : ''));
  const compiler = process.argv[2] || 'c++';
  const args = /[\\/]zig(?:\.exe)?$/.test(compiler) ? ['c++'] : [];
  execFileSync(compiler, [...args, '-std=c++17', '-O0', input, '-o', executable], {stdio: 'inherit'});
  execFileSync(executable, [], {stdio: 'inherit'});
}
main();
