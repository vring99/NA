const fs = require('node:fs');
const path = require('node:path');
const {execFileSync} = require('node:child_process');

/** Run the default or explicitly selected runtime's CPU transaction against visible and SUSFS-hidden mount stacks. */
function main() {
  const root = __dirname;
  const runtimeSource = process.argv[3] || root;
  const output = path.join(root, 'build', 'cpu-namespace-tests');
  fs.mkdirSync(output, {recursive: true});
  const source = fs.readFileSync(path.join(runtimeSource, 'runtime_tail.inc'), 'utf8');
  const start = source.indexOf('int initialize_cpu(');
  const end = source.indexOf('#ifndef NATIVEPROFILE_STANDALONE', start);
  const healthStart = source.indexOf('bool cpu_proc_readable(');
  const healthEnd = source.indexOf('/** Give only the forked KSU', healthStart);
  if (start < 0 || end <= start || healthStart < 0 || healthEnd <= healthStart)
    throw new Error('Production CPU transaction or proc health check not found');
  const mountSource = fs.readFileSync(path.join(root, 'proc_mount.hpp'), 'utf8');
  const mountStart = mountSource.indexOf('namespace nativeprofile {');
  if (mountStart < 0) throw new Error('Production proc mount transaction not found');
  fs.writeFileSync(path.join(output, 'cpu-namespace-under-test.inc'), mountSource.slice(mountStart) + '\n' +
    source.slice(healthStart, healthEnd) + source.slice(start, end));
  const compiler = process.argv[2] || 'c++';
  const executable = path.join(output, `cpu-namespace${process.platform === 'win32' ? '.exe' : ''}`);
  const args = /[\\/]zig(?:\.exe)?$/.test(compiler) ? ['c++'] : [];
  args.push('-std=c++17', '-O0', '-I', output);
  // MinGW needs the static runtime here; otherwise the test executable cannot find its DLLs.
  if (process.platform === 'win32') args.push('-static');
  args.push(path.join(root, 'probe', 'cpu-namespace-host.cpp'), '-o', executable);
  execFileSync(compiler, args, {stdio: 'inherit'});
  execFileSync(executable, {stdio: 'inherit'});
}

main();
