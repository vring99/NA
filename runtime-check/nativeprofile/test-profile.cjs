const fs = require('node:fs');
const path = require('node:path');
const {execFileSync, spawnSync} = require('node:child_process');

/** Run the profile and status fixtures against the same runtime selected for the JNI tests. */
function main() {
  const root = __dirname;
  const runtimeSource = process.argv[3] || path.join(root, "runtime");
  const output = process.env.NA_PROFILE_TEST_DIR || path.join(root, 'build', 'profile-tests');
  fs.mkdirSync(output, {recursive: true});
  const status = fs.readFileSync(path.join(runtimeSource, 'status.cpp'), 'utf8');
  const start = status.indexOf('bool fingerprint_parts(');
  const end = status.indexOf('/** Read an Android property for root-side environment display', start);
  if (start < 0 || end <= start) throw new Error('Production model check functions not found');
  const omkStart=status.indexOf('bool resolve_omk_version('), omkEnd=status.indexOf('/** Return a readable error',omkStart);
  if (omkStart<0 || omkEnd<=omkStart) throw new Error('Production OMK resolver not found');
  fs.writeFileSync(path.join(output, 'model-check-under-test.inc'), status.slice(omkStart,omkEnd) + status.slice(start, end));
  const runtime = fs.readFileSync(path.join(runtimeSource, 'runtime_tail.inc'), 'utf8');
  const versionStart = runtime.indexOf('const std::pair<const char *, const char *> version[]');
  const versionEnd = runtime.indexOf('};', versionStart);
  const setterStart = runtime.indexOf('/** Set only known string fields;');
  const setterEnd = runtime.indexOf('/** Keep system_server outside per-app spoofing.', setterStart);
  if (versionStart < 0 || versionEnd <= versionStart || setterStart < 0 || setterEnd <= setterStart)
    throw new Error('Production Build version setters not found');
  fs.writeFileSync(path.join(output, 'build-version-under-test.inc'), runtime.slice(setterStart, setterEnd) +
    '\n/** Exercise the production version mapping and setters after successful property verification. */\nvoid apply() {\n' +
    runtime.slice(versionStart, versionEnd + 2) + '\nset_build_strings("android/os/Build$VERSION", version, sizeof(version) / sizeof(version[0]));\nset_build_sdk();\n}\n');
  const compiler = process.argv[2] || 'c++';
  let failures = 0;
  for (const [name, source] of [['profile', 'profile_tests.cpp'], ['model-check', 'probe/model-check-host.cpp'], ['build-version', 'probe/build-version-host.cpp']]) {
    const executable = path.join(output, name + (process.platform === 'win32' ? '.exe' : ''));
    const args = /[\\/]zig(?:\.exe)?$/.test(compiler) ? ['c++'] : [];
    if (process.platform === 'win32') args.push('-static');
    args.push('-std=c++17', '-O0', '-I', root, '-I', output, path.join(root, source), '-o', executable);
    execFileSync(compiler, args, {stdio: 'inherit'});
    const inputs = name === 'model-check' ? [path.resolve(root, '../../res/nativeprofile/config.json')] : [];
    const result = spawnSync(executable, inputs, {stdio: 'inherit'});
    if (result.error) throw result.error;
    if (result.status !== 0) ++failures;
  }
  process.exitCode = failures ? 1 : 0;
}

main();
