const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {execFileSync, spawnSync} = require('node:child_process');
const root = __dirname;
const output = path.join(root, 'build', 'version-sync-tests');
const bash = process.platform === 'win32' ? 'C:/Program Files/Git/bin/bash.exe' : '/bin/bash';
fs.mkdirSync(output, {recursive: true});

/** Quote paths for the host shell without evaluating their content. */
function quote(value) { return `'${value.replaceAll('\\', '/').replaceAll("'", "'\"'\"'")}'`; }

/** Prepare isolated RS settings and a status transport; production file-update code remains unchanged. */
function fixture(content = '# manual\ncom.example.manual=prop\n') {
  const dir = fs.mkdtempSync(path.join(output, 'rs-'));
  const module = path.join(dir, 'module'), state = path.join(dir, 'state'), commands = path.join(dir, 'commands');
  for (const directory of [module, state, commands]) fs.mkdirSync(directory);
  fs.writeFileSync(path.join(module, 'module.prop'), 'id=tricky_store\nname=TEESimulator-RS\n');
  const config = path.join(dir, 'android_version.txt'), rules = path.join(dir, 'rules'), status = path.join(dir, 'status');
  if (content !== null) fs.writeFileSync(config, content);
  fs.writeFileSync(rules, 'rs_versions=1\ncom.example.one=15.0.0\ncom.example.two=8.1.0\n');
  fs.writeFileSync(status, '#!/bin/sh\n[ "${NP_TEST_EXIT:-0}" = 0 ] || exit "$NP_TEST_EXIT"\ncat "$NP_TEST_RULES"\n', {mode: 0o755});
  return {dir, module, state, commands, config, rules, status};
}

/** Call the actual shell function with explicit fixture paths and bounded execution. */
function run(state, mode = 'sync', env = {}, fn = 'nativeprofile_sync_rs_at_boot') {
  return spawnSync(bash, ['-c', `export PATH="$(cd ${quote(state.commands)} && pwd):$PATH"\n. ${quote(path.join(root, 'module/omk-sync.sh'))}\n${fn} ${[state.status, state.module, state.config, state.state, mode].map(quote).join(' ')}`], {
    encoding: 'utf8', timeout: 15000, env: {...process.env, NP_TEST_RULES: state.rules.replaceAll('\\', '/'), ...env},
  });
}

/** Assert refusal preserves the exact current file rather than publishing partial settings. */
function refused(state, env = {}) {
  const before = fs.readFileSync(state.config);
  const result = run(state, 'sync', env);
  assert.notEqual(result.status, 0, result.stderr);
  assert.deepEqual(fs.readFileSync(state.config), before);
}

/** Exercise the exact webui.sh save entry delegated by the main core, including asynchronous RS file publication. */
function profileSwitch() {
  for (const backend of ['rs', 'omk']) {
  const state = fixture();
  if (backend === 'omk') fs.writeFileSync(state.config, '[trust]\nos_version = "auto"\nother = true\n');
  const source = process.env.NP_TEST_BASELINE_WEBUI || path.join(root, 'module/webui.sh');
  fs.writeFileSync(path.join(state.dir, 'webui.sh'), fs.readFileSync(source));
  let sync = fs.readFileSync(path.join(root, 'module/omk-sync.sh'), 'utf8');
  for (const [from, to] of [['/data/adb/modules/tricky_store', backend === 'rs' ? state.module : path.join(state.dir, 'absent-rs')],
    ['/data/adb/modules/oh_my_keymint', backend === 'omk' ? state.module : path.join(state.dir, 'absent-omk')],
    ['/data/misc/keystore/omk/config.toml', state.config], ['/data/adb/tricky_store/android_version.txt', state.config], ['/data/nativeprofile-state', state.state]])
    sync = sync.replaceAll(from, to.replaceAll('\\', '/'));
  fs.writeFileSync(path.join(state.dir, 'omk-sync.sh'), sync);
  fs.mkdirSync(path.join(state.dir, 'bin'));
  fs.writeFileSync(path.join(state.dir, 'bin/nativeprofile-status-arm64'), '#!/bin/sh\ncase "$1" in\n' +
    '--web-save) [ "${NP_TEST_SAVE_EXIT:-0}" = 0 ] || exit "$NP_TEST_SAVE_EXIT"; read -r version; printf "rs_versions=1\\ncom.example.one=%s\\n" "$version" > "$NP_TEST_RULES"; printf \'{"ok":true}\\n\';;\n' +
    '--boot-rs-versions) printf "query\\n" >> "$NP_TEST_TRACE"; if [ -e "$NP_TEST_NA_DIR/disable" ]; then printf "rs_versions=1\\n"; else cat "$NP_TEST_RULES"; fi;;\n' +
    '--boot-omk-version) printf "query\\n" >> "$NP_TEST_TRACE"; if [ -e "$NP_TEST_NA_DIR/disable" ]; then printf "os_version=auto\\n"; else version=$(sed -n "s/^com.example.one=//p" "$NP_TEST_RULES"); printf "os_version=%s\\n" "${version%%.*}"; fi;;\n' +
    '*) exit 2;;\nesac\n', {mode: 0o755});
  fs.writeFileSync(path.join(state.commands, 'uname'), '#!/bin/sh\necho aarch64\n', {mode: 0o755});
  const env = {...process.env, NP_TEST_RULES: state.rules.replaceAll('\\', '/'),
    NP_TEST_NA_DIR: state.dir.replaceAll('\\', '/'), NP_TEST_TRACE: path.join(state.dir, 'queries').replaceAll('\\', '/')};
  // Main-core daemon.c delegates profile-save to these exact program arguments.
  const command = `export PATH="$(cd ${quote(state.commands)} && pwd):$PATH"\nsh ${quote(path.join(state.dir, 'webui.sh'))} save`;
  for (const version of ['15.0.0', '16.0.1']) {
    const saved = spawnSync(bash, ['-c', command], {input: version + '\n', encoding: 'utf8', timeout: 10000, env});
    assert.equal(saved.status, 0, saved.stderr); assert.equal(JSON.parse(saved.stdout).ok, true);
    const expected = backend === 'rs' ? 'com.example.one=' + version : 'os_version = ' + version.split('.')[0];
    const published = spawnSync(bash, ['-c', `for attempt in $(seq 1 30); do grep -Fqx ${quote(expected)} ${quote(state.config)} && exit 0; sleep 0.05; done; exit 1`], {
      encoding: 'utf8', timeout: 20000, env,
    });
    assert.equal(published.status, 0, backend + ' scheme saved but its Android version was not synchronized: ' + version);
  }
  const before = fs.readFileSync(state.config), queries = fs.readFileSync(env.NP_TEST_TRACE);
  const rejected = spawnSync(bash, ['-c', command], {input: '17.0.0\n', encoding: 'utf8', timeout: 10000, env: {...env, NP_TEST_SAVE_EXIT: '7'}});
  assert.equal(rejected.status, 7); assert.deepEqual(fs.readFileSync(state.config), before);
  assert.deepEqual(fs.readFileSync(env.NP_TEST_TRACE), queries, 'failed save must not start a synchronization');
  const disabled = spawnSync(bash, ['-c', command.replace(/ save$/, ' disable')], {encoding: 'utf8', timeout: 15000, env});
  assert.equal(disabled.status, 0, disabled.stderr);
  const restored = fs.readFileSync(state.config, 'utf8');
  assert.equal(restored, backend === 'rs' ? '# manual\ncom.example.manual=prop\n' : '[trust]\nos_version = "auto"\nother = true\n');
  }
}

/** Run the native exporter and RS/OMK file-lifecycle regression cases. */
function main() {
  const compiler = process.argv[2] || (process.platform === 'win32' ? 'D:/mingw64/bin/g++.exe' : 'c++');
  const binary = path.join(output, 'android-version-sync' + (process.platform === 'win32' ? '.exe' : ''));
  const args = ['-std=c++17', '-O0', '-I', root, path.join(root, 'probe/android-version-sync-host.cpp'), '-o', binary];
  if (process.platform === 'win32') args.unshift('-static');
  if (!process.env.NP_TEST_ONLY_SWITCH) {
    execFileSync(compiler, args, {stdio: 'inherit'});
    execFileSync(binary, [path.resolve(root, '../../res/nativeprofile/config.json')], {stdio: 'inherit'});
  }
  const cases = {
    'main-core scheme changes and disable synchronize the active RS or OMK backend': profileSwitch,
    'merge preserves manual settings and repeated synchronization is idempotent': () => {
      const state = fixture();
      assert.equal(run(state).status, 0);
      const bytes = fs.readFileSync(state.config), modified = fs.statSync(state.config).mtimeMs;
      assert.match(bytes.toString(), /^# manual\ncom.example.manual=prop\n# BEGIN NativeProfile/);
      assert.equal(run(state).status, 0);
      assert.deepEqual(fs.readFileSync(state.config), bytes);
      assert.equal(fs.statSync(state.config).mtimeMs, modified);
    },
    'updates retire old NA rules while keeping independent manual rules': () => {
      const state = fixture(); assert.equal(run(state).status, 0);
      fs.writeFileSync(state.rules, 'rs_versions=1\ncom.example.one=16.0.1\n');
      assert.equal(run(state).status, 0);
      const text = fs.readFileSync(state.config, 'utf8');
      assert.ok(text.includes('com.example.one=16.0.1\n') && !text.includes('com.example.two='));
      assert.ok(text.includes('com.example.manual=prop\n'));
    },
    'empty policy and uninstall restore prior manual rules including the same package': () => {
      for (const mode of ['sync', 'clear']) {
        const manual = '# user\ncom.example.one=17\n';
        const state = fixture(manual); assert.equal(run(state).status, 0);
        fs.writeFileSync(state.rules, 'rs_versions=1\n');
        assert.equal(run(state, mode, mode === 'clear' ? {NP_TEST_EXIT: '9'} : {}).status, 0);
        assert.equal(fs.readFileSync(state.config, 'utf8'), manual);
      }
    },
    'ordinary TrickyStore is not treated as RS': () => {
      const state = fixture(); fs.writeFileSync(path.join(state.module, 'module.prop'), 'id=tricky_store\nname=Tricky Store\n');
      assert.equal(run(state, 'sync', {NP_TEST_EXIT: '9'}).status, 0);
      assert.equal(fs.readFileSync(state.config, 'utf8'), '# manual\ncom.example.manual=prop\n');
    },
    'inactive RS clears only its NA rules and inactive OMK is left unchanged': () => {
      for (const flag of ['disable', 'remove']) {
        const rs = fixture(); assert.equal(run(rs).status, 0);
        fs.writeFileSync(path.join(rs.module, flag), '');
        assert.equal(run(rs, 'sync', {NP_TEST_EXIT: '9'}).status, 0);
        assert.equal(fs.readFileSync(rs.config, 'utf8'), '# manual\ncom.example.manual=prop\n');
        const omk = fixture('[trust]\nos_version = 16\n');
        fs.writeFileSync(path.join(omk.module, flag), '');
        fs.writeFileSync(omk.rules, 'os_version=15\n');
        assert.equal(run(omk, 'sync', {}, 'nativeprofile_sync_omk_at_boot').status, 0);
        assert.equal(fs.readFileSync(omk.config, 'utf8'), '[trust]\nos_version = 16\n');
      }
    },
    'missing file is created only for active rules': () => {
      const state = fixture(null);
      assert.equal(run(state, 'clear').status, 0); assert.ok(!fs.existsSync(state.config));
      assert.equal(run(state).status, 0); assert.match(fs.readFileSync(state.config, 'utf8'), /com.example.one=15.0.0/);
    },
    'status failures and unsupported protocols preserve the file': () => {
      const state = fixture(); refused(state, {NP_TEST_EXIT: '3'});
      for (const invalid of ['config=invalid\n', 'rs_versions=1\n*=15.0.0\n', 'rs_versions=1\ncom.example.one=150000\n',
        'rs_versions=1\ncom.example.one=15.0.0\ncom.example.one=16.0.0\n']) {
        fs.writeFileSync(state.rules, invalid); refused(state);
      }
    },
    'malformed or duplicated owned blocks never truncate manual configuration': () => {
      for (const text of ['# BEGIN NativeProfile Android versions\ncom.example.old=15\n',
        '# END NativeProfile Android versions\n', '# BEGIN NativeProfile Android versions\n# END NativeProfile Android versions\n'.repeat(2)])
        refused(fixture(text));
    },
    'oversized input and merged output preserve the existing policy': () => {
      refused(fixture('#'.repeat(65537)));
      refused(fixture('#'.repeat(65500) + '\n'));
    },
    'concurrent changes are retained instead of overwritten': () => {
      const state = fixture();
      fs.writeFileSync(path.join(state.commands, 'sha256sum'), '#!/bin/sh\n/usr/bin/sha256sum "$@"\nif [ ! -e "$NP_TEST_RACE" ]; then : > "$NP_TEST_RACE"; printf "# concurrent edit\\n" >> "$1"; fi\n', {mode: 0o755});
      assert.notEqual(run(state, 'sync', {NP_TEST_RACE: path.join(state.dir, 'raced').replaceAll('\\', '/')}).status, 0);
      assert.equal(fs.readFileSync(state.config, 'utf8'), '# manual\ncom.example.manual=prop\n# concurrent edit\n');
    },
    'existing locks are bounded and are not removed by another invocation': () => {
      const state = fixture(); const lock = path.join(state.state, '.rs-version-sync.lock'); fs.mkdirSync(lock);
      fs.writeFileSync(path.join(state.commands, 'sleep'), '#!/bin/sh\nexit 0\n', {mode: 0o755});
      refused(state); assert.ok(fs.existsSync(lock));
    },
    'OMK retains its existing global major-version update and preserves other settings': () => {
      const state = fixture('[trust]\nos_version = "auto" # keep\nother = true\n');
      fs.writeFileSync(state.rules, 'os_version=15\n');
      assert.equal(run(state, 'sync', {}, 'nativeprofile_sync_omk_at_boot').status, 0);
      assert.equal(fs.readFileSync(state.config, 'utf8'), '[trust]\nos_version = 15 # keep\nother = true\n');
    },
  };
  let failures = 0;
  for (const [name, check] of Object.entries(cases)) {
    if (process.env.NP_TEST_ONLY_SWITCH && check !== profileSwitch) continue;
    try { check(); console.log('PASS ' + name); }
    catch (error) { failures++; console.error('FAIL ' + name + '\n' + error.stack); }
  }
  process.exitCode = failures ? 1 : 0;
}
main();
