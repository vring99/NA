const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {spawnSync} = require('node:child_process');
const bash = process.platform === 'win32' ? 'C:/Program Files/Git/bin/bash.exe' : '/bin/bash';
const output = path.join(__dirname, 'build', 'module-script-tests');
fs.mkdirSync(output, {recursive: true});

/** Quote a filesystem path for the host Bash without allowing command expansion. */
function quote(value) {
  return `'${value.replaceAll('\\', '/').replaceAll("'", "'\"'\"'")}'`;
}

/** Isolate production scripts and replace Android-only command dependencies with bounded fixtures. */
function fixture(variant) {
  const root = fs.mkdtempSync(path.join(output, `${variant}-`));
  fs.mkdirSync(path.join(root, 'commands'));
  fs.mkdirSync(path.join(root, 'bin'));
  for (const name of fs.readdirSync(path.join(__dirname, 'module'))) {
    if (name.endsWith('.sh')) fs.writeFileSync(path.join(root, name),
      fs.readFileSync(path.join(__dirname, 'module', name), 'utf8').replaceAll('/data/nativeprofile-state', root.replaceAll('\\', '/') + '/state'));
  }
  const metadata = `id=native_profile\nversion=0.2.6\ndescription=Fixed module description\nbuildType=${variant}\n`;
  fs.writeFileSync(path.join(root, 'module.prop'), metadata);
  fs.writeFileSync(path.join(root, '.version'), `0.3.0\nbuildType=${variant}\n`);
  fs.writeFileSync(path.join(root, 'profiles.json'), '{}');
  const commands = {
    uname: 'echo aarch64',
    getprop: 'echo TestModel',
    logcat: 'printf "%s\\n" "$@" >> "$NP_TEST_EVENTS"',
    sleep: ': > "$NP_TEST_MODULE/disable"',
  };
  for (const [name, body] of Object.entries(commands)) {
    fs.writeFileSync(path.join(root, 'commands', name), `#!/bin/sh\n${body}\n`, {mode: 0o755});
  }
  fs.writeFileSync(path.join(root, 'bin', 'nativeprofile-status-arm64'), '#!/bin/sh\ncase "$1" in --web-save) echo \'{"ok":true}\';; *) echo "config=valid enabled=1 cpu_enabled=1 ";; esac\nexit "${NP_TEST_STATUS:-0}"\n', {mode: 0o755});
  fs.writeFileSync(path.join(root, 'bin', 'nativeprofile-boot-arm64'), '#!/bin/sh\necho "boot" > "$NP_TEST_MODULE/boot-started"\n', {mode: 0o755});
  return {root, metadata};
}

/** Execute a real module entrypoint and return both status and captured output. */
function run(state, script, args = '', status = 0) {
  return spawnSync(bash, ['-c', `export PATH="$(cd ${quote(path.join(state.root, 'commands'))} && pwd):$PATH"\ntimeout 3 sh ${quote(path.join(state.root, script))} ${args}`], {
    encoding: 'utf8', timeout: 5000,
    env: {...process.env, NP_TEST_MODULE: state.root.replaceAll('\\', '/'), NP_TEST_EVENTS: path.join(state.root, 'events').replaceAll('\\', '/'), NP_TEST_STATUS: String(status)},
  });
}

/** Assert runtime operations leave the installed metadata byte-for-byte unchanged. */
function unchanged(state) {
  assert.equal(fs.readFileSync(path.join(state.root, 'module.prop'), 'utf8'), state.metadata);
}

/** Check real shell behavior while allowing all independent cases to report failures. */
function main() {
  const cases = {
    'enable and disable do not rewrite module.prop': () => {
      const state = fixture('release');
      assert.equal(run(state, 'webui.sh', 'disable').status, 0);
      assert.ok(fs.existsSync(path.join(state.root, 'disable')));
      unchanged(state);
      assert.equal(run(state, 'webui.sh', 'enable').status, 0);
      assert.ok(!fs.existsSync(path.join(state.root, 'disable')));
      unchanged(state);
    },
    'save preserves metadata and the native exit status': () => {
      const state = fixture('release');
      assert.equal(run(state, 'webui.sh', 'save').status, 0);
      unchanged(state);
      assert.equal(run(state, 'webui.sh', 'save', 7).status, 7);
      unchanged(state);
    },
    'Action only reads module.prop': () => {
      const state = fixture('release');
      assert.equal(run(state, 'action.sh').status, 0);
      unchanged(state);
    },
    'release service exits without starting a logger': () => {
      const state = fixture('release');
      assert.equal(run(state, 'service.sh').status, 0);
      assert.ok(!fs.existsSync(path.join(state.root, 'events')));
      assert.ok(!fs.existsSync(path.join(state.root, 'logs')) && !fs.existsSync(path.join(state.root, 'state/logs')));
      unchanged(state);
    },
    'boot validation and debug logging survive removed module.prop': () => {
      for (const variant of ['release', 'debug']) {
        const state = fixture(variant);
        fs.unlinkSync(path.join(state.root, 'module.prop'));
        assert.equal(run(state, 'service.sh').status, 0);
        assert.ok(fs.existsSync(path.join(state.root, 'boot-started')));
        assert.equal(fs.existsSync(path.join(state.root, 'events')), variant === 'debug');
      }
    },
    'debug service requests bounded module-only persistent logging': () => {
      const state = fixture('debug');
      assert.equal(run(state, 'service.sh').status, 0);
      assert.ok(fs.existsSync(path.join(state.root, 'events')), 'debug logger was not started');
      const args = fs.readFileSync(path.join(state.root, 'events'), 'utf8').trim().split('\n');
      assert.equal(args[args.indexOf('-r') + 1], '512');
      assert.equal(args[args.indexOf('-n') + 1], '3');
      assert.match(args[args.indexOf('-f') + 1], /\/state\/logs\/nativeprofile\.log$/);
      assert.ok(args.includes('-s') && args.includes('NATIVEPROFILE:V'));
      unchanged(state);
    },
    'disabled and removed debug modules do not start logging': () => {
      for (const flag of ['disable', 'remove']) {
        const state = fixture('debug');
        fs.writeFileSync(path.join(state.root, flag), '');
        assert.equal(run(state, 'service.sh').status, 0);
        assert.ok(!fs.existsSync(path.join(state.root, 'events')));
        assert.ok(!fs.existsSync(path.join(state.root, 'boot-started')));
        unchanged(state);
      }
    },
  };
  let failures = 0;
  for (const [name, check] of Object.entries(cases)) {
    try { check(); console.log(`PASS: ${name}`); }
    catch (error) { failures++; console.error(`FAIL: ${name}\n${error.message}`); }
  }
  console.log(`module script failures=${failures}`);
  process.exitCode = failures ? 1 : 0;
}

main();
