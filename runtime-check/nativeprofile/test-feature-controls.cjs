const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

/** Verify configured CPU targets respect the model gate and preserve independent profile data. */
function main() {
  const source=fs.readFileSync(path.join(__dirname,'module/webroot/app.js'),'utf8');
  const controls=Object.fromEntries(['cpuEnabled','cpuConditionHint','cpuSetting'].map(key => [key,{
    checked:false,disabled:false,textContent:'',events:{},addEventListener(event,handler) { this.events[event]=handler; }
  }]));
  const context=vm.createContext({document:{getElementById:key => controls[key]},changed() {}});
  vm.runInContext(source.slice(0,source.indexOf('const iconPaths')),context);
  const start=source.indexOf('function cpuEnvironmentBlockReason(');
  vm.runInContext(source.slice(start,source.indexOf('/** Synchronize the module',start)),context);
  vm.runInContext('state.config={enabled:true,cpu_enabled:false,profiles:{p:{cpu:"fixture",custom:{value:"preserved"}}},'+
    'targets:[{package:"com.example.target",profile:"p"}]};'+
    'state.status={config_valid:true,cache_ready:true,cpu_files_valid:true,cpu_backend:{available:false}};renderCpuControls();',context);
  assert.equal(controls.cpuEnabled.disabled,false,'CPU can be enabled after a boot that deliberately skipped its KO');
  assert.match(controls.cpuConditionHint.textContent,/重启/);
  assert.equal(vm.runInContext('state.config.profiles.p.custom.value',context),'preserved');
  vm.runInContext('state.config.enabled=false;renderCpuControls()',context);
  assert.equal(controls.cpuEnabled.disabled,true,'CPU waits for the draft model switch');
  vm.runInContext('state.config.enabled=true;state.status.config_valid=false;renderCpuControls()',context);
  assert.equal(controls.cpuEnabled.disabled,true,'invalid configuration still blocks CPU activation');
  console.log('PASS feature controls: configured CPU targets, model gate, reboot hint and independent profile data');
}

main();
