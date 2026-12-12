const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {TextEncoder} = require('node:util');

/** Apply the real WebUI validator to persisted target options and reject malformed external JSON. */
function main() {
  const source=fs.readFileSync(path.join(__dirname,'module/webroot/app.js'),'utf8');
  const start=source.indexOf('function validate(config)');
  const end=source.indexOf('/** Save the full independent document',start);
  const context=vm.createContext({TextEncoder});
  vm.runInContext(source.slice(start,end),context);
  const config={schema:1,enabled:true,profiles:{p:{device:{MODEL:'Fixture'}}},
    targets:[{package:'com.example.target',profile:'p'}]};
  context.config=config;
  vm.runInContext('validate(config)',context);
  for (const choice of [true,false]) {
    config.targets[0].hide_gpu_info=choice;
    vm.runInContext('validate(config)',context);
    assert.equal(config.targets[0].hide_gpu_info,choice);
  }
  for (const choice of [null,1,'true',[],{}]) {
    config.targets[0].hide_gpu_info=choice;
    assert.throws(()=>vm.runInContext('validate(config)',context),/布尔值/);
  }
  console.log('PASS WebUI per-target GPU metadata policy validation');
}

main();
