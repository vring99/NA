const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

/** Supply form controls that retain their actual production event handlers for deterministic editing tests. */
function element() {
  return {children:[], events:{}, value:'', append(...items) { this.children.push(...items); },
    replaceChildren(...items) { this.children=items; }, addEventListener(name,handler) { this.events[name]=handler; }};
}

/** Check the three per-CPU identification files on a device-following profile without changing its identity. */
function checkRegisterConfig(context,profile) {
  const nodes={
    'cpu0/regs/identification/midr_el1':'0x0000000000000000\n',
    'cpu7/regs/identification/revidr_el1':false,
    'cpu255/regs/identification/smidr_el1':null
  };
  context.registers={schema:1,enabled:true,sys_enabled:true,profiles:{local:{...profile,cpu_sysfs:nodes}},targets:[]};
  for (const value of [null,false,'0x0000000000000000\n']) {
    nodes['cpu255/regs/identification/smidr_el1']=value;
    const before=JSON.stringify(context.registers);
    vm.runInContext('validate(registers)',context);
    assert.equal(JSON.stringify(context.registers),before);
  }
  for (const path of ['cpu256/regs/identification/smidr_el1','cpu01/regs/identification/smidr_el1',
    'cpu0/regs/identification/smidr_EL1','cpu0/regs/identification/smidr_el10','cpu0/regs/identification/other',
    'cpufreq/policy0/regs/identification/smidr_el1','cpu0/regs/../identification/smidr_el1']) {
    context.registers.profiles.local.cpu_sysfs={[path]:null};
    assert.throws(() => vm.runInContext('validate(registers)',context),/节点路径/);
  }
  context.registers.profiles.local.cpu_sysfs=nodes;
  context.registers.sys_enabled='true';
  assert.throws(() => vm.runInContext('validate(registers)',context),/sys_enabled/);
}

/** Render local and editable profiles, checking identity preservation, CPU data and legacy field precedence. */
function main() {
  const source=fs.readFileSync(path.join(__dirname,'module/webroot/app.js'),'utf8');
  const controls=Object.fromEntries(['profileFields','deleteProfile','copyProfile'].map(key => [key,element()]));
  const context=vm.createContext({TextEncoder, document:{getElementById:id => controls[id],createElement:element},
    changed() {}, field:(label,input) => ({label,input})});
  vm.runInContext(source.slice(0,source.indexOf('const iconPaths')),context);
  const renderStart=source.indexOf('function renderProfileFields()');
  vm.runInContext(source.slice(renderStart,source.indexOf('/** Refresh profile choices',renderStart)),context);
  const validateStart=source.indexOf('function cpuSysfsPath(');
  vm.runInContext(source.slice(validateStart,source.indexOf('/** Save the full independent',validateStart)),context);
  const payload=JSON.parse(fs.readFileSync(path.join(__dirname,'../../res/nativeprofile/config.json'),'utf8'));
  const catalog=payload.config;
  context.catalog=structuredClone(catalog);
  context.catalog.property_removal_groups=payload.property_removal_groups;
  context.cpuChoices=Object.keys(payload.cpu);
  checkRegisterConfig(context,catalog.profiles.local_kirin_9030s);
  const localBefore=JSON.stringify(context.catalog);
  vm.runInContext('state.config=catalog;state.cpuChoices=cpuChoices;state.selectedProfile="local_kirin_9030s";renderProfileFields();validate(state.config);',context);
  assert.equal(JSON.stringify(context.catalog),localBefore,'Rendering the local profile cannot add device fields');
  assert.deepEqual(controls.profileFields.children.map(item => item.label),['显示名称','CPU 数据','机型信息']);
  const [,cpu,identity]=controls.profileFields.children.map(item => item.input);
  assert.equal(identity.readOnly,true);
  assert.equal(identity.value,'跟随本机');
  assert.equal(cpu.value,'kirin_9030s');
  assert.ok(cpu.children.some(item => item.value===cpu.value && item.textContent===cpu.value));
  for (const value of ['', 'kirin_9030s']) {
    cpu.value=value;
    cpu.events.change();
    assert.equal(context.catalog.profiles.local_kirin_9030s.cpu,value);
    assert.equal(context.catalog.profiles.local_kirin_9030s.follow_device,true);
    // A saved SYS snapshot requires its CPU key; toggling CPU never removes this reference.
    if (!value && context.catalog.profiles.local_kirin_9030s.cpu_sysfs)
      assert.throws(() => vm.runInContext('validate(state.config)',context),/CPU 节点配置无效/);
    else
      vm.runInContext('validate(state.config)',context);
  }
  assert.equal(JSON.stringify(context.catalog),localBefore);
  for (const field of ['device','properties','long_properties','java_build','huawei_framework',
    'remove_properties','remove_property_keywords','remove_property_groups','cpu_sysfs_absent_paths']) {
    context.bad={schema:1,enabled:true,targets:[],profiles:{p:{follow_device:true,[field]:{}}}};
    assert.throws(() => vm.runInContext('validate(bad)',context),/跟随本机/);
  }
  for (const value of [null,1,'true',{}]) {
    context.bad={schema:1,enabled:true,targets:[],profiles:{p:{follow_device:value}}};
    assert.throws(() => vm.runInContext('validate(bad)',context),/follow_device/);
  }
  const labelStart=source.indexOf('function modelStateLabel(');
  vm.runInContext(source.slice(labelStart,source.indexOf('function renderStatus(',labelStart)),context);
  assert.equal(vm.runInContext('modelStateLabel("follow_device")',context),'跟随本机');
  context.sized={schema:1,enabled:true,profiles:{},targets:[],padding:'中'};
  context.sized.padding+='x'.repeat(98304-Buffer.byteLength(JSON.stringify(context.sized)));
  vm.runInContext('validate(sized)',context);
  context.sized.padding+='x';
  assert.throws(() => vm.runInContext('validate(sized)',context),/96 KiB/);
  const editableKey=Object.keys(catalog.profiles).find(key => key!=='oppo_pad4_pro_coloros' && catalog.profiles[key].properties?.['ro.product.brand']);
  assert.ok(editableKey,'Editable fixture must use a configured property profile');
  // Exercise the editable market field independently of the evolving server catalog.
  catalog.profiles[editableKey].properties['ro.product.marketname']='Fixture market name';
  context.catalog=structuredClone(catalog);
  context.editableKey=editableKey;
  const before=JSON.stringify(context.catalog);
  const commonBefore=JSON.stringify(context.catalog.profiles[editableKey].device);
  vm.runInContext('state.config=catalog;state.selectedProfile=editableKey;renderProfileFields();validate(state.config);',context);
  assert.equal(JSON.stringify(context.catalog),before,'Rendering must not recreate device or mutate the configuration');
  const market=controls.profileFields.children.find(item => item.label==='市场名称');
  assert.equal(market.input.value,catalog.profiles[editableKey].properties['ro.product.marketname']);
  market.input.value='Edited market name'; market.input.events.input();
  assert.equal(context.catalog.profiles[editableKey].properties['ro.product.marketname'],'Edited market name');
  assert.equal(JSON.stringify(context.catalog.profiles[editableKey].device),commonBefore,'Editing an independent property preserves common device fields');
  const oppoBefore=JSON.stringify(context.catalog.profiles.oppo_pad4_pro_coloros);
  vm.runInContext('state.selectedProfile="oppo_pad4_pro_coloros";renderProfileFields();',context);
  assert.equal(JSON.stringify(context.catalog.profiles.oppo_pad4_pro_coloros),oppoBefore);
  assert.deepEqual(JSON.parse(JSON.stringify(context.catalog.profiles.oppo_pad4_pro_coloros)),catalog.profiles.oppo_pad4_pro_coloros);
  context.legacy={device:{MODEL:'Legacy',BRAND:'HUAWEI'},cpu:'kirin_9030s',
    properties:{'ro.product.model':'Explicit','ro.product.brand':'','ro.vendor.custom':'unchanged'}};
  assert.equal(vm.runInContext('profileValue(legacy,"MODEL")',context),'Explicit');
  assert.equal(vm.runInContext('profileValue(legacy,"BRAND")',context),'');
  vm.runInContext('setProfileValue(legacy,"MODEL","Updated");',context);
  assert.equal(context.legacy.device.MODEL,undefined);
  assert.equal(context.legacy.device.BRAND,'HUAWEI');
  assert.equal(context.legacy.properties['ro.product.model'],'Updated');
  assert.equal(context.legacy.properties['ro.vendor.custom'],'unchanged');
  assert.equal(context.legacy.cpu,'kirin_9030s');
  vm.runInContext('setProfileValue(legacy,"ANDROID_VERSION","16");',context);
  assert.equal(context.legacy.properties['ro.build.version.sdk'],'36');
  assert.equal(context.legacy.properties['ro.build.version.sdk_full'],'36.0');
  vm.runInContext('setProfileValue(legacy,"ANDROID_VERSION","");',context);
  assert.equal(context.legacy.properties['ro.build.version.sdk'],undefined);
  assert.equal(context.legacy.properties['ro.build.version.release'],undefined);
  vm.runInContext('validate({schema:1,enabled:true,profiles:{test:legacy},targets:[]});',context);
  for (const value of [7,'x'.repeat(92),'中'.repeat(31),'bad\nvalue',null]) {
    context.bad={schema:1,enabled:true,profiles:{test:{properties:{'ro.any.key':value}}},targets:[]};
    assert.throws(() => vm.runInContext('validate(bad)',context));
  }
  for (const name of ['bad/key','bad..key','.bad','bad.']) {
    context.bad={schema:1,enabled:true,profiles:{test:{properties:{[name]:'value'}}},targets:[]};
    assert.throws(() => vm.runInContext('validate(bad)',context));
  }
  for (const feature of ['cpu_enabled']) {
    for (const enabled of [false,true]) {
      context.schemeConfig={schema:1,enabled:true,profiles:{test:{...context.legacy,[feature]:enabled}},targets:[]};
      vm.runInContext('validate(schemeConfig)',context);
    }
    for (const enabled of [0,'false',null,{}]) {
      context.schemeConfig={schema:1,enabled:true,profiles:{test:{...context.legacy,[feature]:enabled}},targets:[]};
      assert.throws(() => vm.runInContext('validate(schemeConfig)',context));
    }
  }
  assert.equal(vm.runInContext('profileCpuConfigured({cpu:"kirin_9030s",cpu_enabled:false})',context),false);
  assert.equal(vm.runInContext('profileCpuConfigured({cpu:"kirin_9030s",cpu_enabled:true})',context),true);
  assert.equal(vm.runInContext('profileCpuConfigured({cpu:""})',context),false);
  const extensionProfile={cpu:'test_cpu',properties:{'ro.product.model':'Test'},long_properties:{'ro.test.long':'x'.repeat(309)},cpu_sysfs:{'cpu0/cpu_capacity':'250\n','cpu0/topology/cluster_id':null,'cpu0/online':false}};
  context.extended={schema:1,enabled:true,profiles:{p:extensionProfile},targets:[]};
  vm.runInContext('validate(extended)',context);
  for (const [field,value] of [['long_properties',{'persist.long':'x'.repeat(100)}],['long_properties',{'ro.product.model':'duplicate'}],['long_properties',{'ro.test.long':'x'.repeat(4097)}],['cpu_sysfs',{'../gpu/gpuclk':'1'}],['cpu_sysfs',{'cpu0/online':true}],['cpu_sysfs',{'cpu0/online':'bad\0value'}]]) {
    context.bad={schema:1,enabled:true,profiles:{p:{...extensionProfile,[field]:value}},targets:[]};
    assert.throws(() => vm.runInContext('validate(bad)',context));
  }
  console.log('PASS profile form: local identity, CPU choice, compact UTF-8 bounds, editable fields, SDK and JSON preservation');
}

main();
