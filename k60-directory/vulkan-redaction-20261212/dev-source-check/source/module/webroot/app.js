"use strict";
const MODULE = "/data/adb/modules/native_profile";
const state = { config:null, revision:"", dirty:false, busy:false, rawDirty:false, cpuChoices:[], userChoices:[{id:0,name:"主用户"}], appChoices:[], appIcons:Object.create(null), appLabels:Object.create(null), appsLoading:false, appsRequest:0, targetIconsRequest:0, appsError:"", selectedInstalled:"", selectedProfile:"", panel:"home", status:null };
const $ = id => document.getElementById(id);
const deviceFields = [
  ["MODEL","型号"],["BRAND","品牌"],["MANUFACTURER","制造商"],["DEVICE","设备代号"],
  ["MARKETNAME","市场名称"],
  ["PRODUCT","产品名称"],["BOARD","主板"],["HARDWARE","硬件"],["PLATFORM","SoC 平台（留空跟随型号／硬件）"],["SOC_MANUFACTURER","SoC 制造商"],
  ["SOC_MODEL","SoC 型号"],
  ["FINGERPRINT","Fingerprint（${ANDROID_VERSION} 跟随系统版本）"],["DISPLAY","显示版本"],["BOOTLOADER","Bootloader"],
  ["ANDROID_VERSION","Android 版本（同步 SDK，留空保持系统值）"],
  ["SECURITY_PATCH","安全补丁日期"],["CODENAME","系统代号"]
];
const propertyKeys = Object.freeze({
  MODEL:"ro.product.model", BRAND:"ro.product.brand", MANUFACTURER:"ro.product.manufacturer",
  DEVICE:"ro.product.device", MARKETNAME:"ro.product.marketname", PRODUCT:"ro.product.name",
  BOARD:"ro.product.board", HARDWARE:"ro.hardware", PLATFORM:"ro.board.platform",
  SOC_MANUFACTURER:"ro.soc.manufacturer", SOC_MODEL:"ro.soc.model", FINGERPRINT:"ro.build.fingerprint",
  DISPLAY:"ro.build.display.id", BOOTLOADER:"ro.bootloader", ANDROID_VERSION:"ro.build.version.release",
  SECURITY_PATCH:"ro.build.version.security_patch", CODENAME:"ro.build.version.codename"
});
let callbackSequence = 0;

/** Decide whether a scheme permits CPU data without changing its saved CPU identifier or app-level setting. */
function profileCpuConfigured(profile) {
  return profile?.cpu_enabled!==false && typeof profile?.cpu==="string" && profile.cpu.length>0;
}

/** Display canonical Android properties while retaining legacy device alias reads. */
function profileValue(profile,key) {
  const property=propertyKeys[key];
  if (property && profile.properties && Object.hasOwn(profile.properties,property)) return profile.properties[property];
  return profile.device?.[key] ?? "";
}

/** Write canonical fields, remove old aliases, and align public SDK aliases when editing the Android release. */
function setProfileValue(profile,key,value) {
  if (!propertyKeys[key]) return; // Retired fields cannot create new runtime properties.
  const values=(profile.properties ||= {});
  const name=propertyKeys[key];
  if (value) values[name]=value; else delete values[name];
  if (profile.device) {
    delete profile.device[key];
    if (!Object.keys(profile.device).length) delete profile.device;
  }
  if (key==="ANDROID_VERSION") {
    const versions={"8":26,"8.1":27,"8.1.0":27,"9":28,"10":29,"11":30,"12":31,"12.1":32,"12.1.0":32,"13":33,"14":34,"15":35,"16":36};
    const sdk=versions[value] || versions[value.replace(/\.0(?:\.0)?$/,"")];
    for (const field of ["sdk","sdk_full","release_or_codename","release_or_preview_display"])
      delete profile.properties["ro.build.version." + field];
    if (sdk) Object.assign(profile.properties,{
      "ro.build.version.sdk":String(sdk), "ro.build.version.sdk_full":sdk + ".0",
      "ro.build.version.release_or_codename":profileValue(profile,"CODENAME") && profileValue(profile,"CODENAME")!=="REL" ? profileValue(profile,"CODENAME") : value,
      "ro.build.version.release_or_preview_display":value
    });
  }
}

const iconPaths = Object.freeze({
  home:'<path d="m3 10 9-7 9 7M5 9v12h14V9M9 21v-7h6v7"/>',
  phone:'<rect x="6" y="2" width="12" height="20" rx="2"/><path d="M11 18h2"/>',
  packages:'<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  settings:'<path d="M4 7h9m4 0h3M4 17h3m4 0h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>',
  activity:'<path d="M3 12h4l3-8 4 16 3-8h4"/>',
  refresh:'<path d="M20 7v5h-5M4 17v-5h5M6.1 7a7 7 0 0 1 11.5-2L20 8M4 16l2.4 3A7 7 0 0 0 17.9 17"/>',
  plus:'<path d="M12 5v14M5 12h14"/>',
  close:'<path d="m6 6 12 12M18 6 6 18"/>',
  copy:'<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3"/>',
  trash:'<path d="M3 6h18M9 6V4h6v2M5 6l1 14h12l1-14M10 10v6M14 10v6"/>',
  search:'<circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5"/>',
  save:'<path d="M5 3h12l4 4v12a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2Z"/><path d="M7 3v6h9V3M7 21v-8h10v8"/>',
  cpu:'<rect x="6" y="6" width="12" height="12" rx="2"/><rect x="9" y="9" width="6" height="6" rx="1"/><path d="M9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3"/>',
  users:'<circle cx="9" cy="7" r="3"/><path d="M3 21v-3a6 6 0 0 1 12 0v3M16 4a3 3 0 0 1 0 6M18 14a5 5 0 0 1 3 4v3"/>',
  code:'<path d="M8 3H6v7l-3 2 3 2v7h2M16 3h2v7l3 2-3 2v7h-2"/>',
  check:'<path d="m5 12 4 4L19 6"/>',
  tag:'<path d="M3 3h7l11 11-7 7L3 10V3Z"/><circle cx="7.5" cy="7.5" r=".75"/>',
  info:'<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7h.01"/>',
  warning:'<path d="m12 3 10 18H2L12 3ZM12 9v5M12 17h.01"/>',
  fingerprint:'<path d="M5 10a7 7 0 0 1 14 0M3 10a9 9 0 0 1 18 0M7 12v2a8 8 0 0 1-2 6M17 12v3a10 10 0 0 1-2 7M10 20a12 12 0 0 0 1-6v-3a1 1 0 0 1 2 0v5a16 16 0 0 1-1 6"/>'
});

/** Create a decorative SVG from the fixed local catalog; configuration text never becomes markup. */
function icon(name) {
  const svg=document.createElementNS("http://www.w3.org/2000/svg","svg");
  for (const [key,value] of Object.entries({class:"icon",viewBox:"0 0 24 24",width:"18",height:"18",fill:"none",stroke:"currentColor","stroke-width":"1.75","stroke-linecap":"round","stroke-linejoin":"round","aria-hidden":"true",focusable:"false"})) svg.setAttribute(key,value);
  svg.innerHTML=iconPaths[name] || iconPaths.info;
  return svg;
}

/** Attach local icons to static labels once; dynamic controls use the same catalog. */
function decorateIcons() {
  for (const element of document.querySelectorAll("[data-icon]")) element.prepend(icon(element.dataset.icon));
}

/** Display persistent save, validation, and environment feedback without replacing user input. */
function notify(message, error=false) {
  const text=document.createElement("span"); text.textContent=message;
  $("notice").replaceChildren(icon(error ? "warning" : "info"),text);
  $("notice").classList.toggle("error",error);
}

/** Execute the module manager's standard KernelSU callback API for this module. */
function rootExec(command,timeoutMs=15000) {
  if (!window.ksu || typeof window.ksu.exec !== "function") return Promise.reject(new Error("请从 KernelSU / ReSukiSU 的模块页面打开 NativeProfile WebUI。"));
  return new Promise((resolve,reject) => {
    const callback = "nativeprofile_exec_" + Date.now() + "_" + (++callbackSequence);
    const timer = setTimeout(() => { delete window[callback]; reject(new Error("命令执行超时，请检查管理器的 root 权限后重试。")); },timeoutMs);
    window[callback] = (code,stdout,stderr) => {
      clearTimeout(timer); delete window[callback];
      resolve({code:Number(code),stdout:String(stdout || ""),stderr:String(stderr || "")});
    };
    try { window.ksu.exec(command,JSON.stringify({}),callback); }
    catch (error) { clearTimeout(timer); delete window[callback]; reject(error); }
  });
}

/** Decode the helper's single structured result and surface failed commands or invalid JSON. */
async function request(command,timeoutMs=15000) {
  const result = await rootExec(command,timeoutMs);
  let data;
  try { data=JSON.parse(result.stdout.trim()); }
  catch { throw new Error(result.code ? "模块命令执行失败，请通过 Action 检查安装状态。" : "模块返回数据格式错误，请重试。"); }
  if (!data.ok) { const error=new Error(data.message || "模块操作失败，请重试。"); error.code=data.code; throw error; }
  if (result.code !== 0) throw new Error("模块命令未完成，请通过 Action 检查状态。");
  return data;
}

/** Encode UTF-8 JSON as a literal Base64 payload; configuration text never enters shell syntax. */
function encodePayload(value) {
  const bytes = new TextEncoder().encode(JSON.stringify(value));
  let binary="";
  for (const byte of bytes) binary+=String.fromCharCode(byte);
  return btoa(binary);
}

/** Keep save availability and the bottom status aligned with pending edits and commands. */
function updateSaveState() {
  $("save").disabled=state.busy || !state.dirty || !state.config;
  $("refresh").disabled=state.busy;
  $("saveState").textContent=state.busy ? "正在处理…" : state.dirty ? "有未保存修改" : "配置已保存";
  $("settings").inert=state.busy;
  $("savebar").hidden=!state.config || (state.panel==="home" && !state.dirty);
}

/** Mark form changes as pending; preserve unapplied advanced JSON rather than silently replacing it. */
function changed() {
  state.dirty=true;
  if (!state.rawDirty) $("configJson").value=JSON.stringify(state.config,null,2);
  updateSaveState();
}

/** Inspect CPU capability independently of the saved model switch and module disable marker. */
function cpuEnvironmentBlockReason(status) {
  if (status?.pending_remove === true) return "模块待移除";
  if (status?.cache_ready === false) return "本地加密配置尚未就绪";
  if (status?.config_valid === false) return "配置无效";
  if (status?.cpu_files_valid === false) return "CPU 数据缺失或不完整";
  const ready=status?.config_valid === true && status?.cpu_files_valid === true;
  return ready || status?.cpu_condition_met === true ? "" : "CPU 环境状态未就绪";
}

/** Allow CPU edits using the draft model switch and verified capability before either switch is saved. */
function cpuConditionAvailable() {
  return !!state.config?.enabled && state.config.model_enabled!==false && !cpuEnvironmentBlockReason(state.status);
}

/** Hide unconfigured CPU controls and require the draft model switch before enabling CPU. */
function renderCpuControls() {
  const enabled=!!state.config;
  const supported=!!state.config?.targets?.some(target => target.enabled!==false && profileCpuConfigured(state.config.profiles[target.profile]));
  const reason=cpuEnvironmentBlockReason(state.status);
  $("cpuSetting").hidden=!supported;
  if (!supported || !state.config?.enabled || state.config.model_enabled===false) $("cpuEnabled").checked=false;
  $("cpuEnabled").disabled=!supported || !cpuConditionAvailable();
  $("cpuConditionHint").textContent=!enabled || !supported ? "" : !state.config.enabled || state.config.model_enabled===false ? "请先开启机型" : reason
    ? "CPU 接管已锁定：" + reason + "；机型属性仍可独立运行"
    : state.status?.cpu_backend?.available === false ? "CPU 后端未就绪；开启并保存后需重启加载"
    : "";
}

/** Synchronize the module disable marker with the saved NativeProfile global switch. */
async function syncModuleState(enabled) {
  await request("sh " + MODULE + "/webui.sh " + (enabled ? "enable" : "disable"));
  const health=await request("sh " + MODULE + "/webui.sh health");
  return health.status;
}

/** Build labeled select options without inserting config values as HTML. */
function fillProfileOptions(select,value) {
  select.replaceChildren();
  for (const [key,profile] of Object.entries(state.config.profiles)) {
    const option=document.createElement("option");
    option.value=key; const title=profile.label || profileValue(profile,"MODEL") || key; option.textContent=title===key ? key : title + " · " + key;
    select.append(option);
  }
  select.value=value;
  if (!select.value && select.options.length) select.selectedIndex=0;
}

/** Read Android users through a fixed command; unavailable enumeration retains existing choices. */
async function loadUserChoices() {
  try {
    const result=await rootExec("sh " + MODULE + "/webui.sh users");
    if (result.code!==0) throw new Error("users");
    const users=new Map();
    for (const line of result.stdout.split(/\r?\n/)) {
      const match=line.match(/UserInfo\{(\d+):(.*):[0-9a-f]+\}/i);
      if (!match || Number(match[1])>21474) continue;
      const id=Number(match[1]); users.set(id,{id,name:match[2]});
    }
    if (!users.size) throw new Error("users");
    state.userChoices=[...users.values()].sort((a,b) => a.id-b.id);
    return "";
  } catch {
    return "用户列表读取失败，已保留现有选择。可刷新状态重试。";
  }
}

/** Offer detected users and preserve an existing undetected scope without changing its value. */
function fillUserOptions(select,value="all") {
  select.replaceChildren();
  const choices=[{value:"all",label:"全部用户"},...state.userChoices.map(user => ({value:String(user.id),label:user.id===0 ? "主用户 · 0" : (user.name || "用户") + " · " + user.id}))];
  if (value!=="all" && !state.userChoices.some(user => user.id===Number(value))) choices.push({value:String(value),label:"用户 " + value + "（未检测到）"});
  for (const choice of choices) {
    const option=document.createElement("option"); option.value=choice.value; option.textContent=choice.label; select.append(option);
  }
  select.value=String(value);
}

/** Show the selected package and keep staged additions separate from saved configuration. */
function updateAppSelection() {
  const packageName=$("newPackage").value.trim();
  const app=state.appChoices.find(item => item.package===packageName);
  $("appSelection").textContent=packageName ? "已选：" + (app ? app.label + " · " : "") + packageName : "请选择应用，或展开手动填写包名。";
  $("addTarget").disabled=!packageName || (state.appsLoading && !!state.selectedInstalled);
}

/** Build a stable cache key for one package and its Android user scope. */
function appScopeKey(scope,packageName) {
  return String(scope || "all") + "|" + packageName;
}

/** Accept only native data URLs before assigning an application icon to an image element. */
function appIconSource(app) {
  return typeof app?.icon === "string" && /^data:image\/(?:png|webp);base64,/i.test(app.icon) ? app.icon : "";
}

/** Render an application icon with a fixed placeholder when the package has no readable drawable. */
function appIcon(app,className,alt="") {
  const slot=document.createElement("span"); slot.className=className + "-slot"; slot.setAttribute("aria-hidden","true");
  const image=document.createElement("img"); image.className=className; image.alt=alt; image.loading="lazy"; image.decoding="async";
  const source=appIconSource(app);
  if (source) { image.src=source; image.addEventListener("error",() => { image.hidden=true; slot.classList.add("missing"); }); }
  else { image.hidden=true; slot.classList.add("missing"); }
  slot.append(image); return slot;
}

/** Resolve the best cached icon for a package while allowing a scope-wide catalog to serve user-specific rows. */
function targetApp(target) {
  const scope=String(target.user ?? "all");
  const packageName=target.package;
  const choice=state.appChoices.find(item => item.package===packageName);
  const exact=state.appIcons[appScopeKey(scope,packageName)];
  const all=scope!=="all" ? state.appIcons[appScopeKey("all",packageName)] : "";
  const exactLabel=state.appLabels[appScopeKey(scope,packageName)];
  const allLabel=scope!=="all" ? state.appLabels[appScopeKey("all",packageName)] : "";
  return {label:exactLabel || allLabel || choice?.label || packageName,icon:exact ?? all ?? appIconSource(choice)};
}

/** Render searchable installed apps with native radio controls and exact-scope duplicate indicators. */
function renderInstalledApps() {
  const list=$("installedApps"); list.replaceChildren();
  $("reloadApps").disabled=state.appsLoading;
  if (state.appsLoading || state.appsError) {
    $("appLoadState").textContent=state.appsLoading ? "正在读取已安装应用…" : state.appsError;
    list.hidden=true; updateAppSelection(); return;
  }
  list.hidden=false;
  const query=$("appSearch").value.trim().toLocaleLowerCase();
  const showSystem=$("showSystemApps").checked;
  const apps=state.appChoices.filter(app => (showSystem || !app.system) && (!query || (app.label + " " + app.package).toLocaleLowerCase().includes(query)));
  $("appLoadState").textContent="显示 " + apps.length + " 个" + (showSystem ? "已安装应用" : "用户应用") + (query ? " · 已筛选" : "");
  for (const app of apps) {
    const row=document.createElement("label"); row.className="app-option";
    const radio=document.createElement("input"); radio.type="radio"; radio.name="installedApp"; radio.value=app.package;
    radio.checked=$("newPackage").value.trim()===app.package;
    const duplicate=state.config.targets.some(target => target.package===app.package && String(target.user ?? "all")===$("newUser").value);
    radio.disabled=duplicate; row.classList.toggle("configured",duplicate);
    radio.addEventListener("change",() => { if (!radio.checked) return; $("newPackage").value=app.package; state.selectedInstalled=app.package; updateAppSelection(); });
    const text=document.createElement("span");
    const name=document.createElement("strong"); name.textContent=app.label;
    const packageName=document.createElement("small"); packageName.textContent=app.package;
    text.append(name,packageName); row.append(radio,appIcon(app,"app-icon",app.label),text);
    if (duplicate) { const mark=document.createElement("span"); mark.className="app-mark"; mark.textContent="已添加"; row.append(mark); }
    list.append(row);
  }
  if (!apps.length) { const empty=document.createElement("p"); empty.className="empty"; empty.textContent=query ? "没有匹配的应用，可换个名称或包名搜索。" : showSystem ? "此用户范围没有已安装应用。" : "没有用户应用，可开启“显示系统应用”。"; list.append(empty); }
  updateAppSelection();
}

/** Query one Android user or the union of all actual users; stale responses cannot replace a newer scope. */
async function loadInstalledApps() {
  const scope=$("newUser").value || "all";
  if (scope!=="all" && (!/^\d{1,5}$/.test(scope) || Number(scope)>21474)) return;
  const sequence=++state.appsRequest;
  state.appsLoading=true; state.appsError=""; state.appChoices=[]; renderInstalledApps();
  try {
    const data=await request("sh " + MODULE + "/webui.sh apps " + scope,30000);
    if (sequence!==state.appsRequest) return;
    if (data.scope!==scope || !Array.isArray(data.apps) || data.apps.some(app => !app || typeof app.package!=="string" || typeof app.label!=="string" || typeof app.system!=="boolean" || typeof app.icon!=="string")) throw new Error("应用列表格式错误，请重新读取。");
    state.appChoices=data.apps;
    for (const app of data.apps) { const key=appScopeKey(scope,app.package); state.appIcons[key]=appIconSource(app); state.appLabels[key]=app.label; }
    if (state.selectedInstalled && !data.apps.some(app => app.package===state.selectedInstalled)) { $("newPackage").value=""; state.selectedInstalled=""; }
  } catch (error) {
    if (sequence!==state.appsRequest) return;
    state.appsError=error.message;
  } finally {
    if (sequence===state.appsRequest) { state.appsLoading=false; renderInstalledApps(); }
  }
}

/** Load icons only for saved targets so the initial page does not serialize every installed package. */
async function loadTargetIcons() {
  if (!state.config) return;
  const sequence=++state.targetIconsRequest;
  const pending=new Map();
  for (const target of state.config.targets) {
    const scope=String(target.user ?? "all");
    if (!/^(?:all|\d{1,5})$/.test(scope) || (scope!=="all" && Number(scope)>21474) || !/^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$/.test(target.package) || target.package.length>255) continue;
    const exactKey=appScopeKey(scope,target.package);
    const allKey=appScopeKey("all",target.package);
    if (Object.hasOwn(state.appIcons,exactKey) || (scope!=="all" && Object.hasOwn(state.appIcons,allKey))) continue;
    pending.set(exactKey,{scope,packageName:target.package});
  }
  if (!pending.size) return;
  const results=await Promise.all([...pending.entries()].map(async ([key,item]) => {
    try {
      const data=await request("sh " + MODULE + "/webui.sh app " + item.scope + " " + item.packageName,30000);
      if (data.scope!==item.scope || (data.app!==null && (!data.app || data.app.package!==item.packageName || typeof data.app.icon!=="string" || typeof data.app.label!=="string"))) throw new Error("icon");
      return [key,data.app ? appIconSource(data.app) : "",data.app?.label || item.packageName];
    } catch { return [key,"",item.packageName]; }
  }));
  if (sequence!==state.targetIconsRequest) return;
  for (const [key,source,label] of results) { state.appIcons[key]=source; state.appLabels[key]=label; }
  renderTargets();
}

/** Open the installed-app picker without raising the keyboard until the user starts searching. */
async function openAddPanel() {
  $("addPanel").hidden=false;
  fillProfileOptions($("newProfile"),state.selectedProfile);
  fillUserOptions($("newUser"),$("newUser").value || "all");
  $("addPanel").scrollIntoView({block:"start",behavior:"auto"});
  await loadInstalledApps();
}

/** Add a labeled control with an optional decorative icon; retain the text as its accessible name. */
function field(labelText,input,iconName="") {
  const label=document.createElement("label");
  const text=document.createElement("span"); text.className="field-label"; text.textContent=labelText;
  if (iconName) text.prepend(icon(iconName));
  label.append(text,input); return label;
}

/** Render package rules and honor each scheme's CPU permission as well as draft model/capability gates. */
function renderTargets() {
  const query=$("search").value.trim().toLowerCase();
  const list=$("targetList"); list.replaceChildren();
  $("targetCount").textContent=state.config.targets.length;
  for (const [index,target] of state.config.targets.entries()) {
    if (!target.package.toLowerCase().includes(query)) continue;
    const row=document.createElement("article"); row.className="target-row"; row.classList.toggle("off",target.enabled===false);
    const heading=document.createElement("div"); heading.className="target-heading";
    const enabled=document.createElement("input"); enabled.type="checkbox"; enabled.checked=target.enabled!==false;
    enabled.setAttribute("aria-label","启用 " + target.package);
    enabled.addEventListener("change",() => { target.enabled=enabled.checked; row.classList.toggle("off",!enabled.checked); changed(); });
    const app=targetApp(target);
    const name=document.createElement("div"); name.className="package-info";
    const label=document.createElement("h3"); label.className="app-label"; label.textContent=app.label;
    const packageName=document.createElement("small"); packageName.className="package"; packageName.textContent=target.package;
    name.append(label,packageName);
    const remove=document.createElement("button"); remove.type="button"; remove.className="delete"; remove.append(icon("trash"),document.createTextNode("删除"));
    remove.setAttribute("aria-label","删除 " + target.package);
    remove.addEventListener("click",() => { state.config.targets.splice(index,1); renderTargets(); changed(); notify("已从列表移除 " + target.package + "，保存后生效。"); });
    heading.append(enabled,appIcon(app,"target-icon",app.label),name,remove);
    const options=document.createElement("div"); options.className="target-options";
    const profile=document.createElement("select"); fillProfileOptions(profile,target.profile);
    profile.addEventListener("change",() => { target.profile=profile.value; renderTargets(); changed(); });
    const user=document.createElement("select"); fillUserOptions(user,target.user ?? "all");
    user.setAttribute("aria-label",target.package + " 的用户范围");
    user.addEventListener("change",() => {
      target.user=user.value==="all" ? "all" : Number(user.value);
      changed();
    });
    const schemeCpu=profileCpuConfigured(state.config.profiles[target.profile]);
    const cpu=document.createElement("input"); cpu.type="checkbox"; cpu.checked=schemeCpu && target.cpu!==false;
    cpu.disabled=!schemeCpu || !cpuConditionAvailable();
    if (cpu.disabled) cpu.title=!schemeCpu ? "当前方案禁用 CPU 或未配置 CPU 数据" : state.config?.enabled === false ? "机型隐藏已关闭，CPU 接管不可用" : cpuEnvironmentBlockReason(state.status);
    cpu.addEventListener("change",() => { target.cpu=cpu.checked; changed(); });
    const cpuLabel=document.createElement("label"); cpuLabel.className="cpu-check"; cpuLabel.append(cpu,icon("cpu"),document.createTextNode("接管 CPU"));
    const hideGpu=document.createElement("input"); hideGpu.type="checkbox"; hideGpu.checked=target.hide_gpu_info===true;
    hideGpu.addEventListener("change",() => { target.hide_gpu_info=hideGpu.checked; changed(); });
    const hideGpuLabel=document.createElement("label"); hideGpuLabel.className="cpu-check";
    hideGpuLabel.title="屏蔽这个应用的 OpenGL 身份字段及 Vulkan 名称、厂商、设备、驱动和 UUID 信息；保存后重启应用生效。";
    hideGpuLabel.append(hideGpu,document.createTextNode("屏蔽 GPU 信息"));
    options.append(field("机型",profile,"phone"),field("用户范围",user,"users"),cpuLabel,hideGpuLabel); row.append(heading,options); list.append(row);
  }
  if (!list.children.length) { const empty=document.createElement("p"); empty.className="empty"; empty.textContent=query ? "没有匹配的包名" : "暂无包名，添加后选择机型。"; list.append(empty); }
}

/** Edit canonical property names without replacing unexposed profile data or legacy reads. */
function renderProfileFields() {
  const area=$("profileFields"); area.replaceChildren();
  const profile=state.config.profiles[state.selectedProfile];
  $("deleteProfile").disabled=!profile; $("copyProfile").disabled=!profile;
  if (!profile) { area.textContent="暂无机型。可在完整配置 JSON 中添加机型。"; return; }
  const name=document.createElement("input"); name.type="text"; name.value=profile.label || ""; name.maxLength=80;
  name.addEventListener("input",() => { profile.label=name.value; changed(); });
  area.append(field("显示名称",name,"tag"));
  const cpu=document.createElement("select");
  for (const key of ["",...state.cpuChoices]) { const option=document.createElement("option"); option.value=key; option.textContent=key || "未配置"; cpu.append(option); }
  if (profile.cpu && !state.cpuChoices.includes(profile.cpu)) { const missing=document.createElement("option"); missing.value=profile.cpu; missing.textContent=profile.cpu + "（数据不可用）"; cpu.append(missing); }
  cpu.value=profile.cpu || "";
  cpu.addEventListener("change",() => { profile.cpu=cpu.value; changed(); });
  area.append(field("CPU 数据",cpu,"cpu"));
  for (const [key,label] of deviceFields) {
    const input=document.createElement("input"); input.type="text"; input.value=profileValue(profile,key); input.autocomplete="off"; input.spellcheck=false;
    input.addEventListener("input",() => { setProfileValue(profile,key,input.value); changed(); });
    const item=field(label,input,key==="FINGERPRINT" ? "fingerprint" : ""); if (key==="FINGERPRINT") item.className="wide"; area.append(item);
  }
}

/** Refresh profile choices after copied, deleted, or imported profiles. */
function renderProfiles() {
  const keys=Object.keys(state.config.profiles);
  if (!keys.includes(state.selectedProfile)) state.selectedProfile=keys[0] || "";
  fillProfileOptions($("profilePicker"),state.selectedProfile); fillProfileOptions($("newProfile"),state.selectedProfile);
  renderProfileFields();
}

/** Display supported backend separately from configured targets and historical initialization results. */
function renderStatus(status) {
  state.status=status;
  const model=status.model_check || {};
  const modelState=model.state === "disabled" ? "已关闭" : model.state === "pass" ? "通过" : model.state === "warning" ? "发现问题" : "待验证";
  $("backendState").textContent="机型伪装：" + modelState;
  $("coverage").textContent="已保存配置：" + status.packages + " 个启用包名 · " + status.profiles + " 个机型";
  renderCpuControls();
  if (state.config) renderTargets();
  const propertyRecords=(status.recent || []).filter(line => !/cpu_(setup|verified)|cpu_backend/i.test(line));
  $("records").textContent=propertyRecords.length ? propertyRecords.join("\n") : "暂无机型初始化记录。重启一个已配置应用后刷新。";
  renderHome(status);
  if (!status.module_enabled) notify("模块已在管理器中停用。启用并重启手机后再验证目标应用。",true);
}

/** Show app startup verification separately from the original system vendor identity. */
function renderModelCheck(model) {
  const stateText=model?.state === "disabled" ? "已关闭" : model?.state === "pass" ? "通过" : model?.state === "warning" ? "发现问题" : "待验证";
  const summary=$("modelCheckSummary"); summary.textContent=stateText + " · " + (model?.message || "暂未完成检测");
  summary.classList.toggle("warning",model?.state === "warning");
  summary.classList.toggle("pass",model?.state === "pass");
  const detail=[];
  if (model?.profile) detail.push("配置机型：" + model.profile);
  if (Number(model?.verified_apps || 0)) detail.push("已通过启动验证的应用进程：" + model.verified_apps);
  if (model?.fingerprint_mismatches?.length) detail.push("Fingerprint 分量不一致：" + model.fingerprint_mismatches.map(item => item.field).join("、"));
  $("modelCheckDetail").textContent=detail.join(" · ") || "打开已配置应用后刷新，才能确认目标应用 namespace 的实际读取结果。";
  const list=$("modelCheckResidual"); list.replaceChildren();
  for (const item of model?.residual_vendor_properties || []) {
    const row=document.createElement("li"); row.textContent=item.key + ": " + item.value; list.append(row);
  }
  list.hidden=!list.children.length;
  const source=model?.source_identity || {};
  const sourceName=[source["ro.product.manufacturer"],source["ro.product.model"]].filter(Boolean).join(" · ");
  $("modelCheckSourceNote").textContent=sourceName ? "系统原始机型：" + sourceName + "。伪装只作用于配置应用；系统厂商属性保留。" : "系统厂商属性与目标应用内的读取结果分别验证。";
  const sourceList=$("modelCheckSourceProperties"); sourceList.replaceChildren();
  for (const item of model?.source_vendor_properties || []) {
    const row=document.createElement("li"); row.textContent=item.key + ": " + item.value; sourceList.append(row);
  }
  $("modelCheckSourceDetails").hidden=!sourceList.children.length;
}

/** Describe current environment checks and live process startup evidence without continuous-verification claims. */
function renderHome(status) {
  $("homePanel").hidden=state.panel!=="home";
  const environment=status.environment || {};
  const runtime=status.runtime || {apps:[]};
  const model=status.model_check || {};
  const modelState=model.state === "disabled" ? "已关闭" : model.state === "pass" ? "通过" : model.state === "warning" ? "发现问题" : "待验证";
  const modelMessage=model.message || "打开已配置应用后刷新，才能确认机型读取结果。";
  const modelWarning=model.state === "warning";
  const auth=status.authorization || {};
  const authMessage=auth.authorized ? "本地配置有效" : "配置校验未通过：" + (auth.code || "待读取");
  const title=status.pending_remove ? "模块待移除" : !status.module_enabled ? "模块已停用" : !auth.authorized ? "配置待就绪" : model.state === "pass" ? "机型伪装检测通过" : modelWarning ? "机型伪装检测发现问题" : status.model_enabled === false || !status.enabled ? "机型伪装已关闭" : "机型伪装待验证";
  $("healthSummary").replaceChildren(icon(modelWarning ? "warning" : "fingerprint"),document.createTextNode(title));
  $("healthSummary").classList.toggle("error",modelWarning);
  $("healthDetail").textContent=!status.module_enabled || status.pending_remove ? "在管理器调整模块状态后重启手机。" : modelMessage;
  const rows=[["配置状态",auth.authorized ? "通过" : "未通过",authMessage],["机型伪装",modelState,modelMessage]];
  const list=$("healthChecks"); list.replaceChildren();
  for (const [name,value,detail] of rows) {
    const row=document.createElement("div"); row.className="health-row";
    const label=document.createElement("dt"); label.textContent=name;
    const description=document.createElement("dd"); const strong=document.createElement("strong"); strong.textContent=value; description.append(strong);
    if (detail) { const small=document.createElement("small"); small.textContent=detail; description.append(small); }
    row.append(label,description); list.append(row);
  }
  $("environmentInfo").textContent=(environment.model || "未知设备") + " · Android " + (environment.android || "未知") + " · " + (environment.architecture || "未知架构");
  $("checkedAt").textContent="最后检查：" + new Date().toLocaleTimeString();
  renderModelCheck(status.model_check || {});
  const apps=runtime.apps || [];
  $("liveSummary").textContent="当前检测到 " + apps.length + " 个已配置应用进程";
  const live=$("liveApps"); live.replaceChildren();
  for (const app of apps) {
    const row=document.createElement("div"); row.className="live-app";
    const title=document.createElement("strong"); title.textContent=app.process;
    const meta=document.createElement("small"); meta.textContent="PID " + app.pid + " · 用户 " + app.user;
    const result=document.createElement("p");
    if (!app.startup) result.textContent="未找到此进程的启动验证记录";
    else result.textContent=app.startup.property_verified ? "机型：启动验证通过" : "机型：启动验证未通过";
    row.append(title,meta,result); live.append(row);
  }
  if (!apps.length) { const empty=document.createElement("p"); empty.className="helper"; empty.textContent="暂无已配置应用进程。打开目标应用后刷新；这不代表模块异常。"; live.append(empty); }
}

/** Load the signed daemon snapshot; pending bootstrap retries only local IPC, never page-side HTTPS. */
async function load(initial=false) {
  state.busy=true; updateSaveState();
  try {
    const data=await request("sh " + MODULE + "/webui.sh read");
    state.cpuChoices=data.cpu_choices;
    const userWarning=await loadUserChoices();
    if (initial) {
      state.config=data.config; state.revision=data.revision; state.dirty=false; state.rawDirty=false;
      $("enabled").checked=state.config.enabled && state.config.model_enabled!==false;
      $("cpuEnabled").checked=state.config.enabled && state.config.cpu_enabled!==false;
      $("configJson").value=JSON.stringify(state.config,null,2);
      $("settings").hidden=state.panel==="home";
      renderProfiles(); renderTargets(); void loadTargetIcons(); notify("已读取本地加密配置。保存后重启目标应用；内核组件的加载变化需重启手机。");
    } else {
      renderTargets(); void loadTargetIcons(); fillUserOptions($("newUser"),$("newUser").value || "all");
      if (!$("addPanel").hidden) await loadInstalledApps();
      notify(data.revision!==state.revision ? "本地加密配置已有其他修改。当前表单已保留，保存时会检查冲突。" : "运行状态已刷新，当前表单修改已保留。");
    }
    if (data.config.enabled === false && data.status?.module_enabled === true) {
      try {
        data.status=await syncModuleState(false);
        notify("NativeProfile 总开关已关闭，模块已停用。",true);
      } catch (error) {
        notify("NativeProfile 总开关已关闭，但模块停用同步失败，请重试。",true);
      }
    }
    if (userWarning) notify(userWarning,true);
    renderStatus(data.status);
  } catch (error) {
    notify(error.message,true);
    if (!state.config && ["cache_unavailable"].includes(error.code)) {
      clearTimeout(state.cacheRetry);
      state.cacheRetry=setTimeout(() => { if (!document.hidden && !state.busy) void load(true); },2000);
    }
    try { const data=await request("sh " + MODULE + "/webui.sh health"); renderStatus(data.status); }
    catch { $("healthSummary").replaceChildren(icon("warning"),document.createTextNode("未能读取机型伪装检测")); $("healthDetail").textContent="请检查管理器的 root 权限后刷新。"; $("backendState").textContent="机型伪装：未能读取"; $("coverage").textContent="包名配置：未能读取"; }
  }
  finally { state.busy=false; updateSaveState(); }
}

/** Check easy-to-correct form errors before the backend performs the authoritative validation. */
/** Restrict CPU snapshots to bounded topology/frequency leaves inside the CPU data view. */
function cpuSysfsPath(path) {
  if (path.length>128) return false;
  if (["possible","present","online","offline","kernel_max"].includes(path)) return true;
  const frequency="(?:affected_cpus|related_cpus|cpuinfo_cur_freq|cpuinfo_min_freq|cpuinfo_max_freq|scaling_cur_freq|scaling_min_freq|scaling_max_freq|scaling_governor|scaling_driver|scaling_available_frequencies|scaling_available_governors)";
  const match=path.match(new RegExp("^cpufreq/policy(0|[1-9][0-9]{0,2})/"+frequency+"$")) || path.match(new RegExp("^cpu(0|[1-9][0-9]{0,2})/(?:online|cpu_capacity|topology/(?:core_id|physical_package_id|cluster_id|thread_siblings_list|core_siblings_list)|cpufreq/"+frequency+")$"));
  return !!match && Number(match[1])<=255;
}

/** Validate the full catalog and per-target metadata policies before invoking the save helper. */
function validate(config) {
  if (!config || config.schema!==1 || typeof config.enabled!=="boolean" || !config.profiles || typeof config.profiles!=="object" || Array.isArray(config.profiles) || !Array.isArray(config.targets)) throw new Error("配置需要 schema=1、enabled、profiles 对象和 targets 数组。");
  if (config.cpu_enabled!==undefined && typeof config.cpu_enabled!=="boolean") throw new Error("cpu_enabled 必须为布尔值。");
  if (config.model_enabled!==undefined && typeof config.model_enabled!=="boolean") throw new Error("model_enabled 必须为布尔值。");
  if (config.gpu_enabled!==undefined && typeof config.gpu_enabled!=="boolean") throw new Error("gpu_enabled 必须为布尔值。");
  for (const [key,profile] of Object.entries(config.profiles)) {
    if (!/^[A-Za-z0-9_]{1,64}$/.test(key) || !profile || typeof profile!=="object" || Array.isArray(profile)) throw new Error("机型 ID 或机型对象格式错误：" + key);
    for (const feature of ["cpu_enabled","gpu_enabled"])
      if (profile[feature]!==undefined && typeof profile[feature]!=="boolean") throw new Error("方案 " + key + " 的 " + feature + " 必须为布尔值。");
    if (profile.device!==undefined && (!profile.device || typeof profile.device!=="object" || Array.isArray(profile.device))) throw new Error("device 必须为对象：" + key);
    if (profile.properties!==undefined) {
      if (!profile.properties || typeof profile.properties!=="object" || Array.isArray(profile.properties) || Object.keys(profile.properties).length>512) throw new Error("properties 必须为最多 512 项的对象：" + key);
      for (const [name,value] of Object.entries(profile.properties)) {
        if (name.length>1024 || !/^[A-Za-z0-9_@:\-]+(?:\.[A-Za-z0-9_@:\-]+)*$/.test(name) || typeof value!=="string" || new TextEncoder().encode(value).length>=92 || /[\x00\r\n]/.test(value)) throw new Error("属性名或属性值无效：" + name);
      }
    }
    if (profile.long_properties!==undefined) {
      const extended=profile.long_properties;
      if (!extended || typeof extended!=="object" || Array.isArray(extended) || Object.keys(extended).length>64 || Object.keys(extended).length+Object.keys(profile.properties||{}).length>512) throw new Error("long_properties 必须为最多 64 项的对象，属性总数不超过 512：" + key);
      for (const [name,value] of Object.entries(extended)) {
        if (name.length>1024 || !/^ro\.[A-Za-z0-9_@:\-]+(?:\.[A-Za-z0-9_@:\-]+)*$/.test(name) || Object.hasOwn(profile.properties||{},name) || typeof value!=="string" || new TextEncoder().encode(value).length>4096 || /[\x00\r\n]/.test(value) || value.includes("${")) throw new Error("长只读属性无效：" + name);
        if (name.endsWith(".fingerprint") && value && !/^[^/:\s]+\/[^/:\s]+\/[^/:\s]+:[^/:\s]+\/[^/:\s]+\/[^/:\s]+:[^/:\s]+\/[^/:\s]+$/.test(value)) throw new Error("Fingerprint 格式无效：" + name);
      }
    }
    if (profile.cpu_sysfs!==undefined) {
      const nodes=profile.cpu_sysfs;
      if (!nodes || typeof nodes!=="object" || Array.isArray(nodes) || Object.keys(nodes).length<1 || Object.keys(nodes).length>512 || typeof profile.cpu!=="string" || !profile.cpu) throw new Error("CPU 节点配置无效：" + key);
      let bytes=0;
      for (const [path,value] of Object.entries(nodes)) {
        if (!cpuSysfsPath(path)) throw new Error("CPU 节点路径无效：" + path);
        if (value===null || value===false) continue;
        if (typeof value!=="string" || new TextEncoder().encode(value).length>8192 || value.includes("\0")) throw new Error("CPU 节点数据无效：" + path);
        bytes+=new TextEncoder().encode(value).length;
        if (bytes>32768) throw new Error("CPU 节点数据超过 32 KB：" + key);
      }
    }
    if (profile.gpu!==undefined) {
      if (!profile.gpu || typeof profile.gpu!=="object" || Array.isArray(profile.gpu)) throw new Error("gpu 必须为对象：" + key);
      for (const [field,value] of Object.entries(profile.gpu)) {
        if (!["model","vendor"].includes(field) || typeof value!=="string" || new TextEncoder().encode(value).length>=92 || /[\x00\r\n]/.test(value)) throw new Error("GPU 配置无效：" + key);
      }
    }
  }
  const packagePattern=/^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$/;
  const scopes=new Set();
  for (const target of config.targets) {
    if (!target || typeof target!=="object" || typeof target.package!=="string") throw new Error("包名规则必须为包含 package 的对象。");
    if (!packagePattern.test(target.package) || target.package.length>255) throw new Error("包名格式错误：" + (target.package || "空包名"));
    if (!Object.hasOwn(config.profiles,target.profile)) throw new Error("包名引用了不存在的机型：" + target.package);
    if (target.hide_gpu_info!==undefined && typeof target.hide_gpu_info!=="boolean") throw new Error("屏蔽 GPU 信息必须为布尔值：" + target.package);
    if (target.user!==undefined && target.user!=="all" && (!Number.isInteger(target.user) || target.user<0 || target.user>21474)) throw new Error("用户范围错误：" + target.package);
    const scope=target.package + "|" + (target.user ?? "all");
    if (scopes.has(scope)) throw new Error("同一包名和用户范围存在重复规则：" + target.package);
    scopes.add(scope);
  }
  if (new TextEncoder().encode(JSON.stringify(config,null,2)).length>60000) throw new Error("配置过大，请将配置控制在 60 KB 以内。");
}

/** Save the full independent document atomically; stale-save errors keep all form edits. */
async function save() {
  if (state.rawDirty) { notify("完整配置 JSON 尚未应用，请先“应用到表单”或“从表单更新 JSON”。",true); return; }
  try { validate(state.config); } catch (error) { notify(error.message,true); return; }
  state.busy=true; updateSaveState();
  try {
    const payload=encodePayload({revision:state.revision,config:state.config});
    const data=await request("printf '%s' '" + payload + "' | sh " + MODULE + "/webui.sh save",50000);
    state.revision=data.revision; state.config=data.config; state.dirty=false;
    try {
      state.status=await syncModuleState(state.config.enabled);
    } catch (error) {
      state.dirty=true;
      renderProfiles(); renderTargets(); void loadTargetIcons(); $("configJson").value=JSON.stringify(state.config,null,2);
      renderStatus({...state.status,enabled:state.config.enabled});
      notify("配置已保存，但 NativeProfile 模块状态同步失败，请重试。",true);
      return;
    }
    renderProfiles(); renderTargets(); void loadTargetIcons(); $("configJson").value=JSON.stringify(state.config,null,2); notify(data.message);
    const active=state.config.targets.filter(target => target.enabled!==false);
    const cpuCount=state.config.enabled && state.config.cpu_enabled!==false ? active.filter(target => target.cpu!==false && profileCpuConfigured(state.config.profiles[target.profile])).length : 0;
    renderStatus({...state.status,packages:new Set(active.map(target => target.package)).size,profiles:Object.keys(state.config.profiles).length,cpu_configured_targets:cpuCount,cpu_targets:state.status?.cpu_condition_met ? cpuCount : 0});
  } catch (error) { notify(error.message,true); }
  finally { state.busy=false; updateSaveState(); }
}

/** Navigate home and settings while keeping the health page available for broken configuration. */
function selectPanel(name) {
  if (!state.config && ["packages","profiles"].includes(name)) { notify("配置未能加载，请先在主页检查环境和配置状态。",true); return; }
  state.panel=name;
  $("settings").hidden=name==="home" || !state.config;
  for (const key of ["home","packages","profiles","status"]) {
    $(key + "Panel").hidden=key!==name; $(key + "Tab").classList.toggle("active",key===name);
    if (key===name) $(key + "Tab").setAttribute("aria-current","page"); else $(key + "Tab").removeAttribute("aria-current");
  }
  if (name==="profiles") renderProfiles();
  updateSaveState();
}

/** Keep the active field visible when an Android WebView resizes for its soft keyboard. */
function revealFocusedField() {
  const active=document.activeElement;
  if (active?.matches("input:not([type=checkbox]),textarea")) active.scrollIntoView({block:"center",behavior:"auto"});
}

window.visualViewport?.addEventListener("resize",revealFocusedField);

$("settings").addEventListener("submit",event => event.preventDefault());
/** Save draft feature choices independently; only both off disables the NA runtime. */
function updateFeatureChoices() {
  state.config.model_enabled=$("enabled").checked;
  state.config.cpu_enabled=state.config.model_enabled && $("cpuEnabled").checked;
  state.config.enabled=state.config.model_enabled;
  renderCpuControls(); renderTargets(); changed();
}
$("enabled").addEventListener("change",updateFeatureChoices);
$("cpuEnabled").addEventListener("change",updateFeatureChoices);
$("refresh").addEventListener("click",() => load(!state.config));
$("save").addEventListener("click",save);
$("search").addEventListener("input",renderTargets);
for (const key of ["home","packages","profiles","status"]) $(key + "Tab").addEventListener("click",() => selectPanel(key));
$("openAdd").addEventListener("click",openAddPanel);
$("cancelAdd").addEventListener("click",() => { $("addPanel").hidden=true; });
$("appSearch").addEventListener("input",renderInstalledApps);
$("showSystemApps").addEventListener("change",renderInstalledApps);
$("reloadApps").addEventListener("click",loadInstalledApps);
$("newUser").addEventListener("change",loadInstalledApps);
$("newPackage").addEventListener("input",() => { state.selectedInstalled=""; renderInstalledApps(); });
$("addTarget").addEventListener("click",() => {
  const target={package:$("newPackage").value.trim(),profile:$("newProfile").value,user:$("newUser").value==="all" ? "all" : Number($("newUser").value),enabled:true,cpu:true};
  try { validate({...state.config,targets:[...state.config.targets,target]}); }
  catch (error) { notify(error.message,true); return; }
  state.config.targets.push(target); $("newPackage").value=""; state.selectedInstalled=""; $("search").value=""; $("addPanel").hidden=true;
  renderTargets(); void loadTargetIcons(); changed(); notify("已添加 " + target.package + "，保存后生效。");
});
$("profilePicker").addEventListener("change",() => { state.selectedProfile=$("profilePicker").value; renderProfileFields(); });
$("copyProfile").addEventListener("click",() => { $("copyPanel").hidden=false; $("newProfileId").focus(); revealFocusedField(); });
$("cancelCopy").addEventListener("click",() => { $("copyPanel").hidden=true; });
$("confirmCopy").addEventListener("click",() => {
  const key=$("newProfileId").value.trim();
  if (!/^[A-Za-z0-9_]{1,64}$/.test(key)) { notify("机型 ID 只能包含字母、数字和下划线，最多 64 个字符。",true); return; }
  if (Object.hasOwn(state.config.profiles,key)) { notify("这个机型 ID 已存在，请更换。",true); return; }
  state.config.profiles={...state.config.profiles,[key]:JSON.parse(JSON.stringify(state.config.profiles[state.selectedProfile]))}; state.selectedProfile=key;
  $("newProfileId").value=""; $("copyPanel").hidden=true; renderProfiles(); renderTargets(); changed();
});
$("deleteProfile").addEventListener("click",() => {
  if (state.config.targets.some(target => target.profile===state.selectedProfile)) { notify("此机型仍被包名使用，请先调整或删除对应包名规则。",true); return; }
  delete state.config.profiles[state.selectedProfile]; renderProfiles(); renderTargets(); changed();
});
$("configJson").addEventListener("input",() => { state.rawDirty=true; state.dirty=true; updateSaveState(); });
$("syncJson").addEventListener("click",() => { $("configJson").value=JSON.stringify(state.config,null,2); state.rawDirty=false; notify("JSON 已从表单更新。"); });
/** Apply validated JSON to the draft and refresh dependent CPU controls before saving. */
$("applyJson").addEventListener("click",() => {
  try { const config=JSON.parse($("configJson").value); validate(config); state.config=config; state.rawDirty=false;
    $("enabled").checked=config.enabled && config.model_enabled!==false; $("cpuEnabled").checked=config.enabled && config.cpu_enabled!==false; renderProfiles(); renderCpuControls(); renderTargets(); void loadTargetIcons(); changed(); notify("JSON 已应用到表单，点击保存后生效。");
  } catch (error) { notify("JSON 未应用：" + error.message,true); }
});
window.addEventListener("beforeunload",event => { if (state.dirty) { event.preventDefault(); event.returnValue=""; } });
decorateIcons();
load(true);
