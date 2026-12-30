"use strict";
const $=(s,el=document)=>el.querySelector(s),$$=(s,el=document)=>Array.from(el.querySelectorAll(s));
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const ic=(key,n=18,cls="")=>`<svg class="${cls}" width="${n}" height="${n}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${glyphs[key]||glyphs.circle}</svg>`;
const label=(a,id='')=>`data-go="${a}" data-id="${esc(id)}"`;
const btn=(name,icon,a,id='',cls='',disabled=false)=>`<button type="button" ${label(a,id)} class="btn ${cls}" ${disabled?'disabled':''}>${icon?ic(icon,16):''}${esc(name)}</button>`;
const ib=(icon,a,title,id='',cls='',disabled=false)=>`<button type="button" ${label(a,id)} class="ib ${cls}" title="${esc(title)}" aria-label="${esc(title)}" ${disabled?'disabled':''}>${ic(icon,16)}</button>`;
const sw=(on,a,name,id='',disabled=false)=>`<button type="button" class="switch" role="switch" aria-checked="${!!on}" aria-label="${esc(name)}" title="${esc(name)}" ${label(a,id)} ${disabled?'disabled':''}></button>`;
const tag=(text,cls='')=>`<span class="tag ${cls}">${esc(text)}</span>`;
const dot=state=>`<span class="dot ${state===true?'ok':state===false?'warn':''}"></span>`;
const tip=(text,mode='',icon='info')=>`<div class="tip ${mode}">${ic(icon,16)}<span class="grow">${esc(text)}</span></div>`;
const plate=(icon,cls='',n=20)=>`<span class="ico ${cls}">${ic(icon,n)}</span>`;
const opt=(k,n,v,disabled=false)=>`<option value="${esc(k)}" ${k===v?'selected':''} ${disabled?'disabled':''}>${esc(n)}</option>`;
const field=(name,html,hint='')=>`<label class="field"><span>${esc(name)}</span>${html}${hint?`<small>${esc(hint)}</small>`:''}</label>`;
const input=(id,value='',placeholder='',limit=260)=>`<input autocomplete="off" spellcheck="false" id="${id}" value="${esc(value)}" maxlength="${limit}" placeholder="${esc(placeholder)}">`;
const num=(id,value)=>`<input id="${id}" type="number" min="1" max="65535" value="${Number(value)}">`;
const row=(name,help,action)=>`<div class="config-row"><div class="pair grow"><h3>${esc(name)}</h3><p>${esc(help)}</p></div>${action}</div>`;
const uid=()=>crypto.randomUUID().replaceAll('-','');
const clone=()=>structuredClone(data.config);
const active=c=>c.scenes.find(s=>s.id===c.current);
const scene=()=>active(data.config);
const rule=id=>rulesOf().find(r=>r.id===id);
const appFor=path=>data.apps.find(a=>a.path.toLowerCase()===path.toLowerCase());
const dlg=$('#dialog'),view=$('#view'),side=$('#sidebar');
let data,page='home',filter='all',query='',busy=false,serial=0,toastTimer,draft,modalAction,returnFocus;
let confirmed=false,switching='',previewMode=false;
const pending=new Map(),bridge=window.chrome.webview;
bridge.addEventListener('message',ev=>{
  const msg=ev.data;
  if(msg.event==='refresh'){refresh().catch(error);return}
  const entry=pending.get(msg.id);if(!entry)return;
  pending.delete(msg.id); if(msg.error)entry.reject(new Error(msg.error));else entry.resolve(msg.result);
});
function call(action,args={}){
  return new Promise((resolve,reject)=>{
    const id=++serial;pending.set(id,{resolve,reject});bridge.postMessage({id,action,args});
  });
}
function toast(message,bad=false){
  const t=$('#toast'); t.className=bad?'error':''; t.hidden=false;
  t.innerHTML=`<div class="row">${ic(bad?'circle-alert':'circle-check',17)}<span>${esc(message)}</span></div>`;
  clearTimeout(toastTimer);toastTimer=setTimeout(()=>t.hidden=true,bad?6500:3000);
}
function error(e){
  if(dlg.open && $('#modal-error')){$('#modal-error').textContent=e.message;$('#modal-error').hidden=false;}
  else toast(e.message||"操作未完成",true);
}
async function execute(fn){
  if(busy)return;busy=true;
  const save=$('#modal-save'); if(save)save.disabled=true;
  try{await fn()}catch(e){error(e)}finally{busy=false;if(save)save.disabled=false}
}
async function refresh(){
  data=await call('state');
  if(page==='mesh')await loadMesh();
  render();
}
async function run(action,args={},message=''){
  const result=await call(action,args);if(!result)return false;
  data=result;if(dlg.open)dlg.close();
  render();
  if(message)toast(message);
  return true;
}
const save=async(config,msg='')=>{
  const changed=scene().id!==config.current||JSON.stringify(scene().split)!==JSON.stringify(active(config).split);
  const ok=await run('save',{config},msg);
  if(ok&&changed)confirmed=false;
  return ok;
};
function iconApp(a){
  return a?.icon?`<span class="ico app"><img src="${esc(a.icon)}" alt=""></span>`:plate('app-window','purple');
}

const navItems=[['home','power','网络连接'],['mesh','network','设备互联'],['library','layers','节点与订阅'],['privacy','fingerprint','IP 纯净度'],['rules','split','分流规则'],['settings','settings','偏好设置']];
function nav([key,icon,title]){
  return `<button class="nav ${page===key?'active':''}" ${label('page',key)} ${page===key?'aria-current="page"':''}>${ic(icon,19)}${title}</button>`;
}
const brandStyles=[['Ink','墨白'],['Cedar','松影'],['Clay','陶杏'],['Classic','经典蓝']];
function currentBrand(){return brandStyles.some(([id])=>id===data.brand)?data.brand:'Ink'}
function sidebar(){
  const brand=currentBrand();
  document.documentElement.dataset.brand=brand;
  $('link[rel=icon]').href=brand+'.ico';
  side.innerHTML=`<div class="logo"><img src="${brand}.ico" alt=""><strong>Cake<span>Net</span></strong></div>
    <nav aria-label="主要功能">${navItems.slice(0,4).map(nav).join('')}</nav>
    <div class="side-end">${navItems.slice(4).map(nav).join('')}</div>`;
}
function statusText(){
  return switching||(data.status.held?'外联已暂停':data.status.ready?'代理已开启':'代理已关闭');
}
function power(big=false){
  const s=data.status,verb=s.active?'关闭代理':'开启代理';
  return `<button ${label(s.active?'stop':'start')} class="btn run ${big?'large ':''}${s.active?'stop':'primary'}"
    role="switch" aria-checked="${s.active}" aria-label="${verb}" ${switching?'disabled':''}>${ic(switching?'refresh-cw':'power',big?20:16,switching?'spin':'')}${switching||verb}</button>`;
}
function header(title){
  const s=data.status;
  const tools=page==='home'?btn('使用说明','circle-help','guide','','plain mini'):
    `<div class="actions"><span class="status ${s.ready?'live':''}">${dot(s.held?false:s.ready?true:null)}${statusText()}</span>${power()}</div>`;
  return `<header class="topbar"><h1>${esc(title)}</h1>${tools}</header>
    ${s.notice?`<div class="tip warn notice">${ic('circle-alert',17)}<span class="grow">${esc(s.notice)}</span>${ib('x','dismiss','关闭通知')}</div>`:''}
    ${s.held&&page!=='home'?tip(s.issue,'warn notice','shield-alert'):''}`;
}
function neededSetup(){
  if(data.hasNode||data.status.active||data.library.items.length||data.engine.nodes.length)return '';
  return data.library.groups.some(g=>g.subscription)?'update':'add';
}
function firstNode(step){
  if(step==='update')return `<button type="button" class="node-choice" ${label('lib-tab','feeds')}>
      ${ic('layers',18,'soft')}<strong class="grow">已保存订阅，更新后再选用节点</strong><span class="row">查看订阅${ic('chevron-right',16)}</span></button>`;
  return `<div class="first-node">
    <div class="between first-title"><h3>添加你的第一个节点</h3><small>不附带节点或账号</small></div>
    <div class="first-actions">
      ${[['link','订阅地址','HTTPS 链接','group'],['clipboard','分享链接','单个或批量','paste'],['download','从 v2rayN 导入','只读本机数据','db']].map(([icon,title,desc,id])=>
        `<button type="button" ${label('begin',id)}>${plate(icon,'',18)}<span class="pair"><strong>${title}</strong><small>${desc}</small></span>${ic('chevron-right',14,'soft')}</button>`).join('')}
    </div></div>`;
}
async function beginNode(type){
  if(data.status.active||switching)return;
  resetBrowsing();page='library';browsing.tab=type==='group'?'feeds':'nodes';view.scrollTop=0;
  await refresh();
  if(data.status.active)return;
  if(type==='group')groupEditor('');
  else if(type==='paste')openEditor('paste');
  else if(type==='db')await libraryGo('db','');
}
function homePage(){
  const s=data.status,ready=s.ready,held=s.held;
  const setup=neededSetup(),name=data.hasNode?selectedTitle():'尚未选择节点';
  const mode=held?'hold':ready?'connected':'idle';
  const subtitle=switching?(s.active?'正在撤销临时网络保护…':'正在检查路由和加密解析，请稍候…'):
    held?'网络保护仍在运行，请关闭代理后重试。':ready?(selective()?'按需代理已生效，清单以外的连接默认走本地。':'上网使用所选节点，全部代理期间暂停设备互联。'):
    setup?'仅用设备互联，可以跳过节点设置。':data.deviceBlock?'CakeNet 没有接管网络。':data.otherVpn?'网络由 Windows 管理。检测到其他虚拟网卡。':'使用 Windows 默认网络，通常是 Wi-Fi 或网线。';
  let warning=held?s.issue:!s.active?data.deviceBlock:'';
  if(switching)warning='';
  const protect=[
    ['globe-lock','加密 DNS','通过节点加密查询'],
    ['shield','IPv6 防护','拦截本机 IPv6 外联'],
    ['lock-keyhole','断线保护','连接异常时拦截外联']
  ];
  return header('网络连接')+`<div class="home-body ${mode}">
    <section class="connection card">
      <div class="main-power between">
        <div class="row grow"><span class="emblem">${ic(held?'shield-alert':ready?'shield-check':'shield-off',32)}</span>
        <div class="pair"><h2 aria-live="polite">${statusText()}</h2><p>${esc(subtitle)}</p></div></div>
        ${power(true)}
      </div>
      ${setup?firstNode(setup):`<button class="node-choice" ${label('lib-tab','nodes')} title="${esc(name)}">
        ${ic('server',18,'soft')}<span class="soft">所选节点</span><strong class="cut grow">${esc(name)}</strong>
        <span class="row">${s.active?'查看节点':data.hasNode?'切换节点':'选择节点'}${ic('chevron-right',16)}</span>
      </button>`}
    </section>
    ${warning?`<div class="tip warn check-line">${ic('circle-alert',17)}<span class="grow">${esc(warning)}</span>${held?'':btn('重新检查','refresh-cw','refresh','','plain mini')}</div>`:''}
    <div class="section-head"><h2>${held?'正在拦截外联':ready?'已启用的保护':'开启代理后'}</h2>
      <button class="link" ${label('page','rules')}>${selective()?'按需代理 · ':''}分流规则${ic('chevron-right',15)}</button>
    </div>
    <section class="protection card">${protect.map(([icon,title,detail])=>`<div class="protection-item">
      ${ic(icon,21)}<div><h3>${title}</h3><p>${detail}</p></div></div>`).join('')}</section>
    <div class="home-links">
      <button class="card privacy-link" ${label('page','mesh')}>${plate('network','teal',21)}
        <span class="pair grow"><strong>设备互联</strong><small>${s.held?'代理保护中 · 互联已暂停':s.mac?.waiting||[s.ssh,s.orca].some(x=>x?.issue==='reconnecting')?'网络波动 · 等待恢复':s.mac?'Mac 会话已开启':s.ssh?.active?(s.orca?.active?'Orca 和内网 SSH 已开启':'内网 SSH 已开启'):s.orca?.active?'Orca 通道已开启':s.linkConnected?'Mac 已直连 · 访问内网页面':s.linkConnecting?'正在等待 Mac 直连':'Mac 直连 · 共享内网网页'}</small></span>${ic('arrow-right',16,'blue')}
      </button>
      <button class="card privacy-link" ${label('page','privacy')}>${plate('fingerprint','purple',22)}
        <span class="pair grow"><strong>IP 纯净度</strong><small>检查出口、信誉与隐私泄露</small></span>${ic('arrow-right',16,'blue')}
      </button>
    </div>
  </div>`;
}
function privacyPage(){
  const s=data.status;
  const icons={ip:'globe',score:'badge-check',risk:'scan-search',dns:'globe-lock',ipv6:'network',rtc:'fingerprint'};
  const card=t=>`<article class="card test-card">
    <button class="test-entry" ${label('test-site',t.id)} aria-label="在 CakeNet 检测${esc(t.title)} · ${esc(t.name)}" ${s.held?'disabled':''}>
      <span class="row">${plate(icons[t.id],['ip','score','risk'].includes(t.id)?'':'teal',20)}
        <span class="pair grow"><strong>${esc(t.title)}</strong><small>${esc(t.name)}</small></span></span>
      <span class="test-desc">${esc(t.hint)}</span>
      <span class="link">开始检测 ${ic('arrow-right',14)}</span>
    </button>
    ${ib('external-link','test-out','在默认浏览器打开 '+t.name,t.id,'test-external',s.held)}
  </article>`;
  const section=(name,items)=>`<section><h2>${name}</h2><div class="site-grid">${items.map(card).join('')}</div></section>`;
  const hint=s.ready&&selective()?'按需代理下，检测网站可能看到你的本地公网 IP。想检测节点，请先改用「全部代理」。':s.ready?'正在使用所选节点。点卡片在 CakeNet 中检测，右上角可用默认浏览器复查。':
    '当前未开启 CakeNet 代理。检测网站可能看到你的本地公网 IP，建议先开启代理。';
  return header('IP 纯净度')+`<div class="privacy-content">
   ${s.held?'':tip(hint,s.ready&&!selective()?'ok':'warn',s.ready&&!selective()?'shield-check':'circle-alert')}
   ${section('出口与信誉',data.sites.slice(0,3))}
   ${section('泄露检测',data.sites.slice(3))}
   <div class="footnote">${ic('info',15)}<span>点击后才会连接第三方网站，网站可见当前出口 IP。风险评分和泄露结果需要分开看。<br>WebRTC 结果与浏览器有关，建议在常用浏览器复查。</span></div>
  </div>`;
}
function settingsPage(){
  const on=data.config.minimizeOnClose;
  return header('偏好设置')+`<div class="stack">
    <section class="card icon-choice">
      <div class="between"><h2>应用图标</h2><small>随时切换 · 自动保存</small></div>
      <div class="icon-options" role="group" aria-label="应用图标">${brandStyles.map(([id,name])=>`<button type="button" ${label('set-icon',id)}
        class="brand-choice" aria-pressed="${currentBrand()===id}"><img src="${id}.ico" alt=""><span>${name}</span>${currentBrand()===id?ic('check',15):''}</button>`).join('')}</div>
      <small>更新侧栏、窗口和托盘。程序文件保留「墨白」。</small>
    </section>
    <section class="card compact">${row('关闭窗口时保持代理运行','开启代理时，点窗口的 × 会最小化到托盘。选择「退出」会关闭代理。',sw(on,'setting','关闭窗口时保持代理运行','minimizeOnClose',data.status.active))}
    ${row('如何使用 CakeNet','查看开关、网络保护和检测结果的说明。',btn('使用说明','circle-help','guide','','mini'))}</section>
    ${data.status.active?tip('更改偏好设置前请先关闭代理。'):''}
    <section class="card compact">${row('本机数据','节点和订阅地址由当前 Windows 账户加密保存。CakeNet 不保存检测网站的评分。',plate('lock-keyhole','teal'))}
    ${row('CakeNet '+data.version,'Xray '+data.engine.version+' · CakeNet 双向直连 · Windows x64',btn('本机自检','list-checks','support','','mini'))}</section></div>`;
}
async function showSupport(){
  const {report,hint}=await call('support');
  modal('本机自检',`<p>仅检查这台电脑，不发送测试流量。下方是可复制的全部内容，不会自动上传。</p>
    <pre id="support-preview">${esc(report)}</pre>
    ${tip(hint,'','info')}<small>复制时不包含上方的操作提示、IP、节点名、订阅地址和设备名称。</small>`,
    async()=>{await call('copy-support',{report});dlg.close();toast('已复制自检摘要')},'复制摘要');
}
function guide(){
  modal('两步开始使用',`<div class="stack sm"><h3>1　选一个节点</h3><p>CakeNet 不提供节点。用自己的 HTTPS 订阅、分享链接或本机 v2rayN 导入。保存订阅后先点「更新」，再到「节点与订阅」点「选用」。不确定选谁时可先点「一键测延迟」，再从通过的节点中选择。</p>
    <h3>2　开启代理</h3><p>退出 v2rayN 和其他全局代理，再点「开启代理」，同意 Windows 管理员提示。等到显示「代理已开启」再开始使用。点「关闭代理」会交回 Windows，不会断开其他 VPN。</p>
    <h3>哪些应用走代理</h3><p>在「分流规则」选择「按需代理」，只为勾选的应用和网站使用代理。打开「试试规则」可以预览。需要所有公网连接都经过节点时选「全部代理」。关闭代理后两种范围都不生效。</p>
    <h3>两台电脑怎么互联</h3><p>在 Mac 与 Windows 的 CakeNet 上互换配对码，核对指纹后开始直连。只允许双方明确共享的网站。开启按需代理后，需要打开「设备直连」。</p>
    <h3>怎么确认出口</h3><p>在「IP 纯净度」先查出口 IP，再查 DNS、IPv6 和 WebRTC。风险评分是网站的判断，无法证明没有泄露。</p>
    <details><summary>保护范围与限制</summary><p>开启后使用专用网卡，普通 DNS 通过节点向 Cloudflare 加密查询。按需代理允许设备直连时，添加内网网站或 SSH 经确认后可仅向内网 DNS 查询指定域名。若节点使用域名，连接前会先向 Cloudflare 加密查询首个节点的地址。</p>
    <p>按需代理会用 example.net 预热解析连接，并在本次会话中复用有效答案。全部代理关闭内核 DNS 缓存。两种模式都约每分钟通过代理实时查询 example.com，检查解析和节点是否正常。</p>
    <p>阻止本机 IPv6 外联，部分局域网和仅支持 IPv6 的服务可能不可用。节点异常时不自动改用本地网络。保护进程被强行结束或系统重启后，临时限制会解除。</p>
    <p>网络保护无法改变节点信誉、应用自身的身份信息或浏览器指纹。切换网络前请先关闭敏感连接。</p></details></div>`,null,'知道了');
}

function rulesPage(){
  const tabs=[['all','全部'],['app','应用'],['domain','域名'],['ip','IP / 网段']];
  const s=data.status;
  const split=selective(),any=rulesOf().length>0;
  const start=header('分流规则')+routingHeader()+(split?splitPanel():'');
  if(split&&!any)return start+`<div class="between custom-heading"><h3>自定义规则</h3>${btn('添加规则','plus','add','','mini',s.active)}</div>
    <div class="card custom-empty">${ic('info',15)}可以单独指定应用、域名或 IP 走代理、走本地或禁止连接。</div>`;
  return start+`${split?'<h3 class="custom-heading">自定义规则</h3>':''}
    <div class="section-head"><div class="seg">${tabs.map(([k,n])=>`<button ${label('filter',k)} class="${filter===k?'selected':''}" aria-pressed="${filter===k}">${n}</button>`).join('')}</div>
    <div class="actions"><label class="search">${ic('search',16)}<input id="query" aria-label="搜索规则" placeholder="搜索规则" value="${esc(query)}"></label>${btn('添加规则','plus','add','','primary',s.active)}</div></div>
    <section id="table-area">${ruleList()}</section>
    <div class="footnote">${ic('info',15)}${split?'阻止优先，之后先看应用，再看域名与 IP。清单未命中的应用默认走本地。':'优先匹配可识别的域名，再匹配网段、应用。原有直连和指定网卡规则统一走所选节点。'}</div>`;
}
const ruleAction=r=>r.exit==='block'?'阻止连接':r.exit==='direct'?'本地直连':'走所选节点';
function ruleList(){
  const list=rulesOf().filter(r=>(filter==='all'||r.kind===filter)&&[r.value,r.label,ruleAction(r)].some(v=>v.toLowerCase().includes(query.toLowerCase().trim())));
  if(!list.length)return `<div class="card empty">${plate('list-filter-plus')}<h3>${query?'没有匹配的规则':'这个分类还没有规则'}</h3><p>${query?'换一个应用名或目标地址试试。':'需要阻止应用或网站时，再添加规则即可。'}</p>${query?btn('清除搜索','x','clear-query'):btn('添加规则','plus','add','','',data.status.active)}</div>`;
  return `<div class="card table">
    <div class="tr head"><span>目标　${list.length}</span><span></span><span>处理方式</span><span class="center">启用</span><span class="right">操作</span></div>
    ${list.map(r=>{
      const app=r.kind==='app',domain=r.kind==='domain',name=app?r.label:r.value;
      const icon=app?iconApp(appFor(r.value)):domain?plate('globe','teal'):plate('network','purple');
      const hint=app?r.value.split('\\').pop():r.label||(domain?(r.value.startsWith('*.')?'子域名':'精确域名'):'IP / 网段');
      return `<div class="tr ${r.enabled?'':'off'}">
      <div class="row target">${icon}<div class="pair" title="${esc(r.value)}"><span class="cut label">${esc(name)}</span><span class="sub cut">${esc(hint)}</span></div></div>
      ${ic('arrow-right',16,'arrow')}${tag(ruleAction(r),r.exit==='block'?'red':r.exit==='direct'?'green':'blue')}
      <div class="center">${sw(r.enabled,'toggle','启用 '+name,r.id,data.status.active)}</div>
      <div class="actions">${ib('pencil','edit','编辑规则',r.id,'',data.status.active)}${ib('trash-2','remove','删除规则',r.id,'red',data.status.active)}</div></div>`;
    }).join('')}</div>`;
}
function render(){
  sidebar();
  view.innerHTML=({home:homePage,mesh:meshPage,library:libraryPage,privacy:privacyPage,rules:rulesPage,settings:settingsPage})[page]();
  if(switching)$$('button,select,input',view).forEach(b=>b.disabled=true);
}
function modal(title,body,action,confirm='保存',style='primary',extra=''){
  modalAction=action;
  if(!dlg.open)returnFocus=document.activeElement;
  $('#toast').hidden=true;
  dlg.innerHTML=`<header><h2 id="modal-title">${esc(title)}</h2>${ib('x','close','关闭')}</header>
   <form id="modal-form" class="dialog-body">${body}
   <div id="modal-error" role="alert" class="form-error" hidden></div>
   <div class="footer">${extra}${action?btn('取消','','close'):''}<button id="modal-save" type="submit" class="btn ${style}">${esc(confirm)}</button></div></form>`;
  dlg.setAttribute('aria-labelledby','modal-title');
  if(!dlg.open)dlg.showModal();
  const el=$('input:not([type=hidden])',dlg)||$('select',dlg)||$('#modal-save');
  el?.focus();
}
function ask(title,body,action,name='确认',red=false){
  modal(title,`<p>${esc(body)}</p>`,action,name,red?'danger':'primary');
}
const presets={
  domain:[['GitHub','github.com','*.github.com','*.githubusercontent.com'],['ChatGPT','chatgpt.com','*.chatgpt.com','*.openai.com'],['公司域名','*.company.example']],
  ip:[['常用内网','10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'],['家庭局域网','192.168.1.0/24'],['IPv6 内网','fc00::/7']]
};
function editRule(id='',kind='app',exit=''){
  const old=id?rule(id):null;
  draft=old?{...old,exit:selective()?old.exit:old.exit==='block'?'block':'v2ray'}:{id:'',kind,value:'',label:'',exit:exit||(selective()?'v2ray':'block'),enabled:true};
  drawRule();
}
function drawRule(){
  const d=draft,app=d.kind==='app',domain=d.kind==='domain';
  const types=[['app','app-window','应用'],['domain','globe','域名'],['ip','network','IP / 网段']];
  const tabs=`<div class="seg wide">${types.map(([k,i,n])=>`<button type="button" ${label('rule-type',k)} class="${d.kind===k?'selected':''}" aria-pressed="${d.kind===k}">${ic(i,16)}${n}</button>`).join('')}</div>`;
  const targets=app?
    `<div class="field"><div class="between"><span>选择应用</span><button type="button" class="link" ${label('pick-file')}>${ic('folder-open',15)}浏览 .exe</button></div>
    <div class="choice-grid limited">${[...data.apps].sort((a,b)=>Number(b.path===d.value)-Number(a.path===d.value)).map(a=>`<button type="button" title="${esc(a.path)}" class="choice ${d.value===a.path?'selected':''}" ${label('app-choice',a.path)}>${iconApp(a)}<span class="cut">${esc(a.name)}</span></button>`).join('')}</div>
    ${d.value?`<small class="cut" title="${esc(d.value)}">${esc(d.value)}</small>`:''}</div>`:
    `${field(domain?'域名':'IP 地址或网段',input('target',d.value,domain?'例如 *.company.com':'例如 10.20.0.0/16',1024),
      domain?'*.company.com 匹配子域名。多个目标可用英文逗号分隔。':'支持 IPv4 和 IPv6。裸 IP 仅匹配这一台主机。')}
    ${d.id?'':`<div class="chips">${presets[d.kind].map(([name],i)=>`<button type="button" ${label('preset',i)}>${esc(name)}</button>`).join('')}</div>`}`;
  const note=app&&selective()?'应用规则优先于网站。若把浏览器设为本地直连，访问代理清单中的网站时也会直连。阻止规则仍优先。':
    app?'按实际联网的程序匹配。部分应用会由其他进程代为联网。':
    domain?'仅在可识别域名时匹配。加密主机名可能无法识别。':'按连接的目标 IP 匹配。IPv6 外联会被统一阻止。';
  modal(d.id?'编辑规则':'添加规则',tabs+targets+
      field('处理方式',`<select id="rule-exit">${selective()?opt('v2ray','走代理',d.exit)+opt('direct','本地直连',d.exit)+opt('block','阻止连接',d.exit):opt('block','阻止连接',d.exit)+opt('v2ray','走所选节点',d.exit)}</select>`)+tip(note),submitRule,d.id?'保存更改':'添加规则');
}
async function submitRule(){
  const d=draft,c=clone(),s=active(c);d.exit=$('#rule-exit').value;
  if(d.kind==='app'&&!d.value)throw Error("请先选择应用。");
  let values=d.kind==='app'?[d.value]:$('#target').value.replaceAll('，',',').split(',').map(v=>v.trim()).filter(Boolean);
  if(!values.length||d.id&&values.length!==1)throw Error('请输入目标，编辑时仅支持单个目标。');
  if(d.kind==='domain'){
    if(values.includes('*.company.example'))throw Error('请将 company.example 替换为真实的公司域名。');
    values=values.map(v=>{
      if(/^https?:\/\//i.test(v)){try{return new URL(v).hostname}catch{throw Error('网址格式无效。')}}
      return v.toLowerCase();
    });
  }
  const entries=values.map(value=>({...d,id:d.id||uid(),value,label:d.kind==='app'?d.label:''}));
  const list=rulesOf(s);
  if(d.id)list[list.findIndex(x=>x.id===d.id)]=entries[0];else list.push(...entries);
  filter=filter===d.kind?filter:'all';query='';
  await save(c,d.id?'规则已更新':`已添加 ${entries.length} 条规则`);
}
function sceneModal(id){
  const existing=data.config.scenes.find(s=>s.id===id);
  const form=field('场景名称',input('scene-name',existing?.name||'','例如 客户项目',30))+
   (!existing?field('初始规则',`<select id="copy-from">${opt('','空白场景','')}${data.config.scenes.map(s=>opt(s.id,'复制「'+s.name+'」','')).join('')}</select>`):'');
  modal(existing?'管理场景':'新建场景',form,async()=>{
    const c=clone(),name=$('#scene-name').value.trim();
    if(!name)throw Error('请输入场景名称。');
    if(existing){
      const s=c.scenes.find(x=>x.id===id);s.name=name;
    }else{
      const from=c.scenes.find(x=>x.id===$('#copy-from').value);
      const s={id:uid(),name,fallback:'v2ray',client:'',rules:duplicateRules(from?.rules||[])};
      if(from?.split)s.split={...from.split,groups:[...from.split.groups],rules:duplicateRules(from.split.rules)};
      c.scenes.push(s);c.current=s.id;page='rules';filter='all';query='';
    }
    await save(c,existing?'场景已更新':'已创建并切换场景');
  },existing?'保存':'创建','primary',existing&&data.config.scenes.length>1?`<div class="grow">${btn('删除场景','trash-2','remove-scene',id,'stop mini')}</div>`:'');
}

async function setPower(on){
  if(dlg.open)dlg.close();
  switching=on?'正在开启':'正在关闭';render();
  try{
    data=await call(on?'start':'stop');
    if(page==='mesh')await loadMesh();
    if(on)confirmed=true;
    if(data.status.held){page='home';view.scrollTop=0}
  }catch(e){
    data=await call('state').catch(()=>data);
    throw e;
  }finally{switching='';render()}
}
function confirmStart(){
  if(!data.hasNode){
    const step=neededSetup();
    if(step){
      const feeds=step==='update';
      ask(feeds?'订阅还没有节点':'准备自己的节点',feeds?'在「订阅与分组」点「更新」，获取节点后再选用。':'添加可信的订阅地址、粘贴节点分享链接，或只读导入本机 v2rayN。仅用设备互联可以跳过。',async()=>{
        dlg.close();await libraryGo('tab',feeds?'feeds':'nodes');
      },feeds?'查看订阅':'去添加');return;
    }
    ask('先选择一个节点','到「节点与订阅」点一次「选用」，再开启代理。',async()=>{
      dlg.close();await libraryGo('tab','nodes');
    },'选择节点');return;
  }
  if(data.deviceBlock){

    modal('暂时无法开启',tip(data.deviceBlock,'warn','circle-alert')+'<p>CakeNet 不会替你关闭其他应用，也不会在保护未就绪时显示已开启。</p>',
      async()=>{dlg.close();await refresh();if(!data.deviceBlock)toast('检查通过，可以开启代理。');else confirmStart()},'重新检查');
    return;
  }
  if(confirmed&&(!data.embeddedActive||selective()&&scene().split.localLink))return setPower(true);
  modal('开启代理',tip(selective()?'按需代理 · '+selectedTitle()+'。只有命中代理规则的应用和网站使用此节点。':'全机将使用「'+selectedTitle()+'」。请在 Windows 弹窗中允许管理员权限。','','shield-check')+
    (selective()?'<p><strong>其他应用和网站默认走本地，可以看到本地公网 IP。</strong> 部分浏览器会隐藏域名，可能无法匹配网站。需要隐藏本地出口时，请使用「全部代理」。</p>':'')+
    `<p>将通过所选节点加密查询 DNS，并拦截本机 IPv6 外联。部分局域网设备和只支持 IPv6 的服务可能无法访问。</p>
    ${selective()&&scene().split.localLink?'<p>设备直连已开启，Mac 可看到你的网络地址。已授权的内网站点和 SSH 将使用本侧网络。</p>':data.embeddedActive?'<p>当前范围只允许代理流量。启动后会断开设备互联，关闭已共享的网站和 SSH。</p>':''}
    <p>节点域名会在连接前交给 Cloudflare 加密解析。连接后约每分钟通过代理检查一次 DNS。出现异常时会拦截外联，点「关闭代理」恢复默认网络。</p>`,
    ()=>setPower(true),'确认开启');
}
async function openSite(id,external){
  const site=data.sites.find(t=>t.id===id);
  if(!site||data.status.held)return;
  const active=data.status.active;
  const launch=async()=>{
    await call('test-site',{id,active,external});
    if(dlg.open)dlg.close();
  };
  if(active&&selective()){
    ask('按需代理，继续检测？',site.name+' 可能看到你的本地公网 IP。若要验证节点出口，请先改用「全部代理」。',launch,external?'用浏览器打开':'继续检测');return;
  }
  if(active)return launch();
  ask('代理已关闭，仍要检测？',site.name+' 将看到当前网络的公网 IP。可以先开启代理再检测，也可以现在打开作为对照。',launch,external?'用浏览器打开':'继续检测');
}
async function go(a,id,b){
  if(a.startsWith('split-'))return splitGo(a.slice(6),id);
  if(a.startsWith('mesh-'))return meshGo(a.slice(5),id,b);
  if(a.startsWith('lib-'))return libraryGo(a.slice(4),id,b);
  switch(a){
    case 'page':
      if(page==='library'&&id!=='library')browsing.hide=true;
      if(page==='mesh'&&id!=='mesh')await leaveMesh();
      page=id;query='';filter='all';
      if(page==='library'&&browsing.manage){browsing.manage=false;browsing.marked.clear()}
      await refresh();view.scrollTop=0;break;
    case 'start':
      if(testing())throw Error('请先完成或取消节点延迟测试。');
      if(data.status.feeds.active)throw Error('请先等待订阅更新完成。');
      await refresh();
      if(!data.status.active)await confirmStart();
      break;
    case 'stop':await setPower(false);break;
    case 'begin':await beginNode(id);break;
    case 'support':await showSupport();break;
    case 'guide':guide();break;
    case 'test-site':case 'test-out':await openSite(id,a==='test-out');break;
    case 'toggle':{
      const c=clone(),r=rulesOf(active(c)).find(r=>r.id===id);
      r.enabled=!r.enabled;await save(c);break;
    }
    case 'add':editRule('',filter==='all'?'app':filter);break;
    case 'edit':editRule(id);break;
    case 'rule-type':
      if(draft.kind===id)break;
      draft={...draft,kind:id,value:'',label:'',exit:$('#rule-exit').value};drawRule();break;
    case 'app-choice':draft.value=id;draft.label=appFor(id).name;draft.exit=$('#rule-exit').value;drawRule();break;
    case 'pick-file':{
      const file=await call('pick');if(!file)break;
      if(!appFor(file.path))data.apps.push(file);
      draft.value=file.path;draft.label=file.name;draft.exit=$('#rule-exit').value;drawRule();break;
    }
    case 'preset':{
      const [, ...values]=presets[draft.kind][Number(id)];
      $('#target').value=values.join(', ');$('#target').focus();
      if(values[0]==='*.company.example')$('#target').setSelectionRange(2,values[0].length);
      break;
    }
    case 'remove':{
      const r=rule(id);
      ask('删除规则？','删除「'+(r.label||r.value)+'」后，新连接将由其余规则和默认出口处理。',async()=>{
        const c=clone(),list=rulesOf(active(c));list.splice(list.findIndex(x=>x.id===id),1);await save(c,'已删除规则');
      },'删除',true);break;
    }
    case 'filter':filter=id;render();break;
    case 'clear-query':query='';render();break;
    case 'scene':{
      if(id===scene().id){page='rules';filter='all';query='';render();break;}
      const c=clone();c.current=id;
      page='rules';filter='all';query='';
      await save(c,'已切换至 '+active(c).name+'，开启代理时生效');view.scrollTop=0;break;
    }
    case 'edit-scene':sceneModal(id);break;
    case 'new-scene':sceneModal('');break;
    case 'remove-scene':
      ask('删除场景？','将删除这个场景及其全部规则，其他场景会保留。',async()=>{
        const c=clone();c.scenes=c.scenes.filter(s=>s.id!==id);if(c.current===id)c.current=c.scenes[0].id;
        await save(c,'已删除场景');
      },'删除',true);break;
    case 'forget':ask('删除已保存节点？','只移除 CakeNet 的本机加密副本，保留原始文件。',()=>run('forget',{id},'节点已删除'),'删除',true);break;
    case 'set-icon':{
      if(id!==currentBrand())await run('set-icon',{id},'已更换应用图标');
      break;
    }
    case 'setting':{
      const c=clone();c.minimizeOnClose=!c.minimizeOnClose;
      await save(c);break;
    }
    case 'refresh':await refresh();toast(data.deviceBlock||'检查通过，可以开启代理。');break;
    case 'dismiss':await run(a);break;
    case 'close':dlg.close();break;
  }
}
document.addEventListener('click',e=>{
  const b=e.target.closest('[data-go]');
  if(b&&!b.disabled)execute(()=>go(b.dataset.go,b.dataset.id||'',b));
});
window.addEventListener('blur',()=>{
  if(page==='library'&&!browsing.hide){
    browsing.hide=true;
    if(!switching)render();
  }
});
document.addEventListener('input',e=>{
  if(e.target.id==='query'){query=e.target.value;$('#table-area').innerHTML=ruleList()}
});
document.addEventListener('change',e=>{
  if(e.target.id==='scene-select')execute(()=>go('scene',e.target.value,e.target));
});
document.addEventListener('submit',e=>{
  e.preventDefault();
  if(e.target.id==='modal-form')execute(async()=>{
    if(modalAction)await modalAction();else dlg.close();
  });
});
dlg.addEventListener('close',()=>{if(!dlg.open)dlg.replaceChildren();if(returnFocus?.isConnected)returnFocus.focus({preventScroll:true})});
dlg.addEventListener('cancel',e=>{if(busy)e.preventDefault()});
document.addEventListener('keydown',e=>{
  if(e.key==='Escape')$('#toast').hidden=true;
  if(e.ctrlKey&&e.key==='f'&&!dlg.open){const find=$('#nodeQuery')||$('#query');if(find){e.preventDefault();find.focus();find.select()}}
});
async function poll(){
  if(!data||busy||document.hidden||previewMode)return;
  const before=data.status,rev=serial;
  const s=await call('status');
  if(serial!==rev+1||busy||previewMode)return;
  if(['active','held','ready','notice','issue','embeddedActive','linkConnected','linkConnecting','sharingSites'].some(k=>before[k]!==s[k])){
    if(dlg.open)dlg.close();
    await refresh();return;
  }
  if(dlg.open&&$('.orca-guide',dlg)&&(!s.orca?.active||s.orca.issue==='reconnecting')){dlg.close();await refresh();return}
  if(dlg.open)return;
  if((JSON.stringify(before.orca)!==JSON.stringify(s.orca)||JSON.stringify(before.ssh)!==JSON.stringify(s.ssh)||JSON.stringify(before.mac)!==JSON.stringify(s.mac))&&(page==='mesh'||page==='home')){await refresh();return}
  data.status=s;
  if(before.feeds?.serial!==s.feeds?.serial||before.feeds?.active!==s.feeds?.active||s.feeds?.revision!==data.library?.revision||before.pendingNode!==s.pendingNode){
    await refresh();if(s.feeds?.message)toast(s.feeds.message);
  }
}
(async()=>{
  await refresh();
  await call('ready');
  setInterval(()=>poll().catch(()=>{}),1900);
})().catch(e=>{view.innerHTML=`<div class="loading">${esc(e.message)}</div>`});
