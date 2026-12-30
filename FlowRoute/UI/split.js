"use strict";
function selective(s=scene()){return !!s.split?.enabled}
function rulesOf(s=scene()){return selective(s)?s.split.rules:s.rules}
function duplicateRules(items){return items.map(r=>({...r,id:uid()}))}
function recommendedGroups(){return data.splitGroups.filter(g=>g.recommended).map(g=>g.id)}
function routingHeader(){
  const locked=data.status.active,split=selective();
  const scope=[['full','全部代理'],['selective','按需代理']];
  const note=split?'清单内走代理，其余默认走本地。直连网站能看到本地公网 IP。':
    '默认全部走所选节点。想让普通网页和其他应用走本地，请选「按需代理」。';
  return `<section class="card rule-info">
    <div class="between scope-row"><div class="seg" role="group" aria-label="开启后的代理范围">
      ${scope.map(([id,title])=>`<button type="button" ${label('split-scope',id)} aria-pressed="${(id==='selective')===split}" class="${(id==='selective')===split?'selected':''}" ${locked?'disabled':''}>${title}</button>`).join('')}</div>
      <div class="row scene-tools"><span>场景</span>
        <select id="scene-select" aria-label="当前场景" ${locked?'disabled':''}>${data.config.scenes.map(o=>opt(o.id,o.name,scene().id)).join('')}</select>
        ${ib('pencil','edit-scene','管理场景',scene().id,'',locked)}${ib('plus','new-scene','新建场景','','',locked)}</div></div>
    <p>${note}${locked?'<strong>请先关闭代理再编辑。</strong>':''}</p>
  </section>`;
}
function linkRouteCard(inPanel=false){
  if(!selective())return '';
  const on=!!scene().split.localLink,locked=data.status.active;
  const hint=!data.status.ready
    ?(inPanel?'当前互联跟随 Windows 网络。':'')+(on?'开启按需代理后，设备互联只走直连。':'开启按需代理后，暂停设备互联。')
    :on?'与 Mac 直接连接，网络不可达时自动重试。':'设备互联已暂停。';
  return `<div class="between link-route ${inPanel?'in-panel':'card'}">
    <div class="pair grow"><strong>设备直连</strong>
      <small>${hint}${locked?'关闭代理后可更改。':''}</small></div>
    ${sw(on,'split-link','设备直连','',locked)}
  </div>`;
}
function splitPanel(){
  const locked=data.status.active,groups=scene().split.groups;
  const entry=g=>{
    const on=groups.includes(g.id);
    return `<div class="pack-row">
      <button type="button" class="pack-open grow" ${label('split-info',g.id)} aria-label="查看${esc(g.title)}清单" title="查看清单">
        ${plate(g.icon,on?(g.programs.length?'':'teal'):'gray',18)}
        <span class="pair grow"><strong class="cut">${esc(g.title)}</strong><small class="cut">${esc(g.detail)}</small></span>
        ${ic('chevron-right',14,'pack-arrow')}</button>
      ${sw(on,'split-toggle',g.title+' 走代理',g.id,locked)}</div>`;
  };
  const column=(title,apps)=>{
    const items=data.splitGroups.filter(g=>!!g.programs.length===apps);
    return `<section class="card packs"><div class="between pack-heading"><h3>${title}</h3><small>已选 ${items.filter(g=>groups.includes(g.id)).length} / ${items.length}</small></div>
      ${items.map(entry).join('')}
      ${apps?`<div class="pack-help">只想让部分网站走代理？无需添加整个浏览器。<button type="button" class="link" ${label('split-help')}>匹配顺序与限制${ic('chevron-right',13)}</button></div>`:''}
    </section>`;
  };
  const defaults=recommendedGroups(),changed=defaults.length!==groups.length||defaults.some(id=>!groups.includes(id));
  return `<div class="section-head split-head"><h2>走代理的应用和网站</h2><div class="actions">
    ${changed&&!locked?btn('恢复推荐','rotate-ccw','split-reset','','mini'):''}
    ${btn('试试规则','scan-search','split-preview','','mini')}</div></div>
    <div class="pack-columns">${column('应用',true)}${column('网站',false)}</div>${linkRouteCard()}`;
}
function splitDetail(id){
  const g=data.splitGroups.find(g=>g.id===id);
  if(!g)return;
  const app=!!g.programs.length;
  const list=app?g.programs.map(n=>n+'.exe'):g.domains;
  const description=app?'匹配实际联网的程序名。子进程按自己的名称判断，本机回环和设备互联另行处理。':
    '一般包含域名本身和全部子域名。标有「仅此地址」时只匹配该地址。不同服务可能共享域名。';
  modal(g.title,`<p>${esc(description)}</p>
    <label class="search pack-search">${ic('search',16)}<input id="pack-filter" placeholder="在 ${list.length} 项中搜索" aria-label="搜索清单" autocomplete="off" spellcheck="false"></label>
    <ul class="pack-items" tabindex="0">${list.map(v=>`<li><span class="mono">${esc(v.replace(/^full:/,''))}</span>${v.startsWith('full:')?tag('仅此地址'):''}</li>`).join('')}</ul>
    <small id="pack-empty" hidden>没有匹配项</small>`,null,'知道了');
  $('#pack-filter').addEventListener('input',e=>{
    const q=e.target.value.trim().toLowerCase(),items=$$('.pack-items li');
    for(const item of items)item.hidden=!item.firstElementChild.textContent.toLowerCase().includes(q);
    $('.pack-items').scrollTop=0;$('#pack-empty').hidden=items.some(item=>!item.hidden);
  });
}
function splitHelp(){
  modal('匹配顺序与限制',`<div class="stack sm">
    <h3>先看应用，再看网站</h3>
    <p>阻止规则优先。CakeNet 自身的联网请求默认走代理。只有开启「设备直连」时，才允许设备互联使用本地网络。其余按自定义应用、应用清单、自定义域名、自定义 IP、网站清单的顺序判断。相同类型优先匹配更具体的域名或网段。</p>
    <p>例如，Orca 访问普通网站也走代理。把浏览器设为本地直连，会让它访问清单中的网站时也走本地。各服务可能共用域名。</p>
    <h3>哪些情况无法识别</h3>
    <p>无法识别应用时默认走代理。应用自带加密 DNS、隐藏主机名或直接连接 IP 时，可能无法匹配网站。敏感访问请用「全部代理」。</p>
    <p>两个范围分别保存规则。初次使用按需代理时只复制原有阻止规则。切换范围后，原有规则仍可找回。</p></div>`,null,'知道了');
}
function splitPreview(){
  const examples=[['Orca','Orca.exe'],['ChatGPT','chatgpt.com'],['YouTube','www.youtube.com'],['普通网站','example.org']];
  modal('试试规则',`<p>只在本机匹配，不会访问网站或启动应用。结果按开启代理后的规则预估。</p>
    ${field('网址、域名或 IP',input('preview-target','','例如 mail.google.com',2048))}
    ${field('应用（可选）',input('preview-app','','例如 Orca.exe，留空按普通应用判断',512))}
    <div class="chips">${examples.map(([name,q])=>`<button type="button" ${label('split-example',q)}>${name}</button>`).join('')}</div>
    <div id="preview-answer" aria-live="polite"></div>`,previewResult,'查看结果','primary',`<div class="grow">${btn('清空','','split-clear','','plain mini')}</div>`);
  for(const el of [$('#preview-app'),$('#preview-target')])el.addEventListener('input',clearPreview);
}
function clearPreview(){
  $('#preview-answer').replaceChildren();$('#modal-error').hidden=true;
}
async function previewResult(){
  clearPreview();
  let target=$('#preview-target').value.trim(),app=$('#preview-app').value.trim();
  const names={orca:'Orca.exe',codex:'codex.exe',git:'git.exe','vs code':'Code.exe',vscode:'Code.exe',python:'python.exe',node:'node.exe'};
  const exe=v=>Object.hasOwn(names,v.toLowerCase())?names[v.toLowerCase()]:v;
  if(!app&&(/\.exe$/i.test(target)&&!target.includes('://')||target!==exe(target))){
    app=exe(target);target='';
  }
  app=exe(app);
  if(target&&!/^\[?[\da-f:]+\]?$/i.test(target)){
    let u;
    try{u=new URL(target.includes('://')?target:'https://'+target)}catch{throw Error('请输入有效的网址或 IP。')}
    if(!['http:','https:'].includes(u.protocol)||u.username||u.password||!u.hostname)throw Error('请输入不含账号密码的网址。');
    target=u.hostname.replace(/^\[|\]$/g,'');
  }else target=target.replace(/^\[|\]$/g,'');
  $('#preview-target').value=target;$('#preview-app').value=app;
  const result=await call('preview-rule',{target,app});
  const routes={v2ray:['走代理','blue'],direct:['本地直连','green'],block:['阻止连接','red'],system:['本机连接','']};
  const [title,style]=routes[result.exit];
  $('#preview-answer').innerHTML=`<div class="between"><strong>${esc(result.target)}</strong>${tag(title,style)}</div><p>${esc(result.reason)}</p>`;
}
async function splitGo(action,id){
  if(action==='preview')return splitPreview();
  if(action==='info')return splitDetail(id);
  if(action==='help')return splitHelp();
  if(action==='clear'||action==='example'){
    $('#preview-target').value=id;$('#preview-app').value='';clearPreview();
    if(id)return previewResult();
    $('#preview-target').focus();return;
  }
  if(data.status.active)throw Error('请先关闭代理，再更改分流规则。');
  const c=clone(),s=active(c);
  switch(action){
    case 'scope':{
      const on=id==='selective';
      if(on===selective(s))return;
      s.split??={groups:recommendedGroups(),rules:duplicateRules(s.rules.filter(r=>r.exit==='block'))};
      s.split.enabled=on;filter='all';query='';
      await save(c,'已保存，开启代理时生效');view.scrollTop=0;return;
    }
    case 'link':{
      if(!selective(s))throw Error('请先选择按需代理。');
      if(s.split.localLink){
        s.split.localLink=false;await save(c,'已保存，开启按需代理后暂停设备互联');return;
      }
      modal('设备直连',`<div class="stack sm">
        <p>在这个场景使用按需代理时，两台 CakeNet 优先直连。仅在两端设置 zrok 后才会尝试私有中继。</p>
        ${tip('直连的另一台电脑可能看到你的本地公网 IP。只在允许设备互联的网络使用。','','shield-check')}
        <p>Orca 的 AI、网站和其他应用仍按原规则分流。此选项不会开启 SSH 或共享局域网。</p>
      </div>`,async()=>{s.split.localLink=true;await save(c,'已保存，开启按需代理后可同时直连')},'开启设备直连');
      return;
    }
    case 'toggle':{
      const list=s.split.groups;
      s.split.groups=list.includes(id)?list.filter(k=>k!==id):[...list,id];
      await save(c);
      $('[data-go="split-toggle"][data-id="'+CSS.escape(id)+'"]')?.focus({preventScroll:true});return;
    }
    case 'reset':
      s.split.groups=recommendedGroups();
      await save(c,'已恢复推荐清单，自定义规则不变');return;
  }
}
