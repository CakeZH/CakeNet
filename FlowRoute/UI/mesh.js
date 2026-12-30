"use strict";
const meshUI={page:null,show:false,pings:new Map(),at:0,timer:0,poll:0};
function hideAddresses(){clearTimeout(meshUI.timer);meshUI.show=false}
function concealMesh(){if(meshUI.show){hideAddresses();if(page==='mesh')render()}}
window.addEventListener('blur',concealMesh);
const meshCall=(action,key='')=>call('mesh/'+action,{key});
async function leaveMesh(){
  clearTimeout(meshUI.poll);meshUI.page=null;hideAddresses();meshUI.pings.clear();meshUI.at=0;
  await meshCall('clear');
}
async function loadMesh(){
  hideAddresses();meshUI.pings.clear();
  meshUI.page=data.status.active&&!data.status.ready&&!data.status.embeddedActive?null:await meshCall('read');
  meshUI.at=Date.now();watchLink();
}
function watchLink(){
  clearTimeout(meshUI.poll);
  const p=meshUI.page;
  if(!p?.connecting||previewMode||data.status.held)return;
  meshUI.poll=setTimeout(()=>{
    if(page!=='mesh'||meshUI.page!==p)return;
    if(busy||dlg.open||document.hidden||meshUI.show){watchLink();return}
    const before=view.scrollTop;
    execute(async()=>{await loadMesh();render();view.scrollTop=before});
  },p.transfer?.phase==='waiting'||p.transfer?.phase==='sending'?1150:p.self?.online?4500:2300);
}
function directReady(){return !data.status.active||data.status.ready&&selective()&&scene().split.localLink}
function meshTitle(){
  const s=data.status;
  return `<header class="topbar"><div class="row mesh-heading"><h1>设备互联</h1>${s.ready?tag('代理已开启','green'):''}</div>
    <div class="actions">${btn('使用方法','circle-help','mesh-help','','plain mini')}
    ${s.active&&!s.ready?power():btn('刷新','refresh-cw','mesh-refresh','','mini')}</div></header>`;
}
function pairWelcome(p){
  const known=p.wasSaved;
  return `<section class="card pair-welcome"><div class="twin" aria-hidden="true">${plate('monitor','',25)}<span></span>${plate('laptop','teal',25)}</div>
    <h2>${known?'连接我的 Mac':'连接另一台电脑'}</h2>
    <p>${known?'继续使用本机保存的设备身份。两台电脑都打开互联即可。跨网络时，在「管理配对」设置备用中继。':'在 Mac 和 Windows 上互换配对码，再分别选择允许对方访问的内网站点。'}</p>
    <div class="actions">${known&&directReady()?btn('开始连接','link-2','mesh-connect',p.session,'primary'):''}
    ${btn(known?'管理配对':'开始配对',known?'settings':'arrow-right','mesh-prepare',p.session,known&&directReady()?'':'primary')}</div>
    <small>优先直连 · 可选 zrok 私有中继</small></section>`;
}
function pairCard(p){
  return `<section class="card pair-new"><div class="between"><h2>与 Mac 配对</h2>${btn('退出配对','x','mesh-pause',p.session,'plain mini')}</div>
    <div class="pair-step"><b>1</b><div class="grow"><h3>把本机配对码交给 Mac</h3>
      <p>在 Mac 上打开 CakeNet，粘贴这台电脑的配对码。核对指纹后再确认。</p>
      <div class="row pair-line"><code>${esc(p.self.ip)}</code>${btn('复制 Windows 配对码','copy','mesh-card',p.session,'mini')}</div>
    </div></div>
    <div class="pair-step"><b>2</b><div class="grow"><h3>在这里确认 Mac</h3>
      <p>在 Mac 上点「复制 Mac 配对码」，然后回来粘贴。地址会自动带入。</p>
      ${btn('粘贴 Mac 配对码','link-2','mesh-pair',p.session,'primary mini')}
    </div></div></section>`;
}
function devicePair(p){
  const n=p.items[0],live=n.online&&p.self.online,waiting=!live&&p.connecting;
  const relay=!!p.relay&&p.relay!=='off';
  const info=live?(p.route==='zrok'?'zrok 中继':'已直连')+' · '+Number(p.latency)+' ms':waiting?(relay?'正在连接':'等待直连'):'已配对';
  const status={starting:'正在建立 zrok 私有通道…',waiting:'等待 Mac。请在两端使用同一个 zrok 账号并开始连接。',authenticating:'正在核对设备指纹…',account:'zrok 拒绝访问，请检查两端的账号令牌。',retry:'中继暂不可达，正在重试。',cleanup:'临时环境待清理。请检查 myzrok.io 中的 CakeNet 环境。'};
  const line=live?'双方可同时访问已共享的网站。':status[p.relay]||(waiting?'请确认 Mac 已开始连接。':'两台电脑都启动互联后才能访问。');
  return `<section class="card direct-device">
    <div class="between device-line">
      <div class="row grow">${plate('laptop','teal',22)}<div class="grow"><div class="row"><h2>${esc(n.name)}</h2>${tag(info,live?'green':'')}</div>
        <p>${line}</p></div></div>
      <div class="actions">${p.connecting?btn('断开','unlink','mesh-pause',p.session,'mini'):btn(relay?'开始连接':'开始直连','link-2','mesh-connect',p.session,'primary mini',!directReady())}
      ${ib('settings','mesh-manage','管理配对',p.session)}</div></div>
      <div class="between direct-tools"><span>${relay?'优先直连 · zrok 备用':'仅直连 · 跨网络可选 zrok'}</span>
       ${p.connecting?(!live?'<small>断开后进入「管理配对」配置中继</small>':''):btn(relay?'管理中继':'设置中继','settings','mesh-zrok',p.session,'mini')}</div>
      ${live&&!data.status.held?`<div class="between direct-tools"><span class="row">${ic('shield-check',16)}已核对两端身份</span><div class="actions">
        ${p.orca?.active?'':btn('Orca 互联','link-2','mesh-orca-open',n.key,'mini')}
        ${p.canMac&&!p.mac?btn('Mac 终端','laptop','mesh-mac-start',n.key,'mini'):''}
        ${btn('测延迟','activity','mesh-ping',n.key,'mini')}
      </div></div>`:''}</section>`;
}
function sendLibraryCard(p){
  const mac=p.items[0],t=p.transfer;
  if(!p.self?.online||!mac?.online||mac.platform!=='macOS'||!directReady())return '';
  const lib=data.library,count=lib.items.length,feeds=lib.groups.filter(g=>g.subscription).length;
  const empty=!count&&!lib.groups.length;
  const messages={
    waiting:`已发出请求 · 请在 Mac 确认合并（剩余 ${t?.seconds} 秒）`,
    sending:'Mac 已确认，正在传送并校验…',
    done:`Mac 已合并 · 新增 ${t?.added} 个节点、${t?.newGroups} 个分组、${t?.newFeeds} 个订阅`,
    cancelled:'已取消发送。',declined:'Mac 已拒绝，未发送凭据。',expired:'请求已过期，请重新发送。',
    unsupported:'Mac 暂时无法接收，请确认两端均为 0.14 或更高版本，并检查 Mac 节点库。',
    busy:'请等待 Mac 完成当前任务或处理待确认的订阅更新。',
    invalid:'Mac 无法校验节点库。请检查节点和订阅，原库已保留。',
    conflict:'两端同一分组的代理链存在冲突。请在两台电脑上核对前置和落地节点。',
    failed:'Mac 未能保存，请检查钥匙串权限和磁盘空间。',
    unconfirmed:'没有收到完成回执。请查看 Mac 的节点列表，重复发送会跳过相同节点。',
    interrupted:'传送中断。请检查两端的连接状态后重试。'
  };
  const hint=empty?'先在「节点与订阅」添加节点。':`${count} 个节点 · ${feeds} 个订阅 · 仅本次发送`;
  const ctl=t?.phase==='waiting'?btn('取消发送','x','mesh-library-cancel',t.id,'mini'):
    t?.phase==='sending'?tag('传送中','blue'):btn('发送到 Mac','arrow-right','mesh-library-send',mac.key,'mini',empty||data.status.feeds?.active);
  return `<section class="card library-send"><div class="between"><div class="grow"><h2>节点与订阅</h2>
    <p role="status">${esc(messages[t?.phase]||hint)}</p>
    ${t?.phase==='waiting'?`<small>Windows 指纹　<code>${esc(p.self.ip)}</code></small>`:''}</div>${ctl}</div></section>`;
}
function siteList(p,local){
  const items=(local?p.localSites:p.remoteSites)||[];
  const enabled=!!p.self?.online&&directReady();
  const line=item=>{
    const plain=item.origin.startsWith('http:');
    return `<div class="between site-row"><div class="row grow">${ic('globe',17)}
      <strong class="cut" title="${esc(item.origin)}">${esc(item.origin)}</strong>${plain?tag('明文','orange'):''}</div>
      ${local?btn('停止共享','x','mesh-web-stop',item.id,'mini'):
        item.open?btn('关闭窗口','x','mesh-web-close',item.id,'mini'):btn('打开网页','external-link','mesh-web-open',item.id,'mini',!enabled)}</div>`;
  };
  return `<section class="card site-list"><div class="between"><h2>${local?'我共享的网页':'Mac 共享的网页'}</h2>
    ${local?btn('添加网站','plus','mesh-web-add','','mini',!enabled||items.length>=8):tag('独立登录窗口')}</div>
    ${items.length?items.map(line).join(''):`<p>${local?'只有你指定的内网站点才会对 Mac 开放。':enabled?'在 Mac 的 CakeNet 里添加网站，这里会自动显示。':'连接恢复后可查看共享的网站。'}</p>`}</section>`;
}
function meshPage(){
  const p=meshUI.page,s=data.status,paused=s.active&&!s.ready;
  const hint=!paused&&s.active&&!directReady()?tip('当前代理范围暂停设备直连。若要同时使用，请先关闭代理，选择「按需代理」并开启「设备直连」。','notice','shield-check'):'';
  let body='';
  if(!p||paused){
    body=tip('网络保护正在阻止外联，设备直连已暂停。请检查代理状态。','warn','shield-check');
    if(p?.running)body+=btn('断开设备互联','unlink','mesh-pause',p.session,'mini')+orcaPanel(p)+macPanel(p)+(p.ssh?.active?sshPanel(p):'');
  }else{
    body=p.state==='running'&&p.items.length?devicePair(p):p.state==='pair'?pairCard(p):pairWelcome(p);
    if(p.state==='running'&&p.connecting)body+=sendLibraryCard(p)+siteList(p,false)+siteList(p,true);
    body+=orcaPanel(p)+macPanel(p)+sshPanel(p);
    if(selective()&&(!s.active||!scene().split.localLink))body+=linkRouteCard(true);
  }
  return meshTitle()+`<div class="mesh-body">${hint}${body}</div>`;
}
function meshHelp(){
 modal('两台电脑怎么连接',`<div class="stack direct-info">
    <h3>先配对</h3><p>在 Mac 上打开 CakeNet，把两台电脑的配对码通过可信渠道交给对方。确认两边显示的设备指纹一致，再分别连接。</p>
    <h3>发送节点与订阅</h3><p>两端连接后点「发送到 Mac」，核对指纹。Mac 须在两分钟内确认合并。仅发送当前节点库，旧版 JSON 文件、代理规则和个人账号留在本机。</p>
    <h3>共享一个站点</h3><p>在能正常访问内网的一侧点「添加网站」，输入网站地址。另一边直接点「打开网页」，用自己的账号登录。不会交换浏览器已有的登录状态。</p>
    <h3>跨网络连接</h3><p>优先使用 Mac 的 TCP 48531。无法直达时，可在两端断开互联后设置同一账号的 zrok 备用中继。不会自动修改防火墙或路由器。</p>
    ${tip('使用按需代理时请开启「设备直连」。全部代理会暂停互联，其他应用继续遵循各自的分流规则。','','shield-check')}
    </div>`,null,'知道了');
}
function macPanel(p){
 if(!p.mac)return '';
 return `<section class="card ssh-panel mac-panel"><div class="ssh-main">${plate('laptop','teal',18)}
   <div class="grow"><div class="row ssh-title"><h2>Mac 终端</h2>${tag(p.mac.waiting?'等待恢复':'系统终端已打开','blue')}</div>
   <p>关闭终端或停止会话即可断开。</p></div>${btn('停止会话','unlink','mesh-mac-stop',p.session,'mini')}</div></section>`;
}
function macChoose(n){
  modal('登录 Mac 终端',`<div class="stack">
    <p>先在 Mac 系统设置开启「远程登录」，并在 Mac 的 CakeNet 里允许本机连接。</p>
    ${field('Mac 短账户名',input('mac-user','','只填账户名，不填密码',64))}
    ${tip('只在系统终端核对主机指纹和输入密码。网页访问请使用单独的网站共享。','','shield-check')}
    </div>`,async()=>{
      const user=$('#mac-user').value.trim();
      if(!/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$/.test(user))throw Error('请填写 Mac 短账户名。');
      await meshApply('mac-start',{key:n.key,user});
    },'核对并连接');
}
async function meshApply(action,values={},note=''){
  const result=await call('mesh/'+action,{key:meshUI.page.session,...values});
  if(!result)return;
  if(dlg.open)dlg.close();await orcaUpdate(result);
  if(note)toast(note);
}
function pairInput(p){
 modal('核对另一台 Mac',`<div class="stack">
    ${field('Mac 配对码','<input type="password" id="direct-code" autocomplete="off" placeholder="粘贴 Mac 上复制的配对码" maxlength="1550">')}
    <details><summary>使用不同的直连地址</summary>
      ${field('可直达的 Mac IPv4',input('direct-ip','','通常留空即可',15),'跨网络时可填入已有且获准使用的直连地址。')}</details>
    ${tip('下一步会显示 Mac 指纹。核对一致再确认，配对不会自动开放任何站点。','','shield-check')}
    </div>`,async()=>{
      const code=$('#direct-code').value.trim(),address=$('#direct-ip').value.trim();
      if(!code.startsWith('CN1.'))throw Error('请粘贴完整的 Mac 配对码。');
      try{await meshApply('pair',{code,address})}finally{if($('#direct-code'))$('#direct-code').value=''}
    },directReady()?'核对并连接':'核对并配对');
}
function managePair(p){
 const n=p.items[0];
 modal('管理配对',`<div class="stack direct-manage">
    <div class="pair"><h3>Windows 指纹</h3><code>${esc(p.self.ip)}</code></div>
    <div class="pair"><h3>Mac 指纹</h3><code>${esc(n.ip)}</code></div>
    ${p.connecting?`<p>当前直连地址为 ${esc(p.endpoint)}。要换地址，请先断开互联。</p>`:field('Mac 直连地址',input('direct-ip',p.endpoint,'Mac 的 IPv4',15),'地址变化时可直接更新，不需要重新配对。')}
    <div class="between">${btn('复制本机配对码','copy','mesh-card',p.session,'mini')}
      ${btn('解除配对','unlink','mesh-forget',p.session,'mini plain')}</div>
   </div>`,p.connecting?null:async()=>meshApply('address',{address:$('#direct-ip').value.trim()},'已更新直连地址'),p.connecting?'知道了':'保存地址');
}
function webInput(p){
  modal('共享一个内网站点',`<div class="stack web-access">
    ${field('网站地址',input('site-origin','','https://wiki.example.test',300),'只填协议、主机和端口。同一个站点下的所有路径都会共享。')}
    <details><summary>手动指定内网 IPv4</summary>
      ${field('内网地址',input('site-target','','通常留空即可',15),'内网 DNS 不可用时，可填管理员确认的地址。')}</details>
    <p>支持 HTTPS 443、8443、9443 和 HTTP 80、8000、8080、8888。建议先选 HTTPS。</p>
    ${tip('仅配对的 Mac 可连接，最长 8 小时。请确认已获授权，勿填写用户名、密码或带令牌的链接。','','shield-check')}
    </div>`,async()=>{
      const origin=$('#site-origin').value.trim(),target=$('#site-target').value.trim();
      if(!/^https?:\/\/[a-zA-Z0-9.-]+(?::[0-9]{1,5})?\/?$/.test(origin))throw Error('请填写完整站点，不要包含账号、路径或查询参数。');
      if(target&&!sshPrivate(target))throw Error('请填写本侧内网 IPv4。');
      await meshApply('web-start',{key:p.items[0].key,origin,target},'已允许 Mac 访问该站点');
    },'核对并共享');
}
function relaySetup(p){
 const saved=p.relay&&p.relay!=='off';
 modal('zrok 私有中继',`<div class="stack">
   <p>两端填入同一账号的启用命令。先尝试直连，失败后通过 zrok 连接。只接受已配对的 Mac。</p>
   ${field(saved?'更换账号令牌':'账号令牌','<input type="password" id="relay-key" autocomplete="off" spellcheck="false" maxlength="300" placeholder="zrok2 enable …">','在 myzrok.io 的 zrok 控制台打开 Getting Started Wizard，复制第 2 步。')}
   ${tip('令牌可管理账号，仅由本机 Windows 加密保存。中继服务能看到连接地址、时间与流量大小，内容由两端加密。','','shield-check')}
   ${saved?btn('移除令牌，只用直连','trash-2','mesh-unrelay',p.session,'mini plain'):''}
   </div>`,async()=>{
     const box=$('#relay-key'),code=box.value.trim();box.value='';
     if(!code)throw Error('请填写 zrok 账号令牌。');
     await meshApply('relay',{code,enable:true},'已保存。两端都点「开始连接」即可。');
   },'保存备用中继');
 dlg.addEventListener('close',()=>{const box=$('#relay-key');if(box)box.value=''},{once:true});
}
async function meshGo(action,key,button){
  if(action.startsWith('ssh-'))return sshGo(action.slice(4),key,button);
  if(action.startsWith('orca-'))return orcaGo(action,key,button);
  if(action==='help'){meshHelp();return}
  if(action==='refresh'){await refresh();toast('已刷新设备状态');return}
  const p=meshUI.page;
  if(!p)throw Error('请刷新设备状态。');
  if(action==='zrok')return relaySetup(p);
  if(action==='unrelay')return meshApply('relay',{enable:false},'已移除本机令牌');
  if(action==='library-send')return meshApply(action,{key});
  if(action==='library-cancel')return meshApply(action,{id:key});
  if(action==='mac-start'){
    const n=p.items.find(d=>d.key===key&&d.platform==='macOS'&&d.routed&&d.online);
    if(!n||p.mac||!p.canMac)throw Error('请先在 Mac 端允许登录。');
    return macChoose(n);
  }
  if(action==='ping'){
    const r=await meshCall('ping',key);
    if(['direct','zrok'].includes(r.kind)){p.latency=r.ms;p.route=r.kind;render();toast((r.kind==='zrok'?'zrok 中继':'已直连')+' · '+r.ms+' ms')}
    else toast('设备暂时未响应',true);
    return
  }
  if(action==='pair')return pairInput(p);
  if(action==='manage')return managePair(p);
  if(action==='card'){
    if(await meshCall('card',key))toast('已复制本机配对码，只交给你自己的 Mac');
    return;
  }
  if(action==='web-add')return webInput(p);
  if(action==='web-open'){
    const item=p.remoteSites.find(s=>s.id===key);
    if(!item)throw Error('网站已变化，请刷新。');
    return meshApply(action,{key:p.items[0].key,id:key,origin:item.origin});
  }
  if(['web-stop','web-close'].includes(action))return meshApply(action,{id:key});
  if(['connect','prepare','forget','pause','mac-stop'].includes(action))return meshApply(action,{key});
}
