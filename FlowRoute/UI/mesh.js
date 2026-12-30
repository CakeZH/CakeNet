"use strict";
const meshUI={page:null,show:false,pings:new Map(),at:0,timer:0,poll:0};
function hideAddresses(){
  clearTimeout(meshUI.timer);meshUI.show=false;
}
function concealMesh(){
  if(!meshUI.show)return;
  hideAddresses();
  if(page==='mesh')render();
}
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
  if(!p?.embedded||!p.running||previewMode||data.status.held)return;
  let delay=['login','starting','approval'].includes(p.state)?2500:
      p.remaining>0?Math.min(5500,(p.remaining+1)*1000):0;
  if(!delay)return;
  meshUI.poll=setTimeout(()=>{
    if(page!=='mesh'||meshUI.page!==p)return;
    if(busy||dlg.open||document.hidden||meshUI.show){watchLink();return}
    execute(refresh);
  },delay);
}
function meshTitle(){
  const p=meshUI.page;
  const s=data.status,paused=s.active&&!s.ready;
  const mode=s.ready?tag('代理已开启','green'):'';
  const toggle=!paused&&p?.installed&&!p.running&&(p.embedded||!s.ready||p.state==='running')?
    btn(p.embedded?'使用已安装版':'使用内置版','shuffle','mesh-source',p.session,'mini'):'';
  return `<header class="topbar"><div class="row mesh-heading"><h1>设备互联</h1>${mode}</div><div class="actions">
    ${toggle}${btn('如何互联','circle-help','mesh-help','','plain mini')}
    ${paused?power():btn('刷新','refresh-cw','mesh-refresh','','mini')}</div></header>`;
}
function meshEmpty(icon,title,info,buttons=''){
  return `<div class="card mesh-empty">${plate(icon,'',27)}
    <h2>${esc(title)}</h2><p>${esc(info)}</p><div class="actions">${buttons}</div></div>`;
}
function meshAddress(n,canCopy){
  return `<span class="address-line"><span class="mesh-ip">${meshUI.show?esc(n.ip):'100.•••.•••.•••'}</span>
    ${ib('copy','mesh-copy','复制专用地址',n.key,'',!canCopy)}</span>`;
}
function meshResult(n){
  const entry=meshUI.pings.get(n.key);
  if(!entry)return '';
  const types={direct:'直连',relay:'中继',reachable:'可达',timeout:'未收到回应'};
  return `<div class="result-line ${entry.kind==='timeout'?'orange':'green'}" role="status">${ic(entry.kind==='timeout'?'circle-alert':'activity',15)}
    ${esc(types[entry.kind]||'未确认连接')}${entry.ms?' · '+Number(entry.ms)+' ms':'，请检查对方设备和网络'}</div>`;
}
function meshPeer(n){
  const self=meshUI.page.self,reachable=n.online&&n.routed&&self.online;
  const operating=n.platform==='Windows';
  const platformIcon=operating?'monitor':['Android','iOS'].includes(n.platform)?'app-window':'laptop';
  return `<article class="mesh-peer">
    <div class="peer-line">
      <div class="row grow">${plate(platformIcon,n.online?'':'gray',22)}
        <div class="pair grow"><div class="peer-name row"><strong class="cut" title="${esc(n.name)}">${esc(n.name)}</strong>
          <span class="mesh-online ${n.online?'green':''}">${dot(n.online?true:null)}${n.online?'在线':'离线'}</span></div>
          <div class="peer-address"><small>${esc(n.platform)}</small>${meshAddress(n,reachable)}</div>
        </div>
      </div>
      ${reachable?`<div class="actions">
        ${btn('测试连接','activity','mesh-ping',n.key,'mini')}
        ${orcaAction(n)}
        ${operating?btn('远程桌面','monitor','mesh-rdp',n.key,'mini'):''}
        ${n.canSend?btn('发送文件','file-up','mesh-send',n.key,meshUI.page.embedded&&n.platform==='macOS'?'mini':'primary mini'):ib('circle-help','mesh-drop-help','为什么无法发送文件')}
      </div>`:''}
    </div>
    ${n.online&&!n.routed&&self.online?`<p class="route-warning">${ic('circle-alert',14)}${data.status.ready?'此设备未通过本次代理的路径检查。可使用内置版，或重新开启代理。':'未确认这条路径经过 Tailscale。请检查其他 VPN 后刷新。'}</p>`:''}
    ${meshResult(n)}
  </article>`;
}
function meshPage(){
  const title=meshTitle(),p=meshUI.page;
  if(data.status.active&&!data.status.ready){
    const stop=p?.embedded&&p.running?btn('断开互联','power','mesh-pause',p.session,'mini'):'';
    const orca=p?.orca?.active?btn('停止 Orca','unlink','mesh-orca-stop',p.session,'mini'):'';
    const ssh=p?.ssh?.active?btn('停止 SSH','unlink','mesh-ssh-stop',p.session,'mini'):'';
    return title+meshEmpty('shield-alert','互联已暂停',data.status.issue||'代理保护正在拦截外联。请先恢复网络。',ssh+orca+stop);
  }
  const action=btn('打开官方客户端','external-link','mesh-client','','primary');
  const install=btn('前往官方下载','external-link','mesh-install','','primary');
  if(!p)return title+meshEmpty('refresh-cw','正在读取本机状态','请稍候。');
  if(p.embedded&&p.state!=='running'){
    const pause=btn('断开互联','power','mesh-pause',p.session,'mini');
    const connect=btn(p.wasSaved?'连接 Tailscale':'开始连接','power','mesh-connect',p.session,'primary');
    const current=p.running?pause:connect;
    const auth=p.canLogin?btn('在浏览器登录','external-link','mesh-auth',p.session,'primary'):'';
    const screens={
      stopped:['network','内置 Tailscale',p.wasSaved?'连接后恢复已保存的设备身份。无需单独安装。':'无需另装客户端。登录同一账户即可使用 Orca、内网 SSH 和文件互传。',connect],
      login:['key-round',p.canLogin?'登录 Tailscale':'正在获取登录地址',p.canLogin?'在浏览器中授权名为 cakenet 的设备。完成后，这里会自动更新。':'请稍候。若长时间没有变化，请断开后重试。',pause+auth],
      'blocked-login':['shield-alert','未能验证登录网址','为保护账户，没有打开这个网址。请断开重试或更新 CakeNet。',pause],
      approval:['shield','等待设备批准','请联系网络管理员批准这台设备，通过后这里会自动更新。',pause],
      starting:['network','正在连接 Tailscale','内置互联正在准备，连接成功后会自动显示你的设备。',pause],
      restricted:['shield-alert','设备身份暂不可用','请确认这是使用个人账户登录、没有标签且已获得专用 IPv4 地址的设备。',current],
      unavailable:['unplug','连接暂不可用','请检查网络并刷新。内置版不需要安装 Tailscale 客户端。',current]
    };
    const note=p.installed&&data.meshActive&&!data.embeddedActive?'已安装的 Tailscale 仍在连接。内置版会使用独立的设备身份。':'';
    return title+meshEmpty(...(screens[p.state]||screens.unavailable))+
      (note?tip(note,'notice','circle-alert'):'')+(p.state==='stopped'?sshPanel(p):'')+
      `<div class="footnote mesh-safety">${ic('shield-check',16)}<span>${data.status.ready?'内置互联随代理连接，代理异常时暂停外联。':'内置网络仅提供所选的设备功能。'}<br>Mac 请保留官方 Tailscale。文件接收、Orca 和内网 SSH 默认关闭。</span></div>`;
  }
  const installedHint=p.installed?tip('使用 Orca 或内网 SSH，请点右上角「使用内置版」。现有 Tailscale 连接会保留。','notice','link-2'):'';
  if(data.status.ready&&!p.embedded&&p.state!=='running')
    return title+meshEmpty('network','使用内置互联','代理运行时可以直接登录内置 Tailscale。它有独立的设备身份。',btn('使用内置版','shuffle','mesh-source',p.session,'primary'));
  const prompts={
    missing:['download','安装 Tailscale','两台电脑都安装官方客户端，并登录同一账户。CakeNet 不会代你安装或注册。',install],
    untrusted:['shield-alert','未能验证官方客户端','为保护设备，本次没有运行它。请从 Tailscale 官方网站重新安装。',install],
    unavailable:['unplug','无法读取 Tailscale 状态','确认官方客户端和服务正在运行，再点右上角的刷新。',action],
    starting:['refresh-cw','正在连接设备网络','等待 Tailscale 就绪后，请点击刷新。',action],
    restricted:['shield-alert','无法确认设备归属','请在官方客户端检查账户和设备授权。未验证的设备不会显示在这里。',action],
    login:['key-round','请在 Tailscale 登录','使用两台电脑共有的个人账户。登录完成后，回到此处点刷新。',action],
    approval:['shield','等待设备批准','设备需要管理员批准。批准后请返回这里刷新。',action],
    stopped:['network','设备互联已断开','连接后会沿用本机的 Tailscale 设置。只有你主动连接时才会恢复互联。',btn('连接 Tailscale','power','mesh-connect',p.session,'primary')]
  };
  if(p.state!=='running'||!p.self)return title+meshEmpty(...(prompts[p.state]||prompts.unavailable))+installedHint;
  const n=p.self,live=p.items.filter(d=>d.online).length;
  const warnings=[
    !n.online?'Tailscale 暂未确认本机在线，设备操作已暂停。':'',
    p.usesExit?'本机使用了 Tailscale 出口节点，其他流量也可能通过它。':'',
    p.warning?'Tailscale 有网络提示，请在官方客户端核对。':''
  ].filter(Boolean).join(' ');
  const seconds=p.remaining||0;
  const receive=!p.embedded?'':!p.canReceive?btn('文件互传说明','circle-help','mesh-drop-help','','mini'):btn(seconds?'停止接收 · 余 '+Math.ceil(seconds/60)+' 分':'接收文件','download',seconds?'mesh-reject':'mesh-receive',p.session,'mini');
  const inbox=p.embedded&&p.waiting?btn('收件箱 · '+p.waiting,'file-up','mesh-inbox',p.session,'primary mini'):'';
  return title+`<div class="mesh-body">
    <section class="card mesh-self">
      <div class="mesh-top between">
        <span class="mesh-state row">${dot(n.online?true:false)}${p.embedded?'内置 Tailscale':'Tailscale'} ${n.online?'已连接':'等待连接'}
          <small>更新于 ${new Date(meshUI.at).toLocaleTimeString('zh-CN',{hour:'2-digit',minute:'2-digit',hour12:false})}</small></span>
        <div class="actions">${n.online?receive:''}${btn('断开互联','power','mesh-pause',p.session,'mini')}</div>
      </div>
      <div class="row identity">${plate('laptop-minimal','',24)}<div class="pair grow">
        <div class="row"><h2 class="cut" title="${esc(n.name)}">${esc(n.name)}</h2>${tag('本机','blue')}</div>
        <div class="peer-address"><small>${esc(n.platform)}</small>${meshAddress(n,n.online)}</div>
      </div>${inbox}</div>
      ${seconds?`<div class="receive-note">${ic('shield-check',15)}允许同账户的个人设备发来文件。到时会自动停止接收。</div>`:''}
    </section>
    ${warnings?tip(warnings,'warn','circle-alert'):''}
    ${sshPanel(p)}
    ${p.embedded?orcaPanel(p):p.items.some(d=>d.platform==='macOS')?installedHint:''}
    <div class="section-head">
      <div class="row"><h2>我的其他设备</h2>${tag(live+' 台在线')}</div>
      <div class="actions">
      ${ib(meshUI.show?'eye-off':'eye','mesh-show',meshUI.show?'隐藏专用地址':'显示专用地址')}
      ${btn('添加设备','plus','mesh-help','','mini')}</div>
    </div>
    ${p.items.length?`<section class="card mesh-list">${p.items.map(meshPeer).join('')}</section>`:
      meshEmpty('monitor','还没有其他个人设备','另一台电脑使用 CakeNet 或官方 Tailscale 登录同一账户，再回到这里刷新。',btn('查看连接方法','circle-help','mesh-help'))}
    <div class="footnote mesh-safety">${ic('shield-check',16)}<span>${p.embedded?'使用 Orca 互联时，两台电脑都要打开 Orca，Mac 需保持 Tailscale 在线。':'仅列出同一账户的个人设备。访问权限仍由 Tailscale 和对方电脑控制。'}<br>发送文件前需你确认，CakeNet 不会开启共享文件夹或远程登录。</span></div>
    ${p.embedded?`<div class="mesh-signout">${btn('退出内置账户','','mesh-logout',p.session,'mini plain',!!p.waiting)}</div>`:''}
  </div>`;
}
function meshHelp(){
  modal('让两台电脑互联',`<div class="stack sm">
    <h3>1　两台电脑登录同一账户</h3>
    <p>代理开启时也能使用内置互联。Windows 上点「开始连接」，在官方网页完成登录。另一台电脑可用 CakeNet 或官方 Tailscale。Mac 请使用官方客户端。</p>
    <h3>2　刷新并测试</h3><p>在这里点「刷新」。找到对方后点「测试连接」。直连或中继都可用于加密通信。在线状态不代表远程服务已经开放。</p>
    <h3>3　使用内网 SSH</h3><p>在内置版点「内网 SSH → 开启」。选定同一账户下的 Mac，可手动填写服务器 IPv4，或先「保存命令」，连上内网再点「获取内网地址」。核对后复制命令到 Mac 终端。仅支持服务器端口 22，私钥留在 Mac。内网 SSH 和 Orca 可分别停止。</p>
    <h3>4　打开对方的 Orca 项目</h3><p>两边打开 Orca。Windows 在「内置版」找到在线的 Mac，点「Orca 互联」。要在 Mac 上操作 Windows 项目，勾选允许反向连接。首次使用按每个方向的「配对方法」操作。</p>
    <details><summary>远程桌面与文件互传</summary><p>连接 Windows 远程桌面前，请确认对方已允许访问，并核对证书。内置版只支持指定功能，不接管其他程序。</p>
    <p>在 Tailscale 网络启用 Taildrop 后，点「发送文件」。对方使用 CakeNet 内置版时，请先点「接收文件」，10 分钟内可以收件。单个文件最多 2 GB。点击「收件箱」保存。</p></details>
    <details><summary>隐私与访问权限</summary>
      <p>两台设备通过加密网络互联，两个局域网仍然分开。这里仅显示你的设备。网络中的其他成员也可能有访问权限，请检查 Tailscale 的访问策略和已授权设备，保留系统防火墙。</p>
      <p>Taildrop 目前处于公开测试阶段。开启后，即使常规访问策略限制了设备间连接，同一用户的设备间仍可能互传文件。只在可信的个人设备上使用。</p>
      <p>内置互联和代理可同时使用。切换代理后连接可能短暂重连，代理异常时暂停互联。已安装版请先连接再开启代理。只有已核验的设备专用地址可用，请关闭出口节点和子网路由。退出 CakeNet 后内置连接会断开。</p>
    </details></div>`,null,'知道了','primary',`<div class="grow">${btn('官方连接指南','external-link','mesh-instructions','','mini')}</div>`);
}
async function meshGo(action,key,button){
  if(action.startsWith('ssh-'))return sshGo(action.slice(4),key,button);
  if(action.startsWith('orca-'))return orcaGo(action,key,button);
  if(action==='show'){
    if(meshUI.show)concealMesh();
    else{meshUI.show=true;meshUI.timer=setTimeout(concealMesh,45000);render()}
    return
  }
  if(action==='help'){meshHelp();return}
  if(action==='drop-help'){
    ask('文件互传需要 Taildrop','请在 Tailscale 管理后台的 General 设置中确认已启用 Send Files，再刷新。双方应使用同一账户。接收端用 CakeNet 时，还需先点「接收文件」。',null,'知道了');return
  }
  if(action==='refresh'){button.disabled=true;try{await refresh();toast('已刷新设备状态')}finally{button.disabled=false}return}
  if(action==='ping'){
    const old=button.innerHTML;button.disabled=true;button.textContent='测试中…';
    try{meshUI.pings.set(key,await meshCall('ping',key));render()}
    finally{button.disabled=false;button.innerHTML=old}
    return
  }
  if(action==='auth'){
    if(await meshCall(action,key))toast('请在浏览器确认登录，完成后回到这里');
    return;
  }
  if(['connect','pause','source','receive','reject','inbox','logout'].includes(action)){
    const result=await meshCall(action,key);
    if(!result)return;
    hideAddresses();meshUI.page=result;meshUI.pings.clear();meshUI.at=Date.now();data=await call('state');render();
    watchLink();
    if(action==='source')toast(result.embedded?'已切换到内置版，原客户端保持不变':'已切换到已安装版');
    if(!result.embedded&&result.state==='starting')setTimeout(()=>{if(page==='mesh'&&!busy&&!dlg.open)execute(refresh)},2600);
    return;
  }
  const done=await meshCall(action,key);
  if(done&&action==='copy')toast('已复制专用地址');
  if(done&&action==='send')toast('Tailscale 已确认传输完成');
  if(done&&action==='client')toast('请在托盘中打开 Tailscale，完成后点刷新。');
}
