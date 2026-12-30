"use strict";
// Only addresses travel through this page. Orca creates and consumes its own access links.
function orcaAction(n){
  const p=meshUI.page;
  if(!p?.embedded||n.platform!=='macOS'||!n.online||!n.routed||!p.self?.online)return '';
  if(p.orca?.active)return n.orcaTarget?tag('Orca 使用中','blue'):'';
  return btn('Orca 互联','link-2','mesh-orca-open',n.key,'primary mini');
}
function orcaPanel(p){
  const o=p.orca;
  if(!p.embedded||!o)return '';
  if(!o.active){
    const issues={
      closed:'本机 Orca 已退出，通道已停止。重新打开 Orca 后，再点「Orca 互联」。',
      offline:'无法确认原来的设备身份或授权，Orca 通道已停止。请核对设备后重新开启。',
      unreachable:'设备无法直连，Orca 通道已停止。请在 Mac 上线后重新开启。',
      disabled:'已停止 Orca 通道。要收回配对权限，请到 Orca 里撤销授权。',
      interrupted:'Orca 通道已中断。检查两台电脑后，请重新连接。'
    };
    return issues[o.issue]?tip(issues[o.issue],'','circle-alert'):'';
  }
  if(o.issue==='reconnecting')return `<section class="card orca-panel">
    <div class="between orca-header">
      <div class="row grow">${plate('link-2','',18)}<h2>Orca 互联</h2>${tag('等待恢复','blue')}</div>
      ${btn('停止通道','unlink','mesh-orca-stop',p.session,'mini')}
    </div>
  </section>`;
  const mac=p.items.find(n=>n.orcaTarget);
  const step=(windows,live,ready)=>`<div class="orca-line">
    <div class="row grow">${ic(windows?'monitor':'laptop',16)}
      <strong>${windows?'在 Mac 上用 Windows 项目':'在 Windows 上用 Mac 项目'}</strong></div>
    <span class="orca-status ${live?'green':''}">${dot(live?true:ready?null:false)}${live?'已有连接':ready?'等待连接':'等待 Orca 分享'}</span>
    ${btn('配对方法','book-open','mesh-orca-guide',windows?'windows':'mac','mini')}
  </div>`;
  const issue={
    mac:'暂时连不上 Mac 的 Orca。请确认 Mac 已打开 Orca 分享，并允许这台设备访问。',
    local:'请在 Windows 的 Orca 中开启分享，并检查默认端口 6768 是否可用。',
    upgrade:'未能建立 Orca 连接。请检查分享地址、端口及两边的 Orca 版本。'
  }[o.issue];
  return `<section class="card orca-panel">
    <div class="between orca-header">
      <div class="row grow">${plate('link-2','teal',18)}<h2>Orca 互联</h2>
        <span class="cut" title="${esc(mac?.name)}">${esc(mac?.name)}</span>
      </div>
      ${btn('停止通道','unlink','mesh-orca-stop',p.session,'mini')}
    </div>
    ${mac?step(false,o.toMac,true)+(o.shared?step(true,o.fromMac,o.ready):''):''}
    ${issue?tip(issue,'warn','circle-alert'):''}
    <p class="orca-hint">${!mac?'设备状态已变化，请刷新。':o.toMac||o.fromMac?'使用时可最小化 CakeNet，退出会断开通道。项目授权请在 Orca 里管理。':o.shared?'首次使用，按两个方向分别配对。已配对时，直接在 Orca 里打开对方的项目。':'首次使用请点「配对方法」。如需双向连接，请停止通道后重新选择。'}</p>
  </section>`;
}
function orcaChoose(n){
  modal('开启 Orca 互联',`<div class="orca-choose stack">
    <div class="row">${plate('laptop','teal',21)}<div class="pair grow"><strong class="cut">${esc(n.name)}</strong><small>macOS · 设备指纹已核对</small></div></div>
    <p>两边都打开 Orca 并在各自的 CakeNet 启用 Orca 互联。开启后，你可以在这台 Windows 上连接 Mac 的项目。首次使用需要在 Orca 里配对。</p>
    <label class="orca-check">
      <input type="checkbox" id="orca-share">
      <span class="pair grow"><strong>也允许 Mac 访问这台 Windows</strong><small>需要双向操作时勾选。CakeNet 只接受所选 Mac 的连接。</small></span>
    </label>
    ${tip('配对后，对方可以操作项目、终端和任务。Orca 分享还可能开启局域网监听。请只在可信网络上使用。','','shield-check')}
    </div>`,async()=>{
      const share=$('#orca-share').checked;
      const result=await call('mesh/orca-start',{key:n.key,share});
      if(!result)return;
      dlg.close();await orcaUpdate(result);
      if(result.orca?.active)$('.orca-panel')?.scrollIntoView({block:'nearest'});
    },'开启通道');
}
function orcaGuide(windows){
  const host=windows?'Windows':'Mac',client=windows?'Mac':'Windows';
  const address='127.0.0.1:17668';
  modal('在 '+client+' 上用 '+host+' 项目',`<div class="orca-guide stack">
    <div>
      <h3>1　到 ${host} 的 Orca 创建链接</h3>
      <p>进入设置 → Remote Orca Servers（部分版本为 Remote hosts）→ Share this computer，点 Share 或 Manage。选择 <strong>Custom address</strong>，填入下方地址。</p>
      <div class="between orca-address"><code >${esc(address)}</code>${btn('复制地址','copy','mesh-orca-copy',windows?'windows':'mac','mini')}</div>
      <p>两台电脑填写相同的本机地址，分别由各自的 CakeNet 接入对方。</p>
    </div>
    <div><h3>2　到 ${client} 的 Orca 添加服务器</h3>
      <p>在 ${host} 点 Create link，将 Access link 私下传到 ${client}，在 Orca 的 Add server 中粘贴。</p>
      <p>若提示链接指向本机，请确认通道已开启且地址为 <strong>127.0.0.1:17668</strong>，再勾选「I reach this address through an SSH tunnel」。这是 Orca 的本机转发确认，无需安装 SSH。</p>
    </div>
    ${tip('仅限自己的设备。重新配对可能更新旧地址，请先保存工作。撤销授权请到分享端的 Manage。','','shield-check')}
  </div>`,null,'知道了');
}
async function orcaUpdate(result){
  hideAddresses();meshUI.page=result;meshUI.pings.clear();meshUI.at=Date.now();
  data=await call('state');render();watchLink();
}
async function orcaGo(action,key,button){
  const p=meshUI.page;
  if(!p?.embedded||p.state!=='running')throw Error('请先连接 Mac。');
  if(action==='orca-stop'){
    const result=await meshCall('orca-stop',key);
    if(result){await orcaUpdate(result);toast('Orca 通道已停止。已有授权请在 Orca 里管理。')}
    return;
  }
  if(action==='orca-open'){
    const n=p.items.find(n=>n.key===key&&n.platform==='macOS'&&n.routed&&n.online);
    if(!n||p.orca?.active)throw Error('设备状态已变化，请刷新。');
    orcaChoose(n);return;
  }
  const mac=p.items.find(n=>n.orcaTarget);
  if(!mac||!p.orca?.active||p.orca.issue==='reconnecting'||!['mac','windows'].includes(key)||(key==='windows'&&!p.orca.shared))
    throw Error('请关闭提示并刷新通道状态。');
  if(action==='orca-guide'){orcaGuide(key==='windows');return}
  if(action==='orca-copy'){
    if(await call('mesh/orca-address',{key:mac.key,side:key})){
      button.innerHTML=ic('check',16)+'已复制';
      setTimeout(()=>{if(button.isConnected)button.innerHTML=ic('copy',16)+'复制地址'},2400);
    }
  }
}
