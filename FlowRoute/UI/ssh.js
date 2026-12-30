"use strict";

function sshMacs(p){
  return p?.embedded&&p.state==='running'&&p.self?.online&&!p.usesExit
    ?p.items.filter(n=>n.platform==='macOS'&&n.online&&n.routed):[];
}
function sshTime(minutes){
  if(minutes<60)return minutes+' 分钟';
  const h=Math.floor(minutes/60),m=minutes%60;
  return h+' 小时'+(m?' '+m+' 分':'');
}
function sshConflict(p){
  if(!p?.embedded||p.ssh?.active||!sshMacs(p).length)return '';
  switch(p.sshUplink){
    case 'xray':return '检测到 v2rayN 和全局隧道。请先从托盘退出 v2rayN，再重新检查。';
    case 'vpn':return '其他全局 VPN 正在接管网络。请确认可以断开后再重新检查。';
    case 'multiple':return '有多个默认网络。请只保留一个可用的 Wi-Fi 或有线网络，再重新检查。';
    default:return '';
  }
}
function sshPanel(p){
  if(!p.embedded||(p.state!=='running'&&!p.savedSsh))return '';
  const s=p.ssh,macs=sshMacs(p),active=!!s?.active;
  const mac=macs.find(n=>n.sshTarget);
  const saved=p.savedSsh,pending=saved&&!saved.broken&&!saved.mask;
  const conflict=!pending&&sshConflict(p);
  const paused=active&&s.issue==='reconnecting';
  const state=paused?tag('等待恢复','blue'):active?tag(s.count?s.count+' 个连接':'等待 Mac 连接',s.count?'green':'blue'):
    conflict?tag('网络冲突','orange'):saved?tag(saved.broken?'无法读取':pending?'待获取地址':'已保存',saved.broken?'':'blue'):'';
  const messages={
    server:'服务器未回应 SSH。请检查服务器地址、端口 22 和实验室网络权限。',
    local:'本机通道未就绪，请检查网络或重新开启。',
    route:'内网路径已变化，SSH 已停止。请核对当前网络再开启。',
    protection:'网络保护发生变化，SSH 已停止。请先检查代理状态。',
    offline:'无法确认原来的设备身份或授权，SSH 已停止。请核对设备后重新开启。',
    unreachable:'设备无法直连，SSH 已停止。请在 Mac 上线后重新开启。',
    expired:'本次 8 小时授权已结束。如需继续，请重新开启。',
    interrupted:'SSH 已中断，请刷新设备后重新开启。',
    closed:'SSH 通道已关闭。'
  };
  const info=conflict?(saved&&!saved.broken?'命令已保存，暂时无法确认内网路径。':'暂时无法确认内网路径。')
    :paused?'本次授权剩余 '+sshTime(s.minutes):active
    ?(mac?mac.name+' → '+s.target+':22  ·  余 '+sshTime(s.minutes):'设备状态已变化，请刷新')
    :saved?.broken?'请检查当前 Windows 账户，或删除后重新保存。'
    :pending&&!directReady()?'命令已保存。当前代理范围暂停内网查询。'
    :pending?(data.status.active?'只查这台服务器，代理保持开启。':'命令已加密保存。连上内网后获取地址。')
    :saved?saved.mask+':22  ·  '+(macs.length?'已就绪，开启前核对设备和地址。':'等待已配对的 Mac 上线。')
    :macs.length?'让自己的 Mac 通过这台电脑登录一台内网服务器。':'已配对的 Mac 在线后，可以临时访问一台内网服务器。';
  const actions=active
    ?(paused?'':btn('复制 SSH 命令','copy','mesh-ssh-copy',mac?.key||'','mini',!mac))+btn('停止','unlink','mesh-ssh-stop',p.session,'mini')
    :btn(saved?'管理':'保存命令',saved?'settings-2':'square-terminal','mesh-ssh-manage',p.session,'mini')+
      (pending?btn('获取内网地址','refresh-cw','mesh-ssh-lookup',p.session,'mini',!directReady()):
        conflict?btn('重新检查','refresh-cw','mesh-refresh',p.session,'mini'):btn('开启','plus','mesh-ssh-open',p.session,'mini',!directReady()||!macs.length));
  return `<section class="card ssh-panel">
    <div class="ssh-main">
      ${plate('square-terminal',active?'teal':'',18)}
      <div class="grow">
        <div class="row ssh-title"><h2>内网 SSH</h2>
          ${state}
        </div>
        <p class="cut" title="${esc(info)}">${esc(info)}</p>
      </div>
      <div class="actions">${actions}</div>
    </div>
    ${active&&!paused?'<p class="ssh-hint">先在 Mac 的 CakeNet 打开 SSH 入口，再用终端运行命令并核对指纹。命令已带保活设置，包含地址和登录信息，请勿公开。</p>':''}
    ${conflict?tip(conflict,'warn','circle-alert'):messages[s?.issue]?tip(messages[s.issue],'warn','circle-alert'):''}
  </section>`;
}
function sshPrivate(value){
  if(!/^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$/.test(value))return false;
  const [a,b,c,d]=value.split('.').map(Number);
  return b<=255&&c<=255&&d>0&&d<255&&(a===10||a===172&&b>=16&&b<=31||a===192&&b===168);
}
function sshMacSelect(macs){return `<select id="ssh-mac">${macs.length>1?'<option value="">请选择一台 Mac</option>':''}${macs.map((n,i)=>`<option value="${esc(n.key)}">${esc(n.name)}${macs.length>1?' · '+(i+1):''}</option>`).join('')}</select>`}
async function sshStart(request){
  const next=await call('mesh/ssh-start',request);
  if(!next)return;
  dlg.close();await orcaUpdate(next);
  $('.ssh-panel')?.scrollIntoView({block:'nearest'});
  if(next.ssh?.active)toast('SSH 已开启。复制命令后，在选定的 Mac 上连接。');
}
async function sshSetting(p,action,values={}){
  if(!p?.embedded||p.ssh?.active)throw Error('请先停止当前内网 SSH。');
  const next=await call('mesh/ssh-'+action,{key:p.session,profile:p.savedSsh?.key||'',...values});
  if(!next)return;
  if(action==='original'){
    const button=$('[data-go="mesh-ssh-original"]',dlg);
    if(button){
      button.innerHTML=ic('check',16)+'已复制';
      setTimeout(()=>{if(button.isConnected)button.innerHTML=ic('copy',16)+'复制原命令'},2000);
    }
    return;
  }
  if(dlg.open)dlg.close();
  await orcaUpdate(next);
  $('.ssh-panel')?.scrollIntoView({block:'nearest'});
  toast(action==='forget'?'已删除本机 SSH 命令。':action==='save'?'已加密保存。未执行命令。':'已保存内网地址。通道仍处于关闭状态。');
}
function sshManage(p){
  const saved=p.savedSsh;
  if(!saved){
    modal('保存 SSH 命令',`<div class="stack ssh-choose">
      <label class="field"><span>服务器登录命令</span>
        <input id="ssh-raw" type="text" maxlength="512" autocomplete="off" spellcheck="false" placeholder="ssh -C user@ssh.example.org"></label>
      <p>支持 -C、-A、-X、-Y 和默认端口 22。使用域名时，可以等连上内网再获取地址。</p>
      ${tip('仅在当前 Windows 账户加密保存一条命令。不会执行、联网或开启 SSH。请勿粘贴密码或私钥。','','shield-check')}
    </div>`,async()=>{
      const command=$('#ssh-raw').value;
      if(!command.trim())throw Error('请粘贴一条 SSH 登录命令。');
      await sshSetting(p,'save',{command});
    },'加密保存');
    return;
  }
  const lookup=!directReady()?'当前代理范围暂停内网查询。需要同时使用时，请选择「按需代理」并开启「设备直连」。':data.status.active?(saved.mask?'重新获取时，只向确认的内网 DNS 查询这个域名。代理保持开启。':
    '先检查本机缓存。需要查询时，确认后只向内网 DNS 发送这个域名。代理保持开启。'):
    '连接内网后查询域名。核对地址后才会保存。';
  modal('管理 SSH 命令',`<div class="stack ssh-choose">
    ${saved.broken?tip('无法读取原账户保存的命令。确认不再需要后可删除。','warn','circle-alert'):`
    <div class="ssh-stored between"><div class="pair grow"><strong>${saved.mask?esc(saved.mask)+':22':'待获取地址'}</strong>
      <small>当前账户已加密保存${saved.flags?' · -'+esc(saved.flags):''}</small></div>
      ${btn('复制原命令','copy','mesh-ssh-original','','mini')}</div>
    ${saved.domain?`<div class="ssh-resolve"><div class="between"><strong>服务器地址</strong>
      ${btn(saved.mask?'重新获取':'获取内网地址','refresh-cw','mesh-ssh-lookup','','mini',!directReady())}</div>
      <p>${esc(lookup)}</p></div>
      <details class="ssh-manual-address"><summary>手动填写地址（可选）</summary>
        <div class="field"><label for="ssh-pin">管理员确认的内网 IPv4</label>
        <div class="row"><input id="ssh-pin" class="grow" type="text" maxlength="15" inputmode="decimal" autocomplete="off" spellcheck="false" placeholder="例如 192.168.12.34">
        ${btn('保存地址','','mesh-ssh-pin','','mini')}</div></div></details>`:''}
    <p>原命令用于直接登录。通过 CakeNet 连接，请在开启通道后复制 SSH 命令。</p>`}
    ${directReady()&&sshMacs(p).length&&!sshConflict(p)?btn('临时连接其他服务器','plus','mesh-ssh-manual','','plain mini'):''}
  </div>`,null,'完成','primary',`<div class="grow">${btn('删除命令','trash-2','mesh-ssh-forget','','mini plain ssh-remove')}</div>`);
  $('#ssh-pin')?.addEventListener('keydown',event=>{
    if(event.key==='Enter'){
      event.preventDefault();
      $('[data-go="mesh-ssh-pin"]',dlg)?.click();
    }
  });
}
function sshChooseSaved(p){
  const macs=sshMacs(p),saved=p.savedSsh;
  if(!macs.length||p.ssh?.active||!saved?.mask)throw Error('请先获取内网地址并选择在线的 Mac。');
  const flags=saved.flags||'',forward=flags.replace('C','');
  const risk=[flags.includes('A')?'远端可能借用 Mac 的 SSH 身份进行认证。':'',/[XY]/.test(flags)?'远端可能访问 X11 图形会话和输入。':''].join('');
  modal('开启内网 SSH',`<div class="stack ssh-choose">
    <div class="ssh-stored row">${plate('square-terminal','teal',20)}
      <div class="pair grow"><strong>${esc(saved.mask)}:22</strong><small>已保存的命令 · ${flags.includes('C')?'启用压缩':'使用 Mac 登录配置'}</small></div></div>
    <label class="field"><span>允许哪台 Mac 连接</span>
      ${sshMacSelect(macs)}
    </label>
    ${forward?`<label class="orca-check"><input id="ssh-forward" type="checkbox">
      <span class="pair grow"><strong>本次沿用转发选项 -${esc(forward)}</strong><small>默认关闭。${esc(risk)}</small></span></label>`:''}
    ${tip('请核对获准访问的设备和服务器。目标始终走本机内网，授权最长 8 小时。','','shield-check')}
  </div>`,async()=>{
    const key=$('#ssh-mac').value;
    if(!macs.some(n=>n.key===key))throw Error('请选择一台 Mac。');
    await sshStart({key,profile:saved.key,forward:!!$('#ssh-forward')?.checked});
  },'核对并开启');
  $('#ssh-mac').focus();
}
function sshChoose(p){
  const macs=sshMacs(p);
  if(!macs.length||p.ssh?.active)throw Error('请刷新后选择在线的 Mac。');
  modal('开启内网 SSH',`<div class="stack ssh-choose">
    <label class="field"><span>允许哪台 Mac 连接</span>
      ${sshMacSelect(macs)}
    </label>
    <div class="ssh-fields">
      <label class="field"><span>服务器的内网 IPv4</span><input id="ssh-host" type="text" inputmode="decimal" maxlength="15" placeholder="例如 192.168.12.34" autocomplete="off" spellcheck="false"></label>
      <div class="field"><span>SSH 端口</span><span class="ssh-port">22</span></div>
    </div>
    <div class="field"><span>Mac 登录方式</span><div class="ssh-login">
      <select id="ssh-kind" aria-label="登录方式"><option value="user">服务器用户名</option><option value="alias">已有 SSH 别名</option></select>
      <input id="ssh-user" aria-label="服务器用户名或已有 SSH 别名" type="text" maxlength="128" placeholder="选填，默认用 Mac 用户名" autocomplete="off" spellcheck="false">
    </div></div>
    <p id="ssh-about">密钥留在 Mac。若平时用 SSH 别名登录，请选「已有 SSH 别名」沿用原来的密钥配置。</p>
    ${tip('请先确认获准访问。仅此服务器走本机内网，开启代理时也一样。8 小时后自动停止，退出即关闭。','','shield-check')}
  </div>`,async()=>{
    const key=$('#ssh-mac').value,target=$('#ssh-host').value.trim(),login=$('#ssh-user').value.trim();
    const alias=$('#ssh-kind').value==='alias';
    if(!macs.some(n=>n.key===key))throw Error('请选择一台 Mac。');
    if(!sshPrivate(target))throw Error('请填写完整的内网 IPv4 地址，如 192.168.12.34。');
    if(alias&&(!login||/^\d+(\.\d+){3}$/.test(login)))throw Error('请填写 Mac 端 SSH 别名。');
    if(login&&!/^[A-Za-z0-9_][A-Za-z0-9_.+-]{0,127}$/.test(login))throw Error('请检查用户名或别名，勿粘贴密码、密钥或整条命令。');
    await sshStart({key,target,login,alias});
  },'核对并开启');
  $('#ssh-kind').addEventListener('change',()=>{
    const alias=$('#ssh-kind').value==='alias',entry=$('#ssh-user');
    entry.value='';entry.placeholder=alias?'例如 lab-server':'选填，默认用 Mac 用户名';
    $('#ssh-about').textContent=alias?'平时用 ssh lab-server 登录，就填 lab-server。命令将沿用 Mac 的用户名和密钥，不修改原配置。':'密钥留在 Mac。若平时用 SSH 别名登录，请选「已有 SSH 别名」沿用原来的密钥配置。';
    entry.focus();
  });
  if(macs.length>1)$('#ssh-mac').focus();
}
async function sshGo(action,key,button){
  const p=meshUI.page;
  if(action==='manage')return sshManage(p);
  if(action==='manual')return sshChoose(p);
  if(action==='lookup'){
    const label=button.innerHTML;
    button.disabled=true;
    button.textContent='正在获取…';
    try{await sshSetting(p,action)}
    finally{if(button.isConnected){button.innerHTML=label;button.disabled=false}}
    return;
  }
  if(['original','forget'].includes(action))return sshSetting(p,action);
  if(action==='pin'){
    const address=$('#ssh-pin').value.trim();
    if(!sshPrivate(address))throw Error('请填写完整的内网 IPv4 地址。');
    return sshSetting(p,'pin',{address});
  }
  if(action==='stop'){
    const next=await meshCall('ssh-stop',key);
    if(next){await orcaUpdate(next);toast('内网 SSH 已停止。')}
    return;
  }
  if(!p?.embedded||!p.running||!p.self?.online)throw Error('请先连接 Mac。');
  if(action==='open')return p.savedSsh?.mask?sshChooseSaved(p):sshChoose(p);
  if(action==='copy'){
    if(!p.ssh?.active||!sshMacs(p).some(n=>n.sshTarget&&n.key===key))throw Error('请刷新后再复制。');
    if(await meshCall('ssh-command',key)){
      button.innerHTML=ic('check',16)+'已复制';
      toast('请把命令安全地传到选定的 Mac，在终端运行。');
      setTimeout(()=>{if(button.isConnected)button.innerHTML=ic('copy',16)+'复制 SSH 命令'},2300);
    }
  }
}
window.addEventListener('blur',()=>document.querySelector('.ssh-choose')?.classList.add('ssh-private'));
window.addEventListener('focus',()=>document.querySelector('.ssh-choose')?.classList.remove('ssh-private'));
