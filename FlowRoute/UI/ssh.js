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
function sshPanel(p){
  if(!p.embedded||p.state!=='running')return '';
  const s=p.ssh,macs=sshMacs(p),active=!!s?.active;
  const mac=macs.find(n=>n.sshTarget);
  const messages={
    server:'服务器未回应 SSH。请检查服务器地址、端口 22 和实验室网络权限。',
    local:'本机通道未就绪，请检查网络或重新开启。',
    route:'内网路径已变化，SSH 已停止。请核对当前网络再开启。',
    protection:'网络保护发生变化，SSH 已停止。请先检查代理状态。',
    offline:'Mac 已离线或身份发生变化，请刷新后重新开启。',
    expired:'本次 8 小时授权已结束。如需继续，请重新开启。',
    interrupted:'SSH 已中断，请刷新设备后重新开启。',
    closed:'SSH 通道已关闭。'
  };
  const info=active
    ?(mac?mac.name+' → '+s.target+':22  ·  余 '+sshTime(s.minutes):'设备状态已变化，请刷新')
    :macs.length?'让自己的 Mac 通过这台电脑登录一台内网服务器。':'同一账户的 Mac 在线后，可以临时访问一台内网服务器。';
  const actions=active
    ?btn('复制 SSH 命令','copy','mesh-ssh-copy',mac?.key||'','mini',!mac)+btn('停止','unlink','mesh-ssh-stop',p.session,'mini')
    :btn('开启','plus','mesh-ssh-open',p.session,'mini',!macs.length);
  return `<section class="card ssh-panel">
    <div class="ssh-main">
      ${plate('square-terminal',active?'teal':'',18)}
      <div class="grow">
        <div class="row ssh-title"><h2>内网 SSH</h2>
          ${active?tag(s.count?s.count+' 个连接':'等待 Mac 连接',s.count?'green':'blue'):''}
        </div>
        <p class="cut" title="${esc(info)}">${esc(info)}</p>
      </div>
      <div class="actions">${actions}</div>
    </div>
    ${active?'<p class="ssh-hint">在 Mac 终端粘贴命令，首次连接请核对服务器指纹。复制内容包含地址和所填名称。</p>':''}
    ${messages[s?.issue]?tip(messages[s.issue],'warn','circle-alert'):''}
  </section>`;
}
function sshPrivate(value){
  if(!/^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$/.test(value))return false;
  const [a,b,c,d]=value.split('.').map(Number);
  return b<=255&&c<=255&&d>0&&d<255&&(a===10||a===172&&b>=16&&b<=31||a===192&&b===168);
}
function sshChoose(p){
  const macs=sshMacs(p);
  if(!macs.length||p.ssh?.active)throw Error('请刷新后选择在线的 Mac。');
  modal('开启内网 SSH',`<div class="stack ssh-choose">
    <label class="field"><span>允许哪台 Mac 连接</span>
      <select id="ssh-mac">${macs.length>1?'<option value="">请选择一台 Mac</option>':''}${macs.map((n,i)=>`<option value="${esc(n.key)}">${esc(n.name)}${macs.length>1?' · '+(i+1):''}</option>`).join('')}</select>
    </label>
    <div class="ssh-fields">
      <label class="field"><span>服务器的内网 IPv4</span><input id="ssh-host" type="text" inputmode="decimal" maxlength="15" placeholder="例如 192.168.12.34" autocomplete="off" spellcheck="false"></label>
      <div class="field"><span>SSH 端口</span><span class="ssh-port">22</span></div>
    </div>
    <div class="field"><span>Mac 登录方式</span><div class="ssh-login">
      <select id="ssh-kind" aria-label="登录方式"><option value="user">服务器用户名</option><option value="alias">已有 SSH 别名</option></select>
      <input id="ssh-user" aria-label="服务器用户名或已有 SSH 别名" type="text" maxlength="48" placeholder="选填，默认用 Mac 用户名" autocomplete="off" spellcheck="false">
    </div></div>
    <p id="ssh-about">密钥留在 Mac。若平时用 SSH 别名登录，请选「已有 SSH 别名」沿用原来的密钥配置。</p>
    ${tip('请先确认获准访问。仅此服务器走本机内网，开启代理时也一样。8 小时后自动停止，退出即关闭。','','shield-check')}
  </div>`,async()=>{
    const key=$('#ssh-mac').value,target=$('#ssh-host').value.trim(),login=$('#ssh-user').value.trim();
    const alias=$('#ssh-kind').value==='alias';
    if(!macs.some(n=>n.key===key))throw Error('请选择一台 Mac。');
    if(!sshPrivate(target))throw Error('请填写完整的内网 IPv4 地址，如 192.168.12.34。');
    if(alias&&(!login||/^\d+(\.\d+){3}$/.test(login)))throw Error('请填写 Mac 端 SSH 别名。');
    if(login&&!/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,47}$/.test(login))throw Error('请检查用户名或别名，勿粘贴密码、密钥或整条命令。');
    const next=await call('mesh/ssh-start',{key,target,login,alias});
    if(!next)return;
    dlg.close();await orcaUpdate(next);
    $('.ssh-panel')?.scrollIntoView({block:'nearest'});
    if(next.ssh?.active)toast('SSH 已开启。复制命令后，在选定的 Mac 上连接。');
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
  if(action==='stop'){
    const next=await meshCall('ssh-stop',key);
    if(next){await orcaUpdate(next);toast('内网 SSH 已停止。')}
    return;
  }
  if(!p?.embedded||!p.running||!p.self?.online)throw Error('请连接内置 Tailscale。');
  if(action==='open')return sshChoose(p);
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
