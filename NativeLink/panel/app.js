'use strict';
const $=s=>document.getElementById(s);
let token=location.hash.slice(1),state,busy=false,timer,alive=true,managing=false;
history.replaceState(null,'','/');
function message(text){
 clearTimeout(timer);$('note').textContent=text;$('note').hidden=false;
 timer=setTimeout(()=>$('note').hidden=true,5600);
}
function end(text){
 netUI.end();alive=false;token='';sessionStorage.removeItem('session');$('status').className='badge';$('status').textContent='已关闭';
 $('offerNotice').hidden=$('libraryOffer').hidden=true;
 $('hint').textContent=text;$('devices').hidden=$('work').hidden=true;
 $('code').value='';$('relayKey').value='';$('web').close();$('orcaDialog').close();$('remote').replaceChildren();$('local').replaceChildren();$('note').hidden=true;
 document.querySelector('[data-act=quit]').hidden=true;
}
async function post(path,body){
 const res=await fetch(path,{method:'POST',cache:'no-store',redirect:'error',credentials:'omit',
  headers:{'Content-Type':'application/json','Authorization':'Bearer '+token},body:JSON.stringify(body)});
 if(!res.ok){end('控制页已过期。请重新打开 CakeNet。');throw Error('控制页已失效')}
 const data=await res.json();if(!data.ok)throw Error(data.error||'未完成，请检查设备状态和输入。');return data;
}
const run=(op,params={})=>post('/action',{op,self:state?.self,peer:state?.peer,...params});
const label=(tag,text,cls)=>{const el=document.createElement(tag);el.textContent=text;if(cls)el.className=cls;return el};
function button(text,act,id='',disabled=false){
 const b=label('button',text);b.type='button';b.dataset.act=act;b.dataset.id=id;b.disabled=disabled;return b;
}
function drawSites(which,online){
 const box=$(which),host=which==='local';box.replaceChildren();
 const sites=state.view[which].filter(x=>x.kind==='web');
 if(!sites.length)box.append(label('p',host?'还没有共享网站。':online?'对方还没有共享网站。':'连接成功后会显示对方共享的网站。'));
 for(const site of sites){
   const line=label('div','','line site'),open=state.windows.includes(site.id);
   line.append(label('code',site.origin),button(host?'停止共享':open?'关闭窗口':'打开网页',host?'webStop':open?'webClose':'webOpen',site.id,!host&&!open&&!online));box.append(line);
 }
}
function extra(text,caption,op,disabled=false){
 const row=label('div','','line');row.append(label('p',text),button(caption,op,'',disabled));$('extras').append(row);
}
function drawOffer(s,online){
 const t=s.transfer,box=$('libraryOffer');
 const waiting=!!(t&&online&&t.phase==='waiting'&&t.seconds>0);
 $('offerNotice').hidden=!waiting;
 box.hidden=!t;
 if(!t)return;
 const lines={
  waiting:'仅添加新记录，不覆盖已有节点，不切换当前连接。含节点密码和完整订阅网址。请核对发送方指纹。',
  receiving:'正在接收并离线校验，完成后会加密保存在这台 Mac。',
  declining:'正在拒绝…',declined:'已拒绝此次传送。',expired:'请求已过期，请在 Windows 重新发送。',
  busy:'暂时无法合并。请完成当前任务或处理待确认的订阅更新后重试。',
  failed:'无法保存。请检查钥匙串权限和磁盘空间，原有节点库已保留。',
  invalid:'节点库未通过检查。请检查节点、订阅或可用容量，原有节点库已保留。',
  conflict:'同一分组的代理链存在冲突。请在两台电脑上核对前置和落地节点，本次未合并。',
  interrupted:'发送方已取消或连接中断，本次未合并。',
  done:'已合并 · 新增 '+t.added+' 个节点、'+t.newGroups+' 个分组、'+t.newFeeds+' 个订阅。相同节点已跳过。'
 };
 $('offerTitle').textContent=t.phase==='done'?'已接收 Windows 节点与订阅':'来自 Windows 的节点与订阅';
 $('offerCounts').textContent=t.nodes+' 个节点 · '+t.groups+' 个分组 · '+t.feeds+' 个订阅';
 $('offerCounts').hidden=!waiting;
 $('offerTime').hidden=!waiting;$('offerTime').textContent='剩余 '+t.seconds+' 秒';
 $('offerFinger').hidden=!waiting;$('offerFinger').textContent='Windows 指纹  '+s.remoteFinger;
 $('offerResult').textContent=t.phase==='waiting'&&!waiting?'正在确认请求状态…':lines[t.phase]||'请重新发送。';
 $('offerControls').hidden=!waiting;
 $('offerAccept').dataset.id=$('offerDecline').dataset.id=t.id;
 $('offerList').hidden=t.phase!=='done';
}
function draw(s){
 if(state?.paired!==s.paired||state?.view.route!==s.view.route)managing=false;
 state=s;
 const online=['direct','zrok'].includes(s.view.route),active=s.connecting;
 const via=s.view.route==='zrok'?'zrok 中继':'已直连',relay=!!s.relay&&s.relay!=='off';
 const relayHint={starting:'正在建立 zrok 私有通道…',waiting:'等待 Windows。请在两端使用同一个 zrok 账号并开始连接。',authenticating:'正在核对设备指纹…',account:'zrok 拒绝访问，请检查账号令牌。',retry:'中继暂不可达，正在重试。',cleanup:'临时环境待清理。请检查 myzrok.io 中的 CakeNet 环境。'};
 $('relayBox').hidden=!s.paired||active;
 if($('relayBox').hidden){$('relayKey').value='';$('relayBox').open=false}
 $('relayLabel').textContent=relay?'已启用 zrok 备用中继 · 管理':'跨网络连接 · 设置 zrok 备用中继';
 $('relayReset').hidden=!relay;
 $('devices').hidden=false;
  $('linkChoice').textContent=online?via:active?'等待 Windows':s.paired?'已配对':'尚未配对';
 $('status').className='badge'+(online?' live':'');
 $('status').textContent=online?via+' · '+s.view.ms+' ms':active?'等待 Windows':s.paired?'已配对':'尚未配对';
 $('hint').textContent=online?'只开放你选定的服务。两台电脑可以同时访问对方共享的网页。':
  relayHint[s.relay]?relayHint[s.relay]:active?(relay?'正在尝试直连，必要时自动使用 zrok。':'等待 Windows。跨网络时请断开互联后设置 zrok 中继。'):!s.interfaces.length&&!relay?'未找到可用的 Wi-Fi 或网线内网地址。':
  s.paired?(relay?'优先直连，连接不通时自动使用 zrok。':'确认本机地址后开始直连。'):'先粘贴 Windows 的配对码并核对指纹，再将 Mac 配对码交给自己的 Windows。';
 $('finger').textContent=s.finger;
 const nic=$('nic');
 if([...nic.options].map(x=>x.value).join(',')!==s.interfaces.join(',')){
    nic.replaceChildren(...s.interfaces.map(a=>new Option(a,a)));
    if(s.interfaces.includes(s.address))nic.value=s.address;
 }
 nic.disabled=active;
 $('peer').textContent=s.paired?'Windows 指纹  '+s.remoteFinger:'配对码含本机内网地址和公钥，仅交给自己的电脑。';
 $('pair').hidden=s.paired;$('paired').hidden=!s.paired;
 $('identity').hidden=online&&!managing;
 $('manage').hidden=!online;$('manage').textContent=managing?'收起':'管理配对';
 $('manage').setAttribute('aria-expanded',String(!$('identity').hidden));
 $('me').textContent=online?'我的 Windows':'这台 Mac';$('forget').hidden=!s.paired;
 for(const act of ['card','pair'])document.querySelector('[data-act='+act+']').disabled=!nic.value;
 $('toggle').textContent=active?'断开互联':relay?'开始连接':'开始直连';$('toggle').disabled=!active&&!nic.value&&!relay;
 $('work').hidden=!active;$('add').disabled=!online||s.view.local.filter(x=>x.kind==='web').length>=8;
 drawOffer(s,online);
 drawSites('remote',online);drawSites('local',online);
 $('extras').replaceChildren();
 const orca=!!s.orca?.active,ssh=s.sshListening,mac=s.view.local.some(x=>x.kind==='mac');
 extra(orca?'双方 Orca 使用 127.0.0.1:17668 配对。'+(s.orca.shared?'已允许 Windows 连接本机。':'仅访问 Windows。'):'仅连接已配对设备上的 Orca。',orca?'停止 Orca':'启用 Orca',orca?'orcaStop':'orcaStart',!online&&!orca);
 extra(ssh?'入口为 127.0.0.1:2222。请使用 Windows 端复制的 SSH 命令，核对服务器指纹。':'Windows 共享内网 SSH 后，可在本机打开专用入口。',ssh?'停止入口':'打开 SSH 入口',ssh?'sshStop':'sshStart',!ssh&&(!online||!s.view.remote.some(x=>x.kind==='ssh')));
 extra('允许 Windows 登录这台 Mac。需要已在系统中启用「远程登录」。',mac?'停止共享':'共享 Mac 登录',mac?'macStop':'macStart',!mac&&!online);
}
async function act(key,id){
 const address=$('nic').value;
 switch(key){
 case 'libraryAccept':case 'libraryDecline':{
   const t=state.transfer;
   if(!t||t.id!==id||t.phase!=='waiting'||!['direct','zrok'].includes(state.view.route))throw Error('请求已变化，请重新核对。');
   const accept=key==='libraryAccept';
   if(accept&&!confirm('确认接收来自这台 Windows 的节点与订阅？\n'+state.remoteFinger+'\n\n'+t.nodes+' 个节点、'+t.groups+' 个分组、'+t.feeds+' 个订阅。新订阅默认手动更新，合并后不影响当前连接。'))return;
   try{await run(key,{id,enable:accept})}catch{throw Error('请求已失效，请让 Windows 重新发送。')}
   break}
 case 'manage':managing=!managing;draw(state);return;
 case 'quit':
   if(!confirm('退出 CakeNet 并结束全部连接和共享？'))return;
   await run('quit');end('已退出 CakeNet，可以关闭此标签页。');return;
 case 'card':{
   const card=await run('card',{address});
   try{await navigator.clipboard.writeText(card.code);message('已复制 Mac 配对码')}catch{prompt('复制 Mac 配对码',card.code)}
   break}
 case 'pair':{
   const code=$('code').value.trim();$('code').value='';
   if(!code)throw Error('请粘贴 Windows 的配对码。');
   let p;
   try{p=await run('inspect',{code,address})}catch{throw Error('配对码无效，请从另一台 CakeNet 重新复制。')}
   if(!confirm('请在 Windows 上核对指纹\n\n'+p.finger+'\n\n确认一致后，允许这台 Windows 通过 '+address+' 的 TCP 48531 端口连接？暂无共享权限。'))return;
   await run('pair',{address,code,peer:p.peer,self:p.self});
   draw(await run('status'));await run('connect');break}
 case 'relaySave':case 'relayReset':{
   const enable=key==='relaySave',code=enable?$('relayKey').value.trim():'';
   $('relayKey').value='';
   if(enable&&!code)throw Error('请填写 zrok 账号令牌。');
   await run('relay',{enable,code});
   $('relayBox').open=false;message(enable?'已保存。两端都点「开始连接」即可。':'已移除本机令牌');break}
 case 'connect':
   if(state.connecting){
     if(confirm('断开并停止全部临时共享？配对关系会保留。'))await run('disconnect');
   }else{
     if(address&&address!==state.address)await run('address',{address});
     await run('connect');
   }break;
 case 'forget':
   if(confirm('解除配对并停止所有共享？再次连接需要重新核对两台设备的指纹。'))await run('forget');break;
 case 'add':$('siteError').textContent='';$('web').showModal();$('url').focus();return;
 case 'cancel':$('web').close();return;
 case 'share':{
   let p;
   try{
      const origin=$('url').value.trim(),target=$('ip').value.trim();
      const {dns}=await run('resolver',{origin,target});
      if(dns&&!confirm('仅向本机内网 DNS '+dns+' 查询 '+origin+' 的主机名？\n\n内网管理员可能看到这个域名。确认地址前不会共享。'))return;
      p=await run('resolve',{origin,target,resolver:dns});
   }catch{
      throw Error('请检查网站地址、内网连接和端口。若内网 DNS 不可用，可手动指定确认过的内网地址。')
   }
   if(!confirm('只允许已配对的 Windows 访问\n'+p.origin+'\n内网地址  '+p.target+'\n\n包含此站点下全部路径，最多 8 小时。请确认拥有共享权限。'+(p.origin.startsWith('http:')?'\n\n本机与网站之间是明文 HTTP。请勿提交敏感信息。':'')))return;
   await run('webStart',{origin:p.origin,target:p.target,enable:true});$('web').close();message('已共享，Windows 端可以打开');break}
 case 'webOpen':{
   const item=state.view.remote.find(x=>x.id===id&&x.kind==='web');if(!item)return;
   if(!confirm('在独立浏览窗口打开 '+item.origin+' ？\n\n请核对地址和证书。访问入口仅限本机，仅允许此浏览器进程和它的网络组件连接。'+(item.origin.startsWith('http:')?'\n此网站使用明文 HTTP，不要填写敏感信息。':'')))return;
   try{await run(key,{id})}catch{throw Error('无法打开。请确认站点仍被共享，且「应用程序」中已安装受信任的 Chrome、Edge、Brave 或 Chromium。')}break}
 case 'orcaStart':$('allowOrca').checked=false;$('orcaDialog').showModal();return;
 case 'orcaCancel':$('orcaDialog').close();return;
 case 'orcaConfirm':{
   const enable=$('allowOrca').checked;
   $('orcaDialog').close();
   let outcome;
   try{outcome=await run("orcaStart",{enable})}catch{throw Error('请检查连接后再试。')}
   if(!outcome.started)throw Error(outcome.reason==='busy'?'本机 17668 端口正忙，请先关闭重复的连接。':'请打开官方 Orca 桌面版并检查默认端口 6768。');break}
 case 'sshStart':case 'macStart':
   if(confirm(key==='sshStart'?'在 127.0.0.1:2222 临时接收本机系统 SSH 客户端的连接？':'允许已配对的 Windows 连接 Mac 的 SSH 登录服务？请先确认有权使用，最长 8 小时。'))await run(key,{enable:true});break;
 case 'webClose':case 'webStop':case 'macStop':case 'sshStop':case 'orcaStop':await run(key,{id});break;
 }
}
$('web').addEventListener('close',()=>{$('url').value=$('ip').value=$('siteError').textContent=''});
document.addEventListener('click',async e=>{
 const b=e.target.closest('button[data-act]');if(!b||b.disabled||busy||!alive)return;
 busy=true;
 try{await act(b.dataset.act,b.dataset.id);if(alive)draw(await run('status'))}
 catch(e){if(alive){const text=e.name==='TypeError'?'无法连接本机 CakeNet，请重新打开应用。':e.message;
   if($('web').open)$('siteError').textContent=text;else message(text)}}
 finally{busy=false}
});
$('relayBox').addEventListener('toggle',()=>{if(!$('relayBox').open)$('relayKey').value=''});
async function start(){
 try{
   if(token){
     token=(await post('/session',{})).token;sessionStorage.setItem('session',token);
   }else token=sessionStorage.getItem('session');
   draw(await run('status'));
   await netUI.start();
   setInterval(async()=>{if(!alive||busy||$('web').open||$('orcaDialog').open||document.hidden)return;
      busy=true;try{draw(await run('status'))}catch{end('请重新打开 CakeNet。')}finally{busy=false}
   },3000);
 }catch{end('请在 Mac 上重新打开 CakeNet。')}
}
start();
