'use strict';
const netUI=(()=>{
 let model={nodes:[],groups:[],packs:[],state:'off'},loaded=false,active=false,saving=false,tab='home',pane='list';
 let sort=0,stars=false,addresses=null,filterMatches=[],batch=false,page=0,selected=new Set(),seq=0,revision=0;
 let frozen=null,inflight=null,chain=Promise.resolve(),lastJob='',pendingSort=false,lookupTimer,checking=0,tick;
 const size=9,el=(tag,s='',cls='')=>{const x=document.createElement(tag);x.textContent=s;if(cls)x.className=cls;return x};
 const all=q=>[...document.querySelectorAll(q)],one=q=>document.querySelector(q);
 const press=(b,val)=>b.setAttribute('aria-pressed',String(val));
 const set=(id,s)=>$(id).textContent=s;
 const names={proxy:'走节点',local:'走本地',deny:'阻止',system:'本机网络'},kinds={app:'应用',domain:'域名',ip:'IP 或网段'};
 const pretty=v=>({socks:'SOCKS5',shadowsocks:'SS',vmess:'VMess',vless:'VLESS',trojan:'Trojan',http:'HTTP'})[v]||v;
 const jobNames={connection:'更新连接参数',import:'导入并检查节点',database:'只读导入 v2rayN',manual:'添加节点',replace:'替换节点',choose:'校验所选节点',validate:'检查节点',copy:'复制链接',refresh:'更新订阅',probe:'测试节点延迟',pick:'选择 Mac 应用'};
 const req=(op,fields={})=>post('/network',{op,revision,...fields});
 const node=id=>model.nodes.find(n=>n.id===id),group=id=>model.groups.find(g=>g.id===id);
 const blocked=()=>!loaded||model.state!=='off'||!!model.job||!!model.pending;
 const btn=(text,action,id,cls='',idle=false)=>{
  const b=el('button',text,cls);b.type='button';b.dataset.do=action;
  if(id!==undefined)b.dataset.id=id;
  if(idle){b.dataset.idle='';b.disabled=blocked()}
  return b;
 };
 const tog=(on,label,action,id)=>{const b=el('input');b.type='checkbox';b.checked=on;b.setAttribute('role','switch');b.setAttribute('aria-label',label);b.dataset.switch=action;b.dataset.id=id;b.dataset.idle='';b.disabled=blocked();return b};
 function navigate(id){
  const b=one('nav button[data-page="'+id+'"]');if(!b)return;
  $('note').hidden=true;tab=id;sessionStorage.setItem('tab',id);
  for(const item of all('[data-panel]'))item.hidden=item.dataset.panel!==id;
  for(const item of all('nav button'))if(b===item)item.setAttribute('aria-current','page');else item.removeAttribute('aria-current');
  document.title='CakeNet · '+b.textContent;
  if(id!=='nodes')hideAddresses();
  window.scrollTo(0,0);
 }
 function options(id,items,initial){
  const b=$(id),v=initial??(b.options.length?b.value:items[0]?.[0]);
  b.replaceChildren(...items.map(([value,name])=>new Option(name,value)));
  if(items.some(i=>i[0]===v))b.value=v;
 }
 function groupOptions(){return [['','未分组'],...model.groups.filter(g=>!g.subscription).map(g=>[g.id,g.name])]}
 function hideAddresses(){if($('links')){$('links').classList.remove('plain');$('revealLinks').checked=false}if(addresses){addresses=null;drawRows()}}
 function changePane(id){
  pane=id;$('nodePane').hidden=id!=='list';$('groupPane').hidden=id==='list';$('probe').hidden=id!=='list';$('refreshAll').hidden=id==='list';
  press($('showList'),id==='list');press($('showGroups'),id!=='list');
  if(id==='groups')hideAddresses();
 }
 function sheet(title,markup,buttons=[]){
  set('sheetTitle',title);$('sheetError').hidden=true;
  // All HTML passed here is fixed markup. Imported strings go to text or value only.
  $('sheetBody').innerHTML=markup;
  $('sheetActions').replaceChildren(...buttons);
  if(!$('sheet').open)$('sheet').showModal();
  $('sheet').scrollTop=0;
 }
 const close=()=>$('sheet').close();
 function warn(s){
  if($('sheet').open){set('sheetError',s);$('sheetError').hidden=false;$('sheetError').scrollIntoView({block:'nearest'})}
  else message(s);
 }
 function status(){
  const p=model.policy,locked=model.state!=='off',mode=p.Selective?'按需代理':'全部代理';
  const choice=node(model.selected);
  const text={off:'代理已关闭',starting:'正在开启',on:'代理已开启',paused:'转发已暂停',stopping:'正在关闭'}[model.state];
  const hint=locked?model.state==='on'?(p.Selective?'按分流规则连接，常规 DNS 经节点加密查询。':'公网连接由当前节点处理，设备互联已暂停。'):model.message:
   model.message||(choice?'已选好节点，开启后才会改变这台 Mac 的网络。':'当前网络由 macOS 管理。' + (model.nodes.length?'请先选用节点。':'支持订阅、分享链接和 v2rayN 导入。'));
  set('powerState',text);set('powerHint',hint);set('modeChoice',mode+(p.Selective&&p.LocalLink?' · 允许设备直连':''));set('modeTag',mode);
  set('asideState',text);set('ipState',locked?mode+' · '+text:text);
  $('powerCard').dataset.state=model.state;
  $('asideState').className='badge'+(model.state==='on'?' live':model.state==='paused'?' error':'');
  set('powerLabel',model.state==='starting'?'取消开启':locked?'关闭代理':choice?'开启代理':model.nodes.length?'选择节点':'添加节点');
  $('power').disabled=(!locked&&blocked())||model.state==='stopping';
  set('nodeChoice',choice?choice.name:'尚未选择');
  set('ipHint',model.state==='on'&&!p.Selective?'先查看出口是否符合预期，再分别检查 DNS、IPv6 和 WebRTC。':'当前检测可能显示本地公网地址。检查代理节点时，建议使用全部代理。');
  all('.locked').forEach(b=>b.hidden=!locked);
  all('[data-idle]').forEach(b=>b.disabled=blocked());
  $('probe').disabled=blocked()||!model.nodes.length;
  $('refreshAll').disabled=blocked()||!model.groups.some(g=>g.subscription&&!g.disabled);
  $('job').hidden=!model.job;
  if(model.job){
   set('jobLabel',(jobNames[model.job]||'处理中')+(model.total?' · '+model.done+' / '+model.total:'…'));
   if(model.total){$('progress').max=model.total;$('progress').value=model.done}else $('progress').removeAttribute('value');
  }
  $('pending').hidden=!model.pending;set('reviewText',model.pending||'');
 }
 function update(next){
  const changed=next.revision!==revision;
  if(lastJob==='probe'&&next.job!=='probe')frozen=null;
  if(lastJob==='probe'&&next.job!=='probe'&&pendingSort){
   if(next.notice?.includes('测试通过')){sort=1;page=0}
   pendingSort=false;
  }
  if(next.sequence!==seq){
   if(next.picked&&lastJob==='pick'&&$('ruleValue'))$('ruleValue').value=next.picked;
   if(next.notice&&(loaded||next.job))warn(next.notice);
   seq=next.sequence;
  }
  const before=lastJob;lastJob=next.job;
  model={...model,pending:'',...next};revision=next.revision;loaded=true;
  if(changed||before!==lastJob){
   options('filterGroup',[['*','全部分组'],['','未分组'],...model.groups.map(g=>[g.id,g.name])]);
   options('filterType',[['','全部协议'],...[...new Set(model.nodes.map(n=>n.protocol))].sort().map(k=>[k,pretty(k)])]);
   if(before!=='probe'&&lastJob!=='probe'){selected.clear();addresses=null}
   drawRows();drawGroups();drawRules();drawPrefs();
  }
  status();
 }
 async function refresh(){
  const r=await req('view');
  if(alive)update(r);
 }
 async function act(op,fields={},dismiss=true){
  const data=await req(op,fields);
  if(dismiss&&$('sheet').open)close();
  if(data.result)message(data.result);
  await refresh();return data;
 }
 const readGroup=n=>group(n.group)?.name||'未分组';
 function filtered(){
  const f=$('filterGroup').value,t=$('filterType').value,q=$('search').value.trim().toLowerCase();
  const a=model.nodes.filter(n=>(!stars||n.favorite)&&(f==='*'||n.group===f)&&(!t||n.protocol===t)&&
   (!q||n.name.toLowerCase().includes(q)||readGroup(n).toLowerCase().includes(q)||filterMatches.includes(n.id)));
  if(frozen)a.sort((a,b)=>frozen.get(a.id)-frozen.get(b.id));
  else if(sort)a.sort((a,b)=>a.ms>0&&b.ms>0?sort*(a.ms-b.ms):Number(b.ms>0)-Number(a.ms>0));
  return a;
 }
 function resetFilters(){
  clearTimeout(lookupTimer);checking++;
  $('search').value='';$('filterGroup').value='*';$('filterType').value='';stars=false;page=0;batch=false;selected.clear();filterMatches=[];
 }
 function mark(){
  const items=filtered();const count=items.filter(n=>selected.has(n.id)).length;
  $('pickAll').checked=items.length>0&&count===items.length;$('pickAll').indeterminate=count>0&&count<items.length;
  set('pickedCount','已选 '+selected.size);
 }
 function drawRows(){
  const a=filtered(),pages=Math.max(1,Math.ceil(a.length/size));page=Math.min(pages-1,Math.max(page,0));
  $('paging').hidden=pages===1;set('pageNo',(page+1)+' / '+pages);
  one('[data-do=next]').disabled=page>=pages-1;one('[data-do=prev]').disabled=page===0;
  set('nodeCount',a.length===model.nodes.length?a.length+' 个节点':a.length+' / '+model.nodes.length+' 个节点');
  set('latency','延迟 '+(sort===1?'↑':sort===-1?'↓':'↕'));$('latency').disabled=model.job==='probe';
  press(one('[data-do=stars]'),stars);press(one('[data-do=reveal]'),!!addresses);
  one('[data-do=reveal]').textContent=addresses?'隐藏地址':'显示地址';one('[data-do=batch]').textContent=batch?'退出管理':'批量管理';$('batchBar').hidden=!batch;
  const list=$('nodeList');list.replaceChildren();
  if(!a.length)list.append(el('div',model.nodes.length?'没有匹配的节点':'还没有节点。点击右上角「添加节点」，或到订阅与分组添加订阅。','empty'));
  for(const n of a.slice(page*size,page*size+size)){
   const row=el('div','','row');
   if(batch){
    const box=el('input');box.type='checkbox';box.dataset.pick=n.id;box.checked=selected.has(n.id);box.setAttribute('aria-label','选择 '+n.name);row.append(box);
   }else{
    const star=btn(n.favorite?'★':'☆','favorite',n.id,'star text',true);press(star,n.favorite);star.setAttribute('aria-label','收藏 '+n.name);row.append(star);
   }
   const title=btn(n.name,'node',n.id,'nodeName');
   title.title=n.name;
   title.append(el('small',addresses?.[n.id]||n.issue||readGroup(n)+(n.hops>1?' · '+n.hops+' 跳':'')));
   const speed=btn(n.ms>0?n.ms+' ms':n.ms<0?'未通过':'未测试','single',n.id,'text'+(n.ms>0?' fast':''),true);
   speed.title='测试这个节点';
   row.append(title,el('small',pretty(n.protocol),'protocol'),speed,n.id===model.selected?el('span','已选用','badge live'):
     n.issue?el('small','不可用'):btn('选用','choose',n.id,'',true));
   list.append(row);
  }
  if(batch)mark();
 }
 function drawGroups(){
  const b=$('groupList');b.replaceChildren();
  if(!model.groups.length)b.append(el('section','添加 HTTPS 订阅后点「更新」。网址留空可创建手动分组。','empty'));
  for(const g of model.groups){
   const section=el('section'),row=el('div','','line'),title=el('h2',g.name,'group-title');
   row.append(title,btn('编辑','editGroup',g.id,'text',true));if(g.subscription)row.append(btn('更新','refresh',g.id,'',true));
   const n=model.nodes.filter(n=>n.group===g.id).length;
   let detail=n+' 个节点 · '+(g.subscription?'HTTPS 订阅':'手动分组');
   if(g.subscription)detail+=' · '+(g.updated?'上次更新 '+new Date(g.updated*1000).toLocaleString():'尚未更新')+(g.disabled?' · 已暂停批量和自动更新':g.hours?' · 每 '+g.hours+' 小时更新':'');
   if(g.previous||g.next)detail+=' · 已设置代理链';
   section.append(row,el('small',detail));
   if(g.usage.Total>0||g.usage.Expires>0){
    const gb=v=>(v/1073741824).toFixed(2)+' GB';
    section.append(el('small',(g.usage.Total?'已用 '+gb(g.usage.Used)+' / '+gb(g.usage.Total)+'  ':'')+(g.usage.Expires?'到期 '+new Date(g.usage.Expires*1000).toLocaleDateString():'')));
   }
   if(g.failed)section.append(el('small','未能更新，原列表已保留。请检查网络、订阅或返回内容。','danger'));
   b.append(section);
  }
 }
 function drawRules(){
  const p=model.policy;
  options('scene',model.scenes.map(s=>[s.id,s.name]),model.scenes[0].id);
  press(one('[data-do=strict]'),!p.Selective);press(one('[data-do=selective]'),p.Selective);
  $('splitPanel').hidden=!p.Selective;$('localLink').checked=p.LocalLink;
  const b=$('presets');b.replaceChildren();
  for(const g of model.packs){
   const row=el('div','','preset'),info=btn(g.Name,'pack',g.ID);
   info.append(el('small',g.Apps?.length?g.Apps.length+' 个应用标识':g.Domains.length+' 个域名'));
   row.append(info,tog(p.Groups?.includes(g.ID)||false,g.Name,'preset',g.ID));b.append(row);
  }
  const rules=$('rulesList');rules.replaceChildren();
  const list=el('section');rules.append(list);
  const rows=(p.Selective?p.Split:p.Strict)||[];
  if(!rows.length)list.append(el('div',p.Selective?'按应用、域名或 IP 网段单独指定出口。':'可添加需要阻止的应用、域名或 IP 网段。','empty'));
  rows.forEach((r,i)=>{
   const row=el('div','','line ruleLine'),name=btn(r.Value,'editRule',i,'ruleName',true);
   name.append(el('small',kinds[r.Kind]+' · '+names[r.Exit]));row.append(name,tog(!r.Disabled,r.Value,'rule',i));list.append(row);
  });
 }
 const sites=[
  ['IPCheck.ing','查看出口、地区与运营商','https://ipcheck.ing/'],
  ['DNSLeakTest','检查浏览器使用的 DNS 解析服务','https://www.dnsleaktest.com/'],
  ['Test-IPv6','核实是否仍有公网 IPv6 出口','https://test-ipv6.com/'],
  ['BrowserLeaks','检查 WebRTC 暴露的地址','https://browserleaks.com/webrtc'],
  ['Ping0','参考 IP 类型和信誉','https://ping0.cc/'],
  ['IPQualityScore','交叉检查代理识别结果','https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test']
 ];
 function tests(){
  for(const [title,detail,url] of sites){
   const s=el('section','','test'),link=el('a','默认浏览器 ↗'),line=el('div','','line');
   link.href=url;link.target='_blank';link.rel='noopener noreferrer';link.dataset.test='1';
   line.append(btn('独立检测','private',title,'text'),link);
   s.append(el('h2',title),el('small',detail),line);$('tests').append(s);
  }
 }
 function methods(){
  sheet('添加节点','<div class="methods" id="methods"></div><small>只在本机加密保存。请使用可信来源的节点，切勿将凭据发给他人。</small>');
  for(const [id,title,detail] of [['newGroup','订阅网址','添加 HTTPS 订阅'],['links','分享链接','粘贴多行或选择文件'],['database','v2rayN','只读导入 guiNDB.db'],['manual','手动添加','填写节点连接参数']]){
   const b=btn('',id);b.append(el('strong',title),el('small',detail));$('methods').append(b);
  }
 }
 function links(id=''){
  sheet(id?'替换节点':'导入分享链接',`<p>支持 VMess、VLESS、Trojan、Shadowsocks 和 SOCKS5。只接收分享链接或 Base64 列表，最多 5 MB。</p>
   <label>节点链接<textarea autocomplete="off" id="links" rows="5" spellcheck="false" autocapitalize="off" placeholder="每行一个链接"></textarea></label><label class="check"><input type="checkbox" id="revealLinks">临时显示分享链接</label>
   <label id="fileLabel">或选择文本文件<input id="nodeFile" type="file" accept=".txt,.conf,text/plain"></label>
   <label id="toGroup">保存到<select id="destGroup"></select></label>`,[btn(id?'替换':'检查并导入','saveLinks',id,'solid')]);
  $('toGroup').hidden=$('fileLabel').hidden=!!id;options('destGroup',groupOptions());
 }
 function manual(){
  sheet('手动添加',`<label>节点名称<input id="mName" maxlength="110" autocomplete="off"></label>
  <div class="pair-fields"><label>协议<select id="mProtocol"></select></label><label>保存到<select id="destGroup"></select></label></div>
  <div class="pair-fields"><label>服务器<input id="mHost" autocomplete="off" spellcheck="false" placeholder="服务器域名或 IP"></label><label>端口<input type="number" id="mPort" min="1" max="65535" value="443"></label></div>
  <div class="pair-fields"><label id="mUserLabel">用户名<input id="mUser" autocomplete="off"></label><label><span id="mSecretLabel">密码或 UUID</span><input id="mSecret" type="password" autocomplete="new-password"></label></div>
  <label id="mCipherLabel">加密方式<input id="mCipher" placeholder="例如 aes-256-gcm" autocomplete="off"></label>
  <details><summary>传输与安全</summary><div class="pair-fields">
  <label>传输<select id="mNetwork"><option value="raw">TCP</option><option value="ws">WebSocket</option><option value="grpc">gRPC</option><option value="xhttp">XHTTP</option><option value="httpupgrade">HTTPUpgrade</option></select></label>
  <label>安全<select id="mSecurity"><option value="none">无额外 TLS</option><option value="tls">TLS</option><option value="reality">REALITY</option></select></label></div>
  <label>SNI<input id="mSNI" autocomplete="off"></label>
  <label>Host 或 gRPC Authority<input id="mHeaderHost" autocomplete="off"></label>
  <label>路径或服务名<input id="mPath" autocomplete="off"></label>
  <label>Flow<input id="mFlow"></label><label>指纹<input id="mFP"></label>
  <label>REALITY 公钥<input id="mPublicKey" autocomplete="off"></label>
  <label>Short ID<input id="mShortID" autocomplete="off"></label>
  <label>ALPN<input id="mALPN" placeholder="用英文逗号分隔"></label>
  </details>`,[btn('检查并保存','saveManual','','solid')]);
  options('mProtocol',['vless','vmess','trojan','shadowsocks','socks','http'].map(v=>[v,pretty(v)]));options('destGroup',groupOptions());manualChange();
 }
 function manualChange(){
  const p=$('mProtocol').value;
  $('mUserLabel').hidden=!['socks','http'].includes(p);
  $('mCipherLabel').hidden=!['vmess','shadowsocks'].includes(p);
  $('mCipher').value=p==='vmess'?'auto':'';
  $('mSecurity').value=p==='trojan'?'tls':'none';
  set('mSecretLabel',['vmess','vless'].includes(p)?'UUID':'密码');
 }
 function editNode(n){
  const manual=!group(n.group)?.subscription;
  sheet('节点详情',`<p id="nodeMeta"></p><label>本地别名<input id="alias" autocomplete="off" maxlength="110" placeholder="留空恢复原名"></label><div class="line" id="nodeActions"></div>`,
    [btn('删除','remove',n.id,'danger',true),btn('保存别名','alias',n.id,'solid',true)]);
  set('nodeMeta',pretty(n.protocol)+' · '+n.network+' · '+n.security+' · '+readGroup(n)+(n.issue?' · '+n.issue:''));
  $('alias').value=n.name;
  const list=$('nodeActions');
  for(const [k,caption] of [['validate','校验配置'],['single','测试连接'],['copy','复制链接'],['connection','编辑连接'],['replace','替换链接'],['move','移到分组']]){
   if(!manual&&['connection','replace','move'].includes(k)||n.protocol==='http'&&k==='copy')continue;
   list.append(btn(caption,k,n.id,'',true));
  }
 }
 function editGroup(g){
  const buttons=[btn('保存','saveGroup',g?.id||'','solid')];
  if(g)buttons.unshift(btn('删除分组','dropGroup',g.id,'danger'));
  sheet(g?'编辑分组':'添加分组',`<label>分组名称<input id="gName" maxlength="110" placeholder="我的订阅" autocomplete="off"></label>
   <label>HTTPS 订阅地址<input type="password" id="gURL" autocomplete="new-password" placeholder="留空创建手动分组" spellcheck="false"></label>
   <label class="check" id="removeURLLabel"><input type="checkbox" id="removeURL">移除订阅地址，保留为手动分组</label>
   <label class="check"><input type="checkbox" id="updateNow">保存后立即更新订阅</label>
   <details><summary>自动更新和代理链</summary>
   <label>更新间隔（小时，0 为手动）<input type="number" min="0" max="720" id="gHours"></label>
   <label class="check"><input type="checkbox" id="gDisabled">暂停自动和批量更新</label>
   <label class="check"><input type="checkbox" id="viaNode">通过所选节点更新</label>
   <label>User-Agent<input id="gAgent" autocomplete="off" placeholder="默认 v2rayN/7.22.7"></label>
   <label class="check" id="removeAgentLabel"><input type="checkbox" id="removeAgent">恢复默认 User-Agent</label>
   <div class="pair-fields"><label>前置节点<select id="previous"></select></label><label>落地节点<select id="nextHop"></select></label></div>
   <small>只能选用其他未设置代理链的分组中的节点。自动更新仅在代理关闭且应用空闲时运行。</small>
   </details>`,buttons);
  $('gName').value=g?.name||'';$('gHours').value=g?.hours||0;$('gDisabled').checked=!!g?.disabled;$('viaNode').checked=!!g?.viaNode;
  $('removeURLLabel').hidden=!g?.subscription;$('removeAgentLabel').hidden=!g?.customAgent;
  if(g?.subscription)$('gURL').placeholder='已加密保存，留空保持原值';
  if(g?.customAgent)$('gAgent').placeholder='留空保持原值';
  $('updateNow').checked=!g;
  const hops=[['','无'],...model.nodes.filter(n=>n.group!==g?.id&&n.hops===1).map(n=>[n.id,n.name+' · '+readGroup(n)])];
  options('previous',hops,g?.previous);options('nextHop',hops,g?.next);
 }
 function drawPrefs(){
  const holder=$('icons');holder.replaceChildren();
  for(const [id,name] of [['Ink','墨白'],['Cedar','松影'],['Clay','陶杏'],['Classic','经典蓝']]){
   const b=btn(name,'icon',id,'',true),img=el('img');
   img.src=id==='Ink'?'/cake.svg':'/'+id.toLowerCase()+'.svg';img.alt='';b.prepend(img);press(b,id===model.icon);
   if(id===model.icon){one('header img').src=img.src;one('link[rel=icon]').href=img.src}
   holder.append(b);
  }
 }
 function sceneForm(isNew){
  const buttons=[btn(isNew?'创建并切换':'保存',isNew?'newScene':'renameScene','','solid')];
  if(!isNew&&model.scenes.length>1)buttons.unshift(btn('删除场景','dropScene','','danger'));
  sheet(isNew?'新建场景':'管理当前场景','<label>场景名称<input id="sceneName" autocomplete="off" maxlength="30"></label><label id="sceneCopy">初始规则<select id="copyFrom"></select></label><small>场景分别保存分流范围、预设、规则和设备直连选项。所有场景共用节点库。</small>',buttons);
  $('sceneCopy').hidden=!isNew;$('sceneName').value=isNew?'':model.scenes[0].name;
  options('copyFrom',[['','空白场景'],...model.scenes.map(s=>[s.id,'复制「'+s.name+'」'])]);
 }
 async function editConnection(id){
  const v=await req('details',{id,confirm:true}),n=node(id);
  sheet('编辑连接','<small>保留原凭据时请留空。更换服务器、端口、SNI 或用户名时需要重新填写认证信息。</small><label>服务器<input id="newHost" autocomplete="off" spellcheck="false"></label><label>端口<input id="newPort" type="number" min="1" max="65535"></label><label id="editSNI">SNI<input id="newSNI" autocomplete="off"></label><label id="editCipher">加密方式<input id="newCipher"></label><label id="editUser">用户名<input autocomplete="off" id="newUser"></label><label>新密码或 UUID<input type="password" id="newPassword" autocomplete="new-password"></label><label id="editAuth" class="check"><input type="checkbox" id="clearAuth">移除原用户名和密码</label>',[btn('校验并保存','updateNode',id,'solid')]);
  $('newHost').value=v.host;$('newPort').value=v.port;$('newCipher').value=v.cipher;$('newSNI').value=v.sni;
  $('editSNI').hidden=n.security==='none';$('editCipher').hidden=!['vmess','shadowsocks'].includes(n.protocol);
  $('editUser').hidden=!['http','socks'].includes(n.protocol);$('editAuth').hidden=$('editUser').hidden||!v.auth;
 }
 const rules=()=>model.policy.Selective?model.policy.Split:model.policy.Strict;
 function ruleForm(i=-1){
  const r=rules()?.[i],buttons=[btn('保存','saveRule',i,'solid')];
  if(r)buttons.unshift(btn('删除','dropRule',i,'danger'));
  sheet(r?'编辑规则':'添加规则',`<div class="pair-fields"><label>匹配对象<select id="ruleKind"></select></label><label>怎么连接<select id="ruleExit"></select></label></div>
  <label>匹配值<input id="ruleValue" autocomplete="off" spellcheck="false"></label><button id="pickApp" data-do="pick">从 Mac 选择应用…</button><small id="ruleHelp"></small>`,buttons);
  options('ruleKind',Object.entries(kinds),r?.Kind||'domain');
  options('ruleExit',Object.entries(names).filter(([k])=>k!=='system'&&(model.policy.Selective||k==='deny')),r?.Exit);
  $('ruleValue').value=r?.Value||'';ruleChange();
 }
 function ruleChange(){
  const kind=$('ruleKind').value;
  $('pickApp').hidden=kind!=='app';
  $('ruleValue').placeholder={domain:'example.com 或 *.example.com',app:'Orca 或 /Applications/Orca.app',ip:'203.0.113.0/24'}[kind];
  set('ruleHelp',{domain:'域名只匹配自身。*.example.com 只匹配它的子域名。',app:'选择 .app 可匹配包内辅助程序。手填进程名时区分大小写。',ip:'输入 IPv4 地址或 CIDR 网段。'}[kind]);
 }
 const value=id=>$(id).value.trim(),checked=id=>$(id).checked;
 function saveManual(){
  const spec={};
  for(const k of ['Protocol','Host','User','Network','Security','SNI','HeaderHost','Flow','FP','PublicKey','ShortID','Cipher','ALPN','Path'])spec[k]=value('m'+k);
  spec.Port=+$('mPort').value;spec.Secret=$('mSecret').value;
  if(spec.Network==='grpc'){spec.Authority=spec.HeaderHost;spec.HeaderHost=''}
  if($('mUserLabel').hidden)spec.User='';
  if(!spec.Host||!Number.isInteger(spec.Port)||spec.Port<1||spec.Port>65535)throw Error('请填写服务器和有效端口。');
  if(!['http','socks'].includes(spec.Protocol)&&!spec.Secret)throw Error('请填写密码或 UUID。');
  if(spec.Protocol==='shadowsocks'&&!spec.Cipher)throw Error('请填写加密方式。');
  return act('manual',{name:value('mName'),group:value('destGroup'),spec});
 }
 async function saveGroup(id){
  const url=value('gURL'),hours=Number(value('gHours')),removeURL=checked('removeURL'),now=checked('updateNow')&&!removeURL&&(url||group(id)?.subscription);
  if(!value('gName'))throw Error('请输入分组名称。');
  if(!Number.isInteger(hours)||hours<0||hours>720)throw Error('间隔应为 0 至 720 的整数。');
  if(hours&&!confirm('允许代理关闭、应用空闲时，每 '+hours+' 小时访问一次该订阅服务器？'))return;
  if(now&&!confirm('保存后立即访问该 HTTPS 订阅服务器并更新节点？'))return;
  const data=await act('group',{id,url,name:value('gName'),removeURL,hours,agent:value('gAgent'),remove:checked('removeAgent'),viaNode:checked('viaNode'),disabled:checked('gDisabled'),previous:value('previous'),next:value('nextHop'),confirm:true});
  changePane('groups');navigate('nodes');
  if(now)await act('refresh',{id:data.id,confirm:true});
 }
 function viewPack(id){
  const g=model.packs.find(x=>x.ID===id),values=g.Apps||g.Domains;
  sheet(g.Name,'<input type="search" id="packFilter" autocomplete="off" placeholder="搜索预设内容"><div id="packValues" class="detail"></div>');
  const draw=()=>$('packValues').replaceChildren(...values.filter(v=>v.toLowerCase().includes(value('packFilter').toLowerCase())).map(v=>el('code',v)));
  $('packFilter').oninput=draw;draw();
 }
 function safeTest(){
  return model.state==='on'&&!model.policy.Selective||confirm('当前检测可能向网站显示本地公网 IP。继续打开？');
 }
 async function action(k,id=''){
  const p=model.policy;
  switch(k){
  case 'power':
   if(model.state!=='off'){await act('stop');return}
   if(!model.nodes.length){methods();return}
   if(!node(model.selected)){navigate('nodes');changePane('list');return}
   if(!confirm('在此 Mac 开启'+(p.Selective?'按需代理':'全部代理')+'？\n\n'+(p.Selective&&p.LocalLink?'已开启的设备互联可走本地。':'会先断开设备互联和共享。')+'系统会请求临时网卡与 DNS 授权。启动检查通过前仍使用原网络。'))return;
   await act('start',{confirm:true});draw(await run('status'));return;
  case 'list':case 'groups':changePane(k);return;
  case 'import':methods();return;
  case 'links':links();return;
  case 'replace':links(id);return;
  case 'manual':manual();return;
  case 'connection':return editConnection(id);
  case 'updateNode':return act('connection',{id,remove:checked('clearAuth'),spec:{host:value('newHost'),port:+value('newPort'),sni:value('newSNI'),cipher:value('newCipher'),user:value('newUser'),secret:$('newPassword').value}});
  case 'sceneEdit':case 'sceneNew':sceneForm(k==='sceneNew');return;
  case 'newScene':case 'renameScene':return act(k,{id:value('copyFrom'),name:value('sceneName')});
  case 'dropScene':if(confirm('删除当前场景及其全部规则？'))return act('dropScene',{confirm:true});return;
  case 'icon':return act('icon',{id});
  case 'copyReport':{
   const text=[...$('report').querySelectorAll('code')].map(e=>e.textContent).join('\n');
   try{await navigator.clipboard.writeText(text);message('已复制自检摘要')}catch{warn('请选中自检内容手动复制。')}return;
  }
  case 'inspect':{
   const v=await req('inspect');$('report').replaceChildren(...v.lines.map(x=>el('code',x)),btn('复制摘要','copyReport','','text'));return;
  }
  case 'saveManual':return saveManual();
  case 'database':
   if(!confirm('请先退出 v2rayN，然后选择本机 guiNDB.db。只读取节点、订阅和分组，不访问订阅服务器。'))return;
   navigate('nodes');changePane('list');resetFilters();return act('database',{confirm:true});
  case 'saveLinks':{
   const file=$('nodeFile').files[0];
   if(file&&file.size>5000000)throw Error('文件超过 5 MB。');
   const text=file?await file.text():value('links');
   if(!text)throw Error('请粘贴分享链接或选择文件。');
   if(new Blob([text]).size>5000000)throw Error('列表超过 5 MB。');
   if(id&&!confirm('用新链接完整替换这个手动节点？'))return;
   resetFilters();navigate('nodes');changePane('list');return act(id?'replace':'import',{id,text,group:value('destGroup')});
  }
  case 'node':editNode(node(id));return;
  case 'copy':case 'validate':case 'choose':
   if(k==='copy'&&!confirm('分享链接包含节点凭据，剪贴板及其同步或历史记录可能保留副本。继续复制？'))return;
   return act(k,{id,confirm:true});
  case 'favorite':return act(k,{id,favorite:!node(id).favorite});
  case 'alias':return act(k,{id,name:value('alias')});
  case 'stars':stars=!stars;page=0;drawRows();return;
  case 'reveal':addresses=addresses?null:(await req('addresses',{confirm:true})).addresses;drawRows();return;
  case 'batch':batch=!batch;selected.clear();drawRows();return;
  case 'move':case 'remove':{
   const ids=id?[id]:[...selected];if(!ids.length)throw Error('请先选择节点。');
   if(k==='move'){
    sheet('移到手动分组','<select id="destGroup"></select>',[btn('移动','doMove',id,'solid')]);options('destGroup',groupOptions());return;
   }
   if(!confirm('从 CakeNet 删除 '+ids.length+' 个节点？'))return;
   return act('remove',{ids,confirm:true});
  }
  case 'doMove':return act('move',{ids:id?[id]:[...selected],group:value('destGroup')});
  case 'probe':case 'single':
   if(!confirm('通过'+(id?'这个节点':'全部 '+model.nodes.length+' 个节点')+'向 www.microsoft.com 发出 HTTPS 请求测试延迟？不会更改系统网络。'))return;
   if(!id){resetFilters();pendingSort=true;drawRows()}
   frozen=new Map(filtered().map((n,i)=>[n.id,i]));
   lastJob='probe';return act('probe',{id,confirm:true});
  case 'cancel':return act('cancel');
  case 'sort':sort=sort===0?1:sort===1?-1:0;page=0;drawRows();return;
  case 'next':case 'prev':page+=k==='next'?1:-1;drawRows();return;
  case 'refresh':
   if(confirm('访问'+(id?'这个':'所有启用的')+'订阅服务器并更新节点？'))return act('refresh',{id,confirm:true});return;
  case 'review':case 'keep':return act('review',{confirm:k==='review'});
  case 'newGroup':case 'editGroup':editGroup(group(id));return;
  case 'saveGroup':return saveGroup(id);
  case 'dropGroup':
   sheet('删除分组','<p>默认保留节点，移到未分组或保留代理链的分组。</p><label class="check"><input type="checkbox" id="removeNodes">同时删除组内节点</label>',[btn('确认删除','deleteGroup',id,'danger')]);return;
  case 'deleteGroup':return act('dropGroup',{id,confirm:true,remove:checked('removeNodes')});
  case 'strict':case 'selective':return act('scope',{selective:k==='selective',localLink:p.LocalLink});
  case 'reset':return act('reset');
  case 'pack':viewPack(id);return;
  case 'editRule':ruleForm(+id);return;
  case 'rule':ruleForm();return;
  case 'pick':lastJob='pick';return act('pick',{},false);
  case 'saveRule':return act('rule',{index:+id,rule:{kind:value('ruleKind'),value:value('ruleValue'),exit:value('ruleExit'),disabled:!!rules()?.[+id]?.Disabled}});
  case 'dropRule':return act('dropRule',{index:+id});
  case 'preview':sheet('试一下规则','<label>网址或 IP<input id="testDest" autocomplete="off" placeholder="例如 youtube.com"></label><label>应用名称或路径（可选）<input id="testApp" autocomplete="off" placeholder="例如 Orca"></label><small>仅在本机推演新连接的匹配结果，不发出请求。</small><p class="detail" id="decision"></p>',[btn('查看结果','decide','','solid')]);return;
  case 'decide':{
   const d=await req('preview',{text:value('testDest'),app:value('testApp')});set('decision',names[d.exit]+' · '+d.reason);return;
  }
  case 'private':
   if(safeTest())return act('testIP',{id,confirm:true});return;
  case 'close':close();return;
  }
 }
 function safely(task){
  if(!alive||!loaded)return;
  chain=chain.then(async()=>{
  if(!alive)return;
  saving=true;$('sheetError').hidden=true;
  try{if(inflight)await inflight;if(alive)await task()}
  catch(e){frozen=null;pendingSort=false;if(alive){drawRules();status()}if(alive)warn(e instanceof TypeError?'本机服务未响应，请检查 CakeNet。':e.message)}
  finally{saving=false}
  });
 }
 function events(){
  document.addEventListener('click',e=>{
   if(!alive)return;
   if(e.target.closest('a[data-test]')&&!safeTest()){e.preventDefault();return}
   const b=e.target.closest('button');if(!b||b.disabled)return;
   if(b.id==='offerList'){
    navigate('nodes');hideAddresses();changePane('list');resetFilters();drawRows();
    safely(refresh);return
   }
   if(b.dataset.page||b.dataset.goto){navigate(b.dataset.page||b.dataset.goto);return}
   if(b.dataset.do)safely(()=>action(b.dataset.do,b.dataset.id));
  });
  $('sheet').addEventListener('close',()=>{$('sheetBody').replaceChildren();$('sheetActions').replaceChildren()});
  document.addEventListener('change',e=>{
   if(!alive||!loaded)return;
   const item=e.target,id=item.dataset.id;
   if(item.id==='localLink'||item.dataset.switch){
    const on=item.checked;item.disabled=true;
    safely(async()=>{
     if(item.id==='localLink')await act('scope',{selective:true,localLink:on});
     else if(item.dataset.switch==='preset')await act('preset',{id,disabled:!on});
     else await act('toggleRule',{index:+id,disabled:!on});
    });return;
   }
   if(item.dataset.pick){
    if(item.checked)selected.add(item.dataset.pick);else selected.delete(item.dataset.pick);mark();
   }
   switch(item.id){
   case 'pickAll':for(const n of filtered())if(item.checked)selected.add(n.id);else selected.delete(n.id);drawRows();break;
   case 'revealLinks':$('links').classList.toggle('plain',item.checked);break;
   case 'filterGroup':case 'filterType':page=0;drawRows();break;
   case 'scene':{const scene=item.value;safely(()=>act('switchScene',{id:scene}));break}
   case 'ruleKind':ruleChange();break;
   case 'mProtocol':manualChange();break;
   }
  });
  $('search').addEventListener('input',()=>{
   clearTimeout(lookupTimer);filterMatches=[];page=0;drawRows();
   const q=value('search'),id=++checking;
   if(q&&q.length<=512)lookupTimer=setTimeout(async()=>{
    try{const v=await req('search',{text:q});if(alive&&id===checking&&value('search')===q){filterMatches=v.matches;drawRows()}}catch{}
   },220);
  });
  window.addEventListener('blur',()=>{hideAddresses();if($('sheet').open&&$('newHost'))close()});
  document.addEventListener('visibilitychange',()=>{if(document.hidden)hideAddresses()});
  window.addEventListener('pagehide',()=>{hideAddresses();if($('sheet').open)close()});
 }
 async function poll(){
  if(!alive||!active)return;
  if(!saving&&!document.hidden){
   inflight=refresh();
   try{await inflight;$('networkIssue').hidden=true}
   catch(e){if(alive){$('networkIssue').hidden=false;set('networkIssue',e.message);$('power').disabled=true}}
   finally{inflight=null}
  }
  if(alive)tick=setTimeout(poll,model.job||model.state==='starting'||model.state==='stopping'?450:2800);
 }
 async function start(){
  events();tests();changePane('list');
  const tabName=sessionStorage.getItem('tab');navigate(['nodes','rules','link','ip','prefs'].includes(tabName)?tabName:'home');
  try{await refresh();active=true;tick=setTimeout(poll,1600)}
  catch(e){
   if(!alive)return;
   set('networkIssue',e.message);$('networkIssue').hidden=false;
   set('powerState','代理不可用');set('asideState','代理不可用');navigate('link');
  }
 }
 function end(){
  active=false;clearTimeout(tick);clearTimeout(lookupTimer);
  model={nodes:[],groups:[]};addresses=null;selected.clear();
  sessionStorage.removeItem('tab');close();$('sheetBody').replaceChildren();
  for(const b of all('[data-panel]'))b.hidden=b.dataset.panel!=='link';
  for(const id of ['nodeList','rulesList','groupList','nodeChoice','presets','sheetActions','job','pending','report','scene'])$(id).replaceChildren();
  set('asideState','已关闭');$('search').value='';$('filterGroup').replaceChildren();$('filterType').replaceChildren();$('power').disabled=true;
 }
 return {start,end};
})();
