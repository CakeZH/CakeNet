"use strict";
const browsing={matches:null,tab:'nodes',group:'all',text:'',protocol:'',sort:'default',page:0,marked:new Set(),hide:true,manage:false};
function savedRows(){
  return [...data.library.items,...data.engine.nodes.map(n=>({...n,legacy:true,group:'files',proto:'JSON',transport:n.chain,security:'',host:'',port:0}))];
}
function selectedNode(){
  return data.library.items.find(n=>n.id===data.engine.source)||data.engine.nodes.find(n=>n.id===data.engine.source);
}
function groupOf(id){return data.library.groups.find(g=>g.id===id)}
function groupName(id){return id==='files'?'配置文件':groupOf(id)?.name||'未分组'}
function selectedTitle(){
  return data.hasNode?selectedNode()?.name||'尚未选择节点':'尚未选择节点';
}
function metadata(n){
  if(n.legacy)return n.chain;
  let h=browsing.hide?'':(n.host.includes(':')?'['+n.host+']':n.host)+':'+n.port+' · ';
  return h+[n.transport==='raw'?'TCP':n.transport.toUpperCase(),n.security==='none'?'':n.security.toUpperCase()].filter(Boolean).join(' / ');
}
function activeInfo(){
  const n=selectedNode(),s=data.status;
  const canLocate=data.engine.linked&&data.library.items.length&&!s.active;
  const locate=n?btn('定位节点','scan-search','lib-locate','','mini plain'):canLocate?btn('定位原节点','scan-search','lib-original','','mini plain'):'';
  return `<div class="library-active between">
    <div class="row grow">${ic('zap',16,s.ready?'green':'blue')}<span class="soft">${s.ready?'正在使用':'当前选择'}</span>
      <strong class="cut" title="${esc(selectedTitle())}">${esc(selectedTitle())}</strong></div>
    <div class="actions">${locate}</div></div>`;
}
function libraryPage(){
  const local=browsing.tab==='nodes',lib=data.library,s=data.status;
  const feeds=lib.groups.filter(g=>g.subscription);
  pruneReadings();
  return header('节点与订阅')+
    (lib.warning?tip(lib.warning,'error'):'')+
    `<div class="between library-toolbar">
    <div class="seg">
    <button type="button" ${label('lib-tab','nodes')} class="${local?'selected':''}" aria-pressed="${local}">节点　${lib.items.length+data.engine.nodes.length}</button>
    <button type="button" ${label('lib-tab','feeds')} class="${local?'':'selected'}" aria-pressed="${!local}">订阅与分组　${lib.groups.length}</button></div>
    <div class="actions">${local?`<span id="testAction">${testAction()}</span>`+btn('添加节点','plus','lib-add','','',s.device):
      (s.feeds.active?btn('取消更新','x','lib-cancel'):btn('更新全部','refresh-cw','lib-sync','','',s.held||!feeds.some(g=>g.enabled)))+btn('添加分组','plus','lib-group','','primary',s.device)}</div></div>`+
    (s.pendingNode?tip('本次连接仍使用原节点配置，下次开启代理时应用更新。','warn notice'):'')+
    (s.active&&local?tip('请先关闭代理，再测延迟、编辑或切换节点。','notice'):'')+
    (local?nodesPage():feedsPage());
}
function nodeList(){
  const s=browsing;
  let list=savedRows().filter(n=>(s.group==='all'||(s.group==='stars'?n.favorite:n.group===s.group))&&(!s.protocol||n.proto===s.protocol));
  if(s.matches)list=list.filter(n=>s.matches.has(n.id));
  const key=s.text.trim().toLocaleLowerCase();
  if(key)list=list.filter(n=>[n.name,n.proto,n.host,groupName(n.group),n.transport].some(x=>x.toLocaleLowerCase().includes(key)));
  const [column,dir]=s.sort.split('-');
  if(column==='delay')list.sort((a,b)=>latencyOrder(a,b,dir==='desc'));
  else if(column==='name'||column==='proto'){
    const collator=new Intl.Collator('zh-CN',{numeric:true});
    list.sort((a,b)=>(dir==='desc'?-1:1)*collator.compare(a[column],b[column]));
  }else list.sort((a,b)=>Number(!!a.unavailable)-Number(!!b.unavailable)||Number(b.id===data.engine.source)-Number(a.id===data.engine.source)||Number(!!b.favorite)-Number(!!a.favorite));
  return list;
}
function nodesPage(){
  const s=browsing,book=data.library;
  if(s.group&&!['all','stars','files'].includes(s.group)&&!groupOf(s.group))s.group='all';
  if(s.protocol&&!savedRows().some(n=>n.proto===s.protocol))s.protocol='';
  if(!book.items.length&&!data.engine.nodes.length)return `<div id="nodeTable">${nodesTable()}</div>`;
  return activeInfo()+`<div class="lib-filters">
    <label class="search">${ic('search',16)}<input id="nodeQuery" type="search" aria-label="搜索节点" placeholder="搜索节点、地址或分组" value="${esc(s.text)}" autocomplete="off"></label>
    <select id="nodeGroup" aria-label="分组筛选">${opt('all','全部分组',s.group)}${opt('stars','星标收藏',s.group)}
    ${opt('','未分组',s.group)}${book.groups.map(g=>opt(g.id,g.name+' ('+g.count+')',s.group)).join('')}${data.engine.nodes.length?opt('files','配置文件',s.group):''}</select>
    <select id="nodeProtocol" aria-label="协议筛选">${opt('','全部协议',s.protocol)}${[...new Set(savedRows().map(n=>n.proto))].sort().map(v=>opt(v,v.toUpperCase(),s.protocol)).join('')}</select>
    <div class="actions">${ib(s.hide?'eye-off':'eye','lib-hide',s.hide?'显示地址':'隐藏地址')}
    ${s.manage?btn('完成','','lib-manage','','mini'):ib('list-checks','lib-manage','批量管理','','',data.status.device)}</div>
  </div><div id="nodeTable">${nodesTable()}</div>`;
}
const perPage=30;
function pageRows(){
  const list=nodeList(),s=browsing;
  const pages=Math.max(1,Math.ceil(list.length/perPage));s.page=Math.max(0,Math.min(s.page,pages-1));
  return {list,pages,rows:list.slice(s.page*perPage,s.page*perPage+perPage)};
}
function sortable(key,text){
  const s=browsing.sort,asc=s===key,desc=s===key+'-desc';
  const state=asc?'升序':desc?'降序':'';
  return `<button class="order ${state?'blue':''}" ${label('lib-sort',key)} title="${asc?'按'+text+'降序':desc?'恢复默认排序':'按'+text+'升序'}" aria-label="${text+(state?'，'+state:'，点击排序')}">${text}${ic(state?'arrow-down':'arrow-down-up',13,asc?'up':'')}</button>`;
}
function nodesTable(){
  const s=browsing,{list,pages,rows}=pageRows(),on=data.engine.source;
  const empty=!data.library.items.length&&!data.engine.nodes.length;
  if(empty)return `<section class="card first-library">${firstNode(neededSetup())}
    <p>只使用来源可信的配置。节点和订阅保存在当前 Windows 账户下，默认不自动更新。</p></section>`;
  const mutable=rows.filter(n=>!n.legacy&&n.id!==on&&!n.referenced);
  const all=mutable.length>0&&mutable.every(n=>s.marked.has(n.id));
  const pager=pages>1?`<div class="pager">${ib('chevron-left','lib-prev','上一页','','',s.page<1)}
    <span class="small tabular">${s.page+1} / ${pages}</span>${ib('chevron-right','lib-next','下一页','','',s.page>=pages-1)}</div>`:'';
  const filtered=s.text||s.protocol||s.group!=='all'||s.matches;
  const summary=`<div class="between lib-count"><div class="row grow">
      ${s.manage?btn(s.marked.size?'删除已选 '+s.marked.size:'选择要删除的节点',s.marked.size?'trash-2':'','lib-remove-many','','mini stop',!s.marked.size):''}
      ${filtered?`<button class="filter-result" ${label('lib-reset')} title="查看全部节点">${s.matches?'已定位 ':''}${list.length} 个结果 ${ic('x',13)}</button>`:''}
      <span id="testSummary" role="status">${testSummary()}</span></div>
      ${pager}</div>`;
  if(!list.length)return summary+`<div class="card empty"><h3>没有符合条件的节点</h3>${btn('清空筛选','rotate-ccw','lib-reset')}</div>`;
  return summary+`<div class="card table node-table">
    <div class="node-line list-head">
      ${s.manage?`<input type="checkbox" aria-label="选择本页可删除的节点" id="nodeMarkAll" ${all?'checked':''} ${!mutable.length?'disabled':''}>`:'<span></span>'}
      ${sortable('name','节点名称')}${sortable('proto','协议')}<span>分组</span>${sortable('delay','延迟')}<span>操作</span></div>
    ${rows.map(n=>{
      const chosen=n.id===on,active=chosen&&!n.legacy;
      const check=`<input type="checkbox" aria-label="${esc('选择 '+n.name)}" data-mark="${esc(n.id)}" ${s.marked.has(n.id)?'checked':''} ${n.legacy||chosen||n.referenced?'disabled':''}>`;
      const star=n.legacy?'<span></span>':ib('star','lib-favorite',n.favorite?'取消收藏':'收藏节点',n.id,n.favorite?'gold':'');
      return `<div class="node-line ${chosen?'chosen':''}" data-node="${esc(n.id)}">
       ${s.manage?check:star}
       <button class="node-title" ${label('lib-detail',n.id)} title="${esc(n.name+' · '+metadata(n))}"><strong class="cut">${esc(n.name)}</strong>
        ${s.hide?'':`<small class="cut">${esc(metadata(n))}</small>`}</button>
       <span class="protocol cut" title="${esc(metadata(n))}">${esc(n.proto.toUpperCase())}</span>
       <span class="cut soft" title="${esc(groupName(n.group))}">${n.linked?ic('link',13,'blue')+' ':''}${esc(groupName(n.group))}</span>
       ${testCell(n)}
       <div class="actions">${n.legacy?tag('旧配置'):n.unavailable?`<button class="unavailable cut" ${label('lib-detail',n.id)} title="首跳${esc(n.unavailable)}，此节点仅保留在库中">${esc(n.unavailable==='仅 IPv6'?'仅 IPv6':'不可用')}</button>`:active?tag('已选','green'):btn('选用','','lib-select',n.id,'mini',data.status.device)}
          ${ib('ellipsis','lib-detail','管理节点',n.id)}</div>
      </div>`;
    }).join('')}</div>${pager?`<div class="page-bottom">${pager}</div>`:''}`;
}
function bytesLabel(n){
  if(n==null)return '未知';
  let power=Math.min(4,Math.max(0,Math.floor(Math.log(n||1)/Math.log(1024))));
  return Number((n/1024**power).toFixed(2))+' '+['B','KB','MB','GB','TB'][power];
}
function dateLabel(n,time=false){if(!n)return '暂无';const dt=new Date(n*1000);return dt.toLocaleDateString('zh-CN')+(time?' '+dt.toLocaleTimeString('zh-CN',{hour:'2-digit',minute:'2-digit'}):'')}
function feedsPage(){
  const groups=data.library.groups,task=data.status.feeds;
  return `<div class="stack sm">
  ${task.message?tip(task.message,task.message.includes('失败')?'warn':''):''}
  ${!groups.length?`<div class="empty card">${plate('layers')}<h3>还没有分组</h3><p>添加 HTTPS 订阅自动整理节点，或新建手动分组。</p>${btn('从 v2rayN 导入','download','lib-db')}</div>`:''}
  ${groups.map(g=>{
    const usage=g.usage,working=task.fetching===g.id;
    const chain=[g.previousName,g.previousName||g.nextName?'本组节点':'',g.nextName].filter(Boolean).join(' → ');
    return `<article class="card feed-item"><div class="between"><div class="row grow">
       ${plate(g.subscription?'globe':'layers',g.subscription?'':'teal')}
       <div class="pair grow"><div class="row"><h3 class="cut" title="${esc(g.name)}">${esc(g.name)}</h3>${tag(!g.subscription?'手动分组':g.enabled?'订阅':'暂停更新',g.subscription&&g.enabled?'blue':'')}</div>
       <small class="cut">${esc(g.host||'本地节点')} · ${g.count} 个节点</small></div></div>
       <div class="actions">${g.subscription?btn(working?'更新中':'更新','refresh-cw','lib-sync',g.id,'mini',task.active||!g.enabled||data.status.held):''}
         ${btn('查看节点','','lib-open',g.id,'mini') }${ib('settings-2','lib-group','管理分组',g.id,'',data.status.active)}</div>
       </div>
       ${g.subscription?`<div class="feed-meta"><span>上次更新　${g.updated?dateLabel(g.updated,true):'尚未在 CakeNet 更新'}</span><span>${g.enabled&&g.hours?'运行时每 '+g.hours+' 小时':'手动更新'}</span></div>`:''}
       ${g.review?`<div class="tip warn between"><span class="grow">待确认　${g.count} → ${g.review.count} 个节点，跳过 ${g.review.skipped} 条记录</span>
         <div class="actions">${btn('保留原节点','','lib-keep',g.id,'mini')}${btn('核对更新','','lib-review',g.id,'mini',task.active||data.status.device)}</div></div>`:''}
       ${usage?`<div class="feed-meta"><span>用量　${bytesLabel(usage.used)} / ${bytesLabel(usage.total)}</span><span>到期　${dateLabel(usage.expires)}</span></div>`:''}
       ${chain?`<div class="tip">${ic('link',16)}<span class="cut" title="${esc(chain)}">${esc(chain)}</span></div>`:''}
       ${g.error?tip(g.error,'warn','triangle-alert'):g.skipped?tip('上次更新跳过 '+g.skipped+' 条不支持的记录。','warn'):''}</article>`;
  }).join('')}
  <p class="footnote">${ic('lock-keyhole',16)}订阅地址已加密。更新只影响 CakeNet 的本地副本。</p></div>`;
}
function manualGroups(group){
  return `<select id="targetGroup">${opt('','未分组',group)}${data.library.groups.filter(g=>!g.subscription).map(g=>opt(g.id,g.name,group)).join('')}</select>`;
}
function secretInput(id,placeholder='留空表示不更改'){
  return `<input type="password" id="${id}" placeholder="${esc(placeholder)}" autocomplete="new-password" spellcheck="false" maxlength="8192">`;
}
function openEditor(type='paste'){
  const group=groupOf(browsing.group)?.subscription?'':browsing.group;
  let tabs=`<div class="seg wide">${[['paste','分享链接'],['manual','手动填写'],['file','文件导入'],['v2','v2rayN']].map(([key,name])=>
    `<button type="button" ${label('lib-add',key)} class="${type===key?'selected':''}">${name}</button>`).join('')}</div>`;
  const f=(label,key,hint='')=>field(label,input(key,'',hint));
  const form=type==='manual'?`<div class="grid2">${f('名称','newName','可选') }${field('协议','<select id="newProto"><option value="vless">VLESS</option><option value="vmess">VMess</option><option value="trojan">Trojan</option><option value="shadowsocks">Shadowsocks</option><option value="socks">SOCKS5</option><option value="http">HTTP</option></select>')}</div>
    <div class="grid2">${f('服务器','newHost','域名或 IP') }${field('端口',num('newPort',443))}</div>
    <div id="authBox" class="stack sm"></div>
    <div class="grid2">
    ${field('传输方式','<select id="newNet"><option value="raw">TCP / Raw</option><option>ws</option><option>grpc</option><option>xhttp</option><option>httpupgrade</option></select>')}
    ${field('传输安全','<select id="newTls"><option value="tls">TLS</option><option value="none">无</option><option value="reality">REALITY</option></select>')}
    </div><div id="securityBox">${f('服务器名称（SNI）','newSni','可选')}</div>
    <div id="realityBox" class="grid2" hidden>${f('公钥','newKey') }${f('Short ID','newShort')}</div>
    <div id="transportBox" class="grid2" hidden>${f('Host / Authority','newHeader') }${f('路径 / 服务名','newPath')}</div>
    <details class="stack sm"><summary>更多传输参数</summary><div class="grid2">${f('ALPN','newAlpn','h2,http/1.1') }${f('指纹','newFp','可选') }${f('传输模式','newMode','可选')}${f('Flow','newFlow','仅 VLESS')}</div></details>`:
    type==='paste'?`<label class="field"><span>粘贴分享链接或 Base64 内容</span><textarea id="linksPaste" class="concealed" rows="5" maxlength="1500000" autocomplete="off" spellcheck="false" placeholder="每行一个节点，可一次导入多个"></textarea><small>分享链接含凭据，默认隐藏。支持 VMess、VLESS、Trojan、Shadowsocks 和 SOCKS5。</small></label><label class="lib-check"><input type="checkbox" id="show-pasted">显示分享链接</label>`:
    tip('支持分享链接列表和 Base64 文件。也可选择「v2rayN」导入本机节点。');
  modal('添加节点',tabs+form+field('保存到',manualGroups(group)),async()=>{
    const group=$('#targetGroup').value;
    let result;
    if(type==='manual'){
      const val=id=>$('#'+id)?.value?.trim()??'';
      const proto=val('newProto'),network=val('newNet'),security=val('newTls');
      const spec={protocol:proto,host:val('newHost'),port:Number(val('newPort')),secret:$('#newSecret').value,user:val('newUser'),
         cipher:val('newCipher'),network,security,sni:security==='none'?'':val('newSni'),path:network==='raw'?'':val('newPath'),
         headerHost:network==='raw'?'':val('newHeader'),authority:network==='grpc'?val('newHeader'):'',mode:val('newMode'),flow:proto==='vless'?val('newFlow'):'',
         alpn:val('newAlpn'),fp:val('newFp'),publicKey:val('newKey'),shortId:val('newShort')};
      result=await libCall('manual',{spec,group,name:val('newName')});
    }else if(type==='file')result=await libCall('read-text',{group});
    else result=await libCall('paste',{group,value:$('#linksPaste').value});
    if(result!==null){resetBrowsing(group);await libDone(result)}
  },type==='file'?'选择文件':'添加节点');
  if(type==='manual'){
    const auth=()=>{
      const p=$('#newProto').value;
      $('#authBox').innerHTML=(['socks','http'].includes(p)?f('用户名','newUser','可选'):'')+field(['vless','vmess'].includes(p)?'用户 ID':'密码',secretInput('newSecret',['socks','http'].includes(p)?'可选':'必填'))+
         (['vmess','shadowsocks'].includes(p)?f('加密方式','newCipher',p==='vmess'?'auto':'例如 aes-256-gcm'):'');
      $('#newTls').value=['vless','trojan'].includes(p)?'tls':'none';update();
    };
    const update=()=>{$('#transportBox').hidden=$('#newNet').value==='raw';$('#securityBox').hidden=$('#newTls').value==='none';$('#realityBox').hidden=$('#newTls').value!=='reality'};
    $('#newProto').onchange=auth;$('#newTls').onchange=update;$('#newNet').onchange=update;auth();
  }else if(type==='paste'){
    const box=$('#linksPaste'),show=$('#show-pasted');
    const hide=()=>{show.checked=false;box.classList.add('concealed')};
    show.onchange=()=>box.classList.toggle('concealed',!show.checked);
    const controller=new AbortController();
    window.addEventListener('blur',hide,{signal:controller.signal});
    dlg.addEventListener('close',()=>controller.abort(),{once:true});
    box.focus();
  }
}
function groupEditor(id){
  const g=groupOf(id),has=!!g?.subscription;
  const chainOptions=value=>opt('','无',value)+data.library.items.filter(n=>!n.linked&&(!id||n.group!==id)).map(n=>opt(n.id,n.name+' · '+groupName(n.group),value)).join('');
  const html=field('分组名称',input('gname',g?.name||'','例如 工作网络',100))+
   field('HTTPS 订阅地址',secretInput('gurl',has?'已保存 '+g.host+'，不更换请留空':'可选，留空创建手动分组'))+
   (has?'<label class="lib-check"><input id="gdetach" type="checkbox">移除订阅地址，保留本组节点</label>':'')+
   `<label class="lib-check"><input type="checkbox" id="genabled" ${g?.enabled!==false?'checked':''}>允许更新此订阅</label>
    <div class="grid2">${field('更新方式',`<select id="groute">${[['system','跟随当前网络'],['provider','仅开启代理时更新'],...(g?.route==='route'?[['route','保留原网络设置']]:[])].map(([k,v])=>opt(k,v,g?.route||'system')).join('')}</select>`)}
    ${field('更新频率',`<select id="ghours">${[0,1,3,6,12,24,48,168].map(k=>opt(k,k?'每 '+k+' 小时':'仅手动',g?.hours||0)).join('')}</select>`)}</div>
    <small>手动模式保存后点击“更新”获取节点。定时更新只在 CakeNet 运行时生效，首次到期可能立即更新。</small>
    <details ${g?.previous||g?.next?'open':''}><summary>代理链与请求标识</summary>
      <div class="stack sm"><div class="grid2">${field('前置节点',`<select id="gprev">${chainOptions(g?.previous||'')}</select>`)}
      ${field('落地节点',`<select id="gnext">${chainOptions(g?.next||'')}</select>`)}</div>
      <small>连接顺序为前置节点 → 本组节点 → 落地节点。需从其他独立分组选择。</small>
      ${field('User-Agent',input('gagent',g?.agent||'','v2rayN/7.22.7',256))}</div>
    </details>`;
  modal(g?'管理分组':'添加订阅或分组',html,async()=>{
    const v=key=>$('#'+key).value.trim();
    const patch={id:id||'',name:v('gname'),url:v('gurl'),agent:v('gagent'),enabled:$('#genabled').checked,route:v('groute'),hours:Number(v('ghours')),previous:v('gprev'),next:v('gnext'),clear:!!$('#gdetach')?.checked};
    if(patch.clear&&patch.url)throw Error('不能同时移除和替换订阅地址。');
    await libCall('group-save',patch);browsing.tab='feeds';await libDone('已保存分组');
  },'保存','primary',g?`<div class="grow">${btn('删除分组','trash-2','lib-group-delete',g.id,'mini stop')}</div>`:'');
}
function connectionEditor(n){
  const basic=['http','socks'].includes(n.proto);
  return `<details id="nodeConnection"><summary>编辑连接参数</summary><div class="stack sm">
     <div class="grid2">${field('服务器',input('editHost',n.host))}${field('端口',num('editPort',n.port))}</div>
     ${n.security!=='none'?field('服务器名称（SNI）',input('editSni',n.sni)):''}
     ${['vmess','shadowsocks'].includes(n.proto)?field('加密方式',input('editCipher',n.cipher,'',128)):''}
     ${basic?field('用户名',secretInput('editUser',n.hasAuth?'已保存，留空不更改':'可选')):''}
     ${field(['vless','vmess'].includes(n.proto)?'用户 ID':'密码',secretInput('editSecret',n.hasAuth?'已保存，留空不更改':'可选'))}
     ${basic&&n.hasAuth?'<label class="lib-check"><input type="checkbox" id="removeAuth">清除认证信息</label>':''}
     <small>凭据不会回填。修改服务器、端口、SNI 或用户名时，请重新填写认证信息。其他参数可用完整分享链接替换。</small>
   </div></details>`;
}
function nodeDetail(id){
  const n=savedRows().find(x=>x.id===id);if(!n)throw Error('未找到节点。');
  const source=groupOf(n.group);
  const order=[source?.previousName,n.name,source?.nextName].filter(Boolean).join(' → ');
  const details=(n.unavailable?tip('首跳'+n.unavailable+'，当前保护方式需要公网 IPv4。节点仍保留在本机，请选用其他节点。','warn'):'')+`<div class="tip"><span class="grow">${esc(n.proto.toUpperCase()+' · '+metadata(n))}<br>${esc(groupName(n.group))}</span>${tag(n.legacy?'配置文件':source?.subscription?'订阅节点':'本地节点','blue')}</div>
     ${n.linked?tip('代理链　'+order,'','link'):''}
     <div class="row wrap">${btn('校验配置','shield-check','lib-check',id,'mini') }${btn('测试连接','activity','lib-test',id,'mini',data.status.device)}
       ${n.legacy||n.proto==='http'?'':btn('复制链接','copy','lib-copy',id,'mini')}</div>
     <small id="testResult">通过此节点请求 www.microsoft.com，校验配置不联网。</small>`;
  const fields=n.legacy?tip('旧版保存的配置可校验或测试。请从 v2rayN 或分享链接导入后再选用。'):data.status.active?'':field('显示名称',input('nodeAlias',n.name,'本地别名',110))+
     (source?.subscription?'<small>来自订阅。改名仅影响本地显示，节点参数由订阅维护。</small>':
     field('所属分组',manualGroups(n.group))+connectionEditor(n)+field('替换节点链接（可选）',secretInput('replaceShare')));
  modal('节点详情',details+fields,n.legacy||data.status.active?null:async()=>{
    const link=$('#replaceShare')?.value??'';
    let connection=null;
    if($('#nodeConnection')){
      const host=$('#editHost').value.trim(),port=Number($('#editPort').value),user=$('#editUser')?.value??'',secret=$('#editSecret').value;
      const removeAuth=!!$('#removeAuth')?.checked,sni=$('#editSni')?.value.trim()??n.sni,cipher=$('#editCipher')?.value.trim()??n.cipher;
      if(host!==n.host||port!==n.port||user||secret||removeAuth||sni!==n.sni||cipher!==n.cipher)
        connection={host,port,user,secret,removeAuth,sni,cipher};
    }
    await libCall('edit-node',{id,name:$('#nodeAlias').value,group:$('#targetGroup')?.value??n.group,link,connection});
    await libDone('已保存节点');
  },n.legacy||data.status.active?'关闭':'保存','primary',data.status.active?'':n.legacy?`<div class="grow">${btn('删除旧配置','trash-2','forget',id,'mini stop')}</div>`:`<div class="grow">${btn('删除','trash-2','lib-delete',id,'mini stop',data.engine.source===id||n.referenced)}</div>`);
  updateDetailTest();
}
const libCall=(name,args={})=>call('library/'+name,args);
async function libDone(message=''){
  if(dlg.open)dlg.close();browsing.marked.clear();
  await refresh();if(message)toast(message);
}
function resetBrowsing(group='all'){
  Object.assign(browsing,{matches:null,tab:'nodes',group,text:'',protocol:'',sort:browsing.sort==='delay'?'delay':'default',manage:false,page:0});browsing.marked.clear();
}
function renderRows(){
  if($('#nodeTable'))$('#nodeTable').innerHTML=nodesTable();
}
async function libraryGo(action,id,button){
  const s=browsing;
  switch(action){
    case 'tab':
      if(page!=='library')resetBrowsing();
      page='library';s.tab=id;view.scrollTop=0;await refresh();break;
    case 'group':groupEditor(id);break;
    case 'group-delete':{
      const g=groupOf(id);
      modal('删除分组',`<p>删除「${esc(g.name)}」及其订阅设置。默认将 ${g.count} 个节点移到未分组，分组的前置和落地设置将不再生效。</p><label class="lib-check"><input type="checkbox" id="wipeGroup">同时删除该分组下的节点</label>`,async()=>{
        await libCall('group-remove',{id,deleteNodes:$('#wipeGroup').checked});s.group='all';await libDone('已删除分组');
      },'确认删除','danger');break;
    }
    case 'db':
      modal('从 v2rayN 导入',tip('只读导入本机节点、分组和支持的订阅地址，保留能唯一识别的前置与落地节点。不会拉取订阅或改动原客户端。')+
        `<p>数据保存为当前 Windows 账户的加密副本。重新导入会更新同一来源的节点参数和代理链，保留本地别名和收藏，不会清理旧节点。</p>
        <label class="lib-check"><input type="checkbox" id="db-other" ${data.library.dbAvailable?'':'checked disabled'}>手动选择 guiNDB.db</label>`,async()=>{
          const result=await libCall('db-import',{pick:$('#db-other').checked?'yes':'no'});
          if(result!==null){resetBrowsing();await libDone(result);}
        },'加密导入');break;
    case 'open':resetBrowsing(id);render();view.scrollTop=0;break;
    case 'locate':resetBrowsing();s.matches=new Set([data.engine.source]);render();view.scrollTop=0;break;
    case 'original':{
      const matches=await libCall('locate');resetBrowsing();s.matches=new Set(matches);
      render();view.scrollTop=0;break;
    }
    case 'reset':resetBrowsing();render();break;
    case 'add':if(id==='v2')return libraryGo('db','',button);openEditor(id||'paste');break;
    case 'detail':nodeDetail(id);break;
    case 'prev':case 'next':s.page+=action==='prev'?-1:1;renderRows();view.scrollTop=0;break;
    case 'hide':s.hide=!s.hide;render();break;
    case 'manage':s.manage=!s.manage;s.marked.clear();render();break;
    case 'sort':
      s.sort=s.sort===id?id+'-desc':s.sort===id+'-desc'?'default':id;
      s.page=0;renderRows();break;
    case 'favorite':{
      await libCall('favorite',{id});const n=data.library.items.find(n=>n.id===id);n.favorite=!n.favorite;
      data.library.revision++;renderRows();break;
    }
    case 'remove-many':case 'delete':{
      const ids=id?[id]:Array.from(s.marked);
      ask('删除节点？','将从 CakeNet 删除 '+ids.length+' 个节点。订阅提供的节点在下次更新后可能重新出现。',async()=>{
        await libCall('delete-nodes',{ids});await libDone('已删除 '+ids.length+' 个节点');
      },'删除',true);break;
    }
    case 'check':
      $('#testResult').textContent='正在离线校验…';
      try{$('#testResult').textContent='配置通过 · '+await libCall('check-node',{id});}
      catch(e){$('#testResult').textContent='校验失败';throw e}break;
    case 'test':case 'test-all':await startTest(id);break;
    case 'stop-tests':await stopTests();break;
    case 'copy':
      ask('复制包含凭据的分享链接？','仅复制此节点，不含前置或落地节点。请勿转发给不信任的人。CakeNet 会在一分钟后尝试清除未变化的剪贴板，系统历史可能仍保留副本。',async()=>{
        await libCall('copy-share',{id});dlg.close();toast('已复制到剪贴板');
      },'复制链接');break;
    case 'select':{
      button.disabled=true;button.textContent='校验中';
      try{
        await libCall('select-node',{id});
        await libDone('已选择节点，点击「开启代理」即可使用');
      }catch(e){button.disabled=false;button.textContent='重试';throw e}
      break;
    }
    case 'keep':await libCall('keep-old',{id});await libDone('已保留原节点');break;
    case 'review':{
      const g=groupOf(id);
      ask('确认更新此订阅？','「'+g.name+'」当前有 '+g.count+' 个节点，新列表有 '+g.review.count+' 个，跳过 '+g.review.skipped+' 条无法识别的记录。继续将移除列表中消失的普通节点。已选、已收藏和被引用的节点会保留。',async()=>{
        const result=await libCall('accept-feed',{id});await libDone(result);
      },'应用新列表',true);break;
    }
    case 'sync':
      await libCall('sync',{id});await refresh();
      if(data.status.feeds.message)toast(data.status.feeds.message);
      break;
    case 'cancel':await libCall('cancel-sync');await refresh();break;
  }
}
document.addEventListener('input',ev=>{
  const el=ev.target;
  if(el.id==='nodeQuery'){browsing.matches=null;browsing.text=el.value;browsing.page=0;browsing.marked.clear();renderRows()}
});
document.addEventListener('change',ev=>{
  const el=ev.target;
  if(['nodeGroup','nodeProtocol'].includes(el.id)){
    const field=({nodeGroup:'group',nodeProtocol:'protocol'})[el.id];
    browsing.matches=null;browsing[field]=el.value;browsing.page=0;browsing.marked.clear();renderRows();
  }
  if(el.id==='nodeMarkAll'||el.dataset.mark){
    const ids=el.dataset.mark?[el.dataset.mark]:pageRows().rows.filter(n=>!n.legacy&&!n.referenced&&n.id!==data.engine.source).map(n=>n.id);
    for(const id of ids){if(el.checked)browsing.marked.add(id);else browsing.marked.delete(id);}
    renderRows();
  }
});
