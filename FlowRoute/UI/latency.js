"use strict";
// Measurements are session-only and keyed by node ID plus its effective chain version.
const probes={job:null,summary:null,readings:new Map(),testing:new Set(),single:'',timer:0,errors:0};
function testing(){return !!probes.job?.running}
function reading(n){
  const item=probes.readings.get(n.id);
  return item?.version===(n.version??0)?item:null;
}
function pruneReadings(){
  if(!probes.readings.size)return;
  const versions=new Map(savedRows().map(n=>[n.id,n.version??0]));
  let changed=false;
  for(const [id,r] of probes.readings)if(versions.get(id)!==r.version){
    probes.readings.delete(id);changed=true;
  }
  if(changed&&!testing()){probes.job=null;probes.summary=null}
}
function latencyOrder(a,b,reverse=false){
  const left=reading(a),right=reading(b);
  const rank=r=>r?.ms!=null?0:r?2:1;
  return rank(left)-rank(right)||(left?.ms!=null&&right?.ms!=null?(reverse?-1:1)*(left.ms-right.ms):0);
}
function measurement(id){
  const current=probes.testing.has(id)||testing()&&id===probes.single;
  const r=probes.readings.get(id);
  if(current)return {value:'测试中',tone:'blue',hint:'正在建立连接'};
  if(!r)return {value:'—',tone:'soft',hint:'测此节点延迟'};
  if(r.ms!=null)return {value:r.ms+' ms',tone:'measured',hint:'点击重新测试'};
  const message={
    timeout:['超时','8 秒内未收到响应'],http:['未通过','测试网站返回错误状态'],
    config:['配置异常','内置内核无法使用此配置'],failed:['失败','未能与测试网站建立连接']
  }[r.state]||['失败','未完成测试'];
  return {value:message[0],tone:'bad',hint:message[1]+'，点击重试'};
}
function testCell(n){
  const m=measurement(n.id);
  return `<button class="delay ${m.tone}" ${label('lib-test',n.id)} title="${esc(m.hint)}" aria-label="${esc(n.name+'，'+m.value+'，'+m.hint)}" ${testing()||data.status.device?'disabled':''}>${esc(m.value)}</button>`;
}
function testAction(){
  const job=probes.job;
  if(job?.running)return btn(job.stopping?'正在取消':'取消测试','square','lib-stop-tests','','cancel-test',job.stopping);
  const device=data.status.device;
  const hint=device?'请先关闭代理再测试':data.status.feeds.active?'订阅更新完成后可用':'通过全部 '+savedRows().length+' 个节点分别向 www.microsoft.com 发送 HTTPS HEAD 请求，测完按延迟排序';
  return `<button class="btn primary" ${label('lib-test-all')} title="${esc(hint)}" ${device||data.status.feeds.active||!savedRows().length?'disabled':''}>${ic('activity',17)}一键测延迟</button>`;
}
function testSummary(){
  const j=probes.job;
  if(!j)return '';
  if(j.error)return `<span class="red">测试中断，已完成 ${j.done} / ${j.total}</span>`;
  if(j.running)return `<progress max="${j.total}" value="${j.done}" aria-label="延迟测试进度"></progress><span class="tabular">${j.stopping?'取消中':'测试中'} ${j.done} / ${j.total}</span>`;
  const last=probes.summary;if(!last)return '';
  const done=probes.readings.size,ok=[...probes.readings.values()].filter(r=>r.ms!=null).length;
  const failed=done-ok;
  return `<span class="test-total">${last.canceled&&done<last.total?'已取消 · 已测 '+done+' / '+last.total+'　':''}<span class="green">通过 ${ok}</span>${failed?'　<span title="包含超时、连接或配置错误">未通过 '+failed+'</span>':''}</span>`;
}
function updateDetailTest(){
  const b=$('[data-go="lib-test"]',dlg),label=$('#testResult');
  if(!b||!label)return;
  b.disabled=testing()||data.status.device;
  const id=b.dataset.id,m=measurement(id);
  if(probes.testing.has(id)||testing()&&id===probes.single)label.textContent='正在测试…';
  else if(probes.readings.has(id))label.textContent='HTTPS 延迟　'+m.value+(m.tone==='bad'?' · '+m.hint.split('，')[0]:'');
  else if(probes.job?.canceled&&id===probes.single)label.textContent='已取消测试';
}
function repaintTests(rebuild){
  if($('#testAction'))$('#testAction').innerHTML=testAction();
  if($('#testSummary'))$('#testSummary').innerHTML=testSummary();
  if(rebuild)renderRows();
  else for(const el of $$('.delay')){
    const m=measurement(el.dataset.id);
    if(el.textContent!==m.value){
      el.className='delay '+m.tone;el.textContent=m.value;el.title=m.hint;
      el.setAttribute('aria-label',el.closest('.node-line').querySelector('.node-title strong').textContent+'，'+m.value);
    }
  }
  updateDetailTest();
}
function absorbResults(j,first=false){
  const old=probes.job;
  if(!first&&(!old?.running||old.run!==j.run||old.done>j.done||old.stopping&&j.running&&!j.stopping))return;
  probes.job=j;probes.testing=new Set(j.testing);probes.errors=0;
  for(const item of j.results)probes.readings.set(item.id,item);
  clearTimeout(probes.timer);
  if(j.running){
    probes.timer=setTimeout(pollTests,300);
  }else if(j.all){
    probes.summary=j;
    browsing.sort='delay';browsing.page=0;
    if(page==='library'&&browsing.tab==='nodes')view.scrollTop=0;
    else toast(j.canceled?'已取消测试':'延迟测试结束，'+j.ok+' / '+j.total+' 个节点通过');
  }
  if(first&&j.all)render();
  else repaintTests(first||!j.running);
}
async function pollTests(){
  const j=probes.job;if(!j?.running)return;
  try{absorbResults(await libCall('latency-read',{run:j.run,after:j.done}))}
  catch{
    if(!testing()||probes.job.run!==j.run)return;
    if(++probes.errors===3)toast('暂时无法读取测试进度，正在重试',true);
    probes.timer=setTimeout(pollTests,1200);
  }
}
async function startTest(id=''){
  if(testing())return;
  const job=await libCall('latency-start',{id});
  probes.single=id;
  if(!id){probes.readings.clear();probes.summary=null;resetBrowsing();browsing.sort='default';view.scrollTop=0}
  absorbResults(job,true);
}
async function stopTests(){
  const j=probes.job;if(!j?.running||j.stopping)return;
  absorbResults(await libCall('latency-stop',{run:j.run,after:j.done}));
}
