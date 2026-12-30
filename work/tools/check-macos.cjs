'use strict';
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {createInterface}=require('node:readline');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const root=path.resolve(__dirname,'../..'),out=path.join(root,'work','qa');
const installed=[process.env.CAKENET_TEST_BROWSER,path.join(process.env['ProgramFiles(x86)']||'','Microsoft/Edge/Application/msedge.exe'),
 path.join(process.env.ProgramFiles||'','Google/Chrome/Application/chrome.exe')].find(p=>p&&fs.existsSync(p));
const launch=(args=[])=>chromium.launch({headless:true,executablePath:installed,args:[
 '--disable-background-networking','--no-first-run','--disable-extensions','--disable-sync','--disable-quic',
 '--force-webrtc-ip-handling-policy=disable_non_proxied_udp','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',...args]});
async function login(address,control){
 assert.match(address,/^127\.0\.0\.1:[0-9]+$/);
 const browser=await launch(['--proxy-server=http://'+address,'--proxy-bypass-list=<-loopback>']);
 try{
  const p=await browser.newPage();p.setDefaultTimeout(5000);
  const fresh=await p.goto('http://portal.test/account');
  assert.equal(fresh.status(),401);
  assert.equal((await p.goto('http://portal.test/')).status(),200);
  await p.fill('input','fixture');
  await Promise.all([p.waitForURL('http://portal.test/account'),p.click('button')]);
  assert.equal(await p.innerText('p'),'Session approved');
  assert.equal(await p.evaluate(()=>document.cookie),'');
  const blocked=await Promise.all([p.waitForResponse('http://other.test/'),p.click('a')]);
  assert.equal(blocked[0].status(),403);
  const loopback=await p.goto(control);
  assert.equal(loopback.status(),403);
  assert.match(await p.innerText('body'),/CakeNet/);
  const separate=await browser.newPage();
  assert.equal((await separate.goto('http://portal.test/account')).status(),401);
  console.log('PASS Edge form POST, private cookie, redirect, separate login, offsite and loopback rejection');
 }finally{await browser.close()}
}
async function panel(url,card){
 const browser=await launch(['--no-proxy-server']);
 try{
  const context=await browser.newContext({locale:'zh-CN',colorScheme:'light',viewport:{width:1100,height:880}});
  const p=await context.newPage();
  p.setDefaultTimeout(5000);
  const errors=[],foreign=[],actions=[];
  p.on('pageerror',e=>errors.push(e.message));
  p.on('request',r=>{
   if(!r.url().startsWith(new URL(url).origin+'/'))foreign.push(true);
   if(r.url().endsWith('/action'))actions.push(r.postDataJSON().op);
  });
  // Do not touch the user's clipboard.
  await p.addInitScript(()=>Object.defineProperty(navigator,'clipboard',{value:{writeText:async code=>{window.copied=code}}}));
  let accept=true,dialogs=0;
  p.on('dialog',async d=>{dialogs++;if(accept===true||accept==='dns'&&d.message().includes('内网 DNS 192.168.11.1'))await d.accept();else await d.dismiss()});
  const snap=async name=>{
   assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
   await p.screenshot({path:path.join(out,'mac-direct-'+name+'.png'),fullPage:true,animations:'disabled'});
  };
  const idle=async()=>p.waitForFunction(()=>typeof busy!=='undefined'&&!busy);
  const click=async k=>{await idle();await p.locator('[data-act="'+k+'"]').click();await idle()};
  const status=async text=>p.waitForFunction(t=>document.querySelector('#status').textContent.includes(t),text);
  await p.goto(url);
  await status('尚未配对');
  assert.equal(new URL(p.url()).hash,'');
  const ready=async(selector,token)=>p.waitForFunction(([selector,token])=>document.querySelector(selector)?.textContent.includes(token),[selector,token]);
  const ctrl=async k=>p.locator('[data-do="'+k+'"]:visible').first().click();
  const nav=async k=>p.locator('[data-page="'+k+'"]').click();
  const workDone=async()=>{await p.waitForSelector('#job',{state:'hidden'});await p.waitForTimeout(130)};
  await ready('#powerState','代理已关闭');await snap('start');
  await p.click('#power');await ctrl('database');
  await ready('#nodeCount','171 个节点');await workDone();
  assert.equal(await p.locator('#nodeList .row').count(),9);
  assert(!await p.innerText('#nodeList').then(x=>x.includes('private-value')));
  await ctrl('next');await ready('#pageNo','2 /');
  await p.fill('#search','edge100.test');await ready('#nodeCount','1 / 171');
  assert(!await p.innerText('#nodeList').then(x=>x.includes('edge100.test')));
  await ctrl('reveal');await ready('#nodeList','edge100.test');
  await p.evaluate(()=>window.dispatchEvent(new Event('blur')));
  assert(!await p.innerText('#nodeList').then(x=>x.includes('edge100.test')));
  await ctrl('probe');await ready('#latency','↑');await workDone();
  const numbers=await p.locator('#nodeList .fast').allTextContents();
  assert(numbers.length===9);assert.deepEqual(numbers.map(n=>parseInt(n)),numbers.map(n=>parseInt(n)).sort((a,b)=>a-b));
  await ctrl('sort');await ready('#latency','↓');await ctrl('sort');await ctrl('sort');
  await ctrl('favorite');await p.waitForSelector('#nodeList .star[aria-pressed=true]');
  await ctrl('stars');await ready('#nodeCount','1 / 171');await ctrl('stars');
  await ctrl('choose');await ready('#nodeList','已选用');await workDone();await snap('speed');
  await ctrl('groups');await ctrl('newGroup');
  await p.fill('#gName','Example subscription');await p.fill('#gURL','https://subscription.example.test/never-publish-this');
  await ctrl('saveGroup');await ready('#groupList','已用');await workDone();
  assert(!await p.innerText('#groupList').then(x=>x.includes('never-publish-this')));
  await ctrl('list');await ready('#nodeCount','172 个节点');await ctrl('import');await ctrl('links');
  await p.fill('#links','socks://user:private-value@test.example.test:1080#%3Csvg%20onload%3Dbad%28%29%3E');
  await ctrl('saveLinks');await ready('#nodeCount','173 个节点');await workDone();
  await p.fill('#search','<svg');await ready('#nodeCount','1 / 173');assert.equal(await p.locator('#nodeList svg').count(),0);
  await p.fill('#search','');
  await ctrl('node');await ctrl('connection');await p.fill('#newPort','9001');await ctrl('updateNode');
  await ready('#sheetError','认证信息');await ctrl('close');
  await nav('prefs');await ctrl('inspect');await ready('#report','已解密载入');
  await p.click('#icons [data-id=Cedar]');await p.waitForSelector('header img[src$="cedar.svg"]');
  await p.click('#icons [data-id=Ink]');await p.waitForSelector('header img[src$="cake.svg"]');
  await nav('rules');await ctrl('sceneNew');await p.fill('#sceneName','工作');await ctrl('newScene');
  await ready('#scene','工作');await ctrl('sceneEdit');await ctrl('dropScene');
  await p.waitForFunction(()=>document.querySelector('#scene').options.length===1);
  await ctrl('selective');await p.waitForSelector('#localLink');
  assert.equal(await p.locator('#presets input:checked').count(),4);
  await p.check('#localLink');await p.waitForFunction(()=>document.querySelector('#localLink').checked);
  await ctrl('rule');await p.fill('#ruleValue','*.work.example.test');await ctrl('saveRule');
  await ready('#rulesList','*.work.example.test');
  await ctrl('rule');await p.selectOption('#ruleKind','app');await ctrl('pick');
  await p.waitForFunction(()=>document.querySelector('#ruleValue')?.value==='/Applications/Orca.app/');await ctrl('saveRule');
  await ready('#rulesList','/Applications/Orca.app/');await snap('policy');
  await ctrl('preview');await p.fill('#testDest','https://www.youtube.com/');await ctrl('decide');await ready('#decision','走节点');
  await p.fill('#testDest','www.baidu.com');await ctrl('decide');await ready('#decision','走本地');
  await p.fill('#testApp','Orca');await ctrl('decide');await ready('#decision','走节点');await ctrl('close');
  await nav('home');await snap('home');accept=false;await p.click('#power');assert.equal(await p.innerText('#powerState'),'代理已关闭');
  accept=true;await p.click('#power');await ready('#powerState','代理已开启');await snap('on');
  await nav('nodes');assert(await p.isDisabled('#probe'));await nav('rules');assert(await p.isDisabled('#localLink'));
  await nav('ip');assert.equal(await p.locator('#tests a').count(),6);await snap('ip');
  await p.emulateMedia({colorScheme:'dark'});await p.setViewportSize({width:380,height:770});
  for(const tab of ['home','nodes','rules','ip','prefs']){await nav(tab);await snap(tab+'-narrow')}
  await p.emulateMedia({colorScheme:'light'});await p.setViewportSize({width:1100,height:880});
  await p.evaluate(()=>document.querySelector('#note').hidden=true);
  console.log('PASS Mac full dashboard with isolated 171-node vault, updates, paginated sort, address masking, routing preview, IP links and proxy coexistence controls');
  await p.click('[data-page=link]');await snap('pair');
  await click('card');
  assert(await p.evaluate(()=>copied.startsWith('CN1.')&&copied.endsWith('~192.168.11.50')));
  await p.fill('#code','invalid');
  await click('pair');
  assert.match(await p.innerText('#note'),/无效/);
  assert.equal(await p.inputValue('#code'),'');
  accept=false;await p.fill('#code',card);await click('pair');
  assert(!actions.includes('pair'));
  accept=true;await p.fill('#code',card);await click('pair');
  await status('已直连');
  await p.reload();await status('已直连');
  await p.waitForSelector('#offerAccept');
  await ready('#powerState','代理已开启');
  assert.equal(await p.inputValue('#filterGroup'),'*');
  assert.match(await p.innerText('#offerCounts'),/171 个节点 · 2 个分组 · 2 个订阅/);
  const oldOffer=await p.getAttribute('#offerAccept','data-id');
  await nav('nodes');await p.selectOption('#filterGroup','');await p.fill('#search','no results');await ctrl('groups');
  await nav('home');await p.waitForSelector('#offerNotice');await p.click('#offerNotice button');
  assert(await p.isVisible('#libraryOffer'));assert(!await p.isVisible('#offerNotice'));
  accept=false;await click('libraryAccept');assert(!actions.includes('libraryAccept'));
  await click('libraryDecline');assert(actions.includes('libraryDecline'));
  await p.waitForFunction(v=>document.querySelector('#offerAccept').dataset.id!==v&&document.querySelector('#offerAccept').offsetWidth>0,oldOffer);
  await snap('receive');
  await p.emulateMedia({colorScheme:'dark'});await p.setViewportSize({width:380,height:750});await snap('receive-narrow');
  await p.emulateMedia({colorScheme:'light'});await p.setViewportSize({width:1100,height:880});
  accept=true;await click('libraryAccept');await ready('#offerResult','新增 171 个节点');
  assert.equal(actions.filter(a=>a==='libraryAccept').length,1);
  await p.click('#offerList');await ready('#nodeCount','344 个节点');
  assert.equal(await p.inputValue('#search'),'');assert.equal(await p.inputValue('#filterGroup'),'*');
  assert.equal(await p.innerText('#nodeCount'),'344 个节点');
  await p.fill('#search','Windows 节点 001');await ready('#nodeCount','1 / 344');
  assert(!await p.innerText('body').then(x=>x.includes('transfer-private')||x.includes('test-transfer-credential')||x.includes('transfer.example.test')));
  await p.fill('#search','');await nav('home');await ready('#powerState','代理已开启');await nav('link');
  console.log('PASS paired transfer notice, dismiss, decline, fresh offer, accept, validation, dedup-safe totals and no proxy switch');
  assert(!await p.locator('#identity').isVisible());
  await click('manage');assert(await p.locator('#identity').isVisible());await click('manage');
  assert.equal(await p.locator('#remote code').innerText(),'http://portal.test');
  assert.equal(await p.locator('#local code').count(),0);
  await click('add');
  assert(await p.locator('#web').isVisible());assert(!await p.locator('#ip').isVisible());
  await p.fill('#url','https://not-shared.test');
  await click('share');
  assert.match(await p.innerText('#siteError'),/地址/);
  await p.fill('#url','https://docs.test');await snap('website');
  accept=false;await click('share');assert(!actions.includes('resolve')&&!actions.includes('webStart'));
  accept='dns';await click('share');
  assert(actions.includes('resolve')&&!actions.includes('webStart'));
  assert(await p.locator('#web').isVisible());
  accept=true;await click('share');assert.equal(await p.locator('#local code').innerText(),'https://docs.test');
  await p.reload();await status('已直连');await snap('online');
  await p.emulateMedia({colorScheme:'dark'});await p.setViewportSize({width:400,height:820});
  await p.click('#services summary');
  await snap('dark');
  await click('orcaStart');assert(!await p.locator('#allowOrca').isChecked());
  await click('orcaCancel');assert(!actions.includes('orcaStart'));
  await click('orcaStart');await click('orcaConfirm');assert.match(await p.innerText('#note'),/Orca/);
  await click('webStop');assert.equal(await p.locator('#local code').count(),0);
  const opening=p.waitForResponse(r=>r.url().endsWith('/action')&&r.request().postDataJSON().op==='webOpen');
  await click('webOpen');const {local}=await (await opening).json();
  await login(local,new URL(url).origin+'/');
  await click('webClose');
  await p.evaluate(()=>{draw({...state,view:{...state.view,remote:[{id:'x',kind:'web',origin:'<svg onload=bad()>'}]}})});
  assert.equal(await p.locator('#remote svg').count(),0);
  await click('connect');await status('已配对');
  await p.click('#relayLabel');
  await p.fill('#relayKey','zrok2 enable sample_account_for_qa');
  await click('relaySave');
  await p.waitForFunction(()=>document.querySelector('#relayLabel').textContent.includes('已启用'));
  assert.equal(await p.inputValue('#relayKey'),'');
  assert.equal(await p.evaluate(()=>JSON.stringify(state).includes('sample_account_for_qa')),false);
  await p.click('#relayLabel');await click('relayReset');
  await p.waitForFunction(()=>document.querySelector('#relayLabel').textContent.includes('设置'));
  await p.evaluate(()=>draw({...state,connecting:true,relay:'connected',view:{...state.view,route:'zrok'}}));
  await status('zrok 中继');await p.evaluate(async()=>draw(await run('status')));
  await click('connect');await status('已直连');
  await nav('home');await p.click('#power');await ready('#powerState','代理已关闭');
  await nav('rules');await ctrl('strict');await p.waitForSelector('#splitPanel',{state:'hidden'});
  await nav('home');await p.click('#power');await ready('#powerState','代理已开启');await status('已配对');
  await p.click('#power');await ready('#powerState','代理已关闭');await nav('link');
  await click('forget');await status('尚未配对');
  await click('quit');await status('已关闭');
  assert.equal(await p.evaluate(()=>sessionStorage.getItem('session')),null);
  assert.deepEqual(foreign,[]);assert.deepEqual(errors,[]);
  assert(dialogs>=7);
  console.log('PASS real Mac panel assets and dashboard under Edge with simulated adapters, pairing, cancel, site controls, cleanup and dark mode');
 }finally{await browser.close()}
}
async function run(){
 if(!installed)throw Error('no local Chromium browser');
 fs.mkdirSync(out,{recursive:true});
 const cp=spawn(path.join(root,'work','dependencies','CakeNet.Direct.test.exe'),['-test.run=^TestPanelBrowser$','-test.timeout=175s'],
  {cwd:path.join(root,'NativeLink'),windowsHide:true,env:{...process.env,CAKENET_TEST_LOCAL_PANEL:'1'},stdio:['ignore','pipe','pipe']});
 const end=new Promise((resolve,reject)=>{cp.on('error',reject);cp.on('exit',resolve)});
 try{
  let tested=false;
  for await(const line of createInterface({input:cp.stdout})){
   if(line.startsWith('PANEL_FIXTURE ')){
    const [,url,card]=line.split(' ');await panel(url,card);tested=true;
   }else if(line.includes('FAIL'))throw Error('browser fixture failed');
  }
  assert(tested);assert.equal(await end,0);
 }finally{if(cp.exitCode===null)cp.kill()}
}
run().catch(e=>{console.error(String(e.stack).replace(/#[A-Z2-7]{40,}/g,'#test').replace(/CN1\.[A-Za-z0-9_-]+/g,'card'));process.exitCode=1});
