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
  await snap('pair');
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
  await click('connect');await status('已直连');
  await click('manage');await click('forget');await status('尚未配对');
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
 const cp=spawn(path.join(root,'work','dependencies','CakeNet.Direct.test.exe'),['-test.run=^TestPanelBrowser$','-test.timeout=90s'],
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
