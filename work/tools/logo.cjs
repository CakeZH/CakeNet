const {chromium}=require("playwright-core"),fs=require('fs'),path=require("path");
const root=path.resolve(__dirname,'../..'),ui=path.join(root,'FlowRoute/UI');
const readSvg=s=>fs.readFileSync(path.join(ui,s),'utf8');
const designs=[['Ink','墨白'],['Cedar','松影'],['Clay','陶杏'],['Classic','经典蓝']];
const preview=path.join(root,'work/qa');
fs.mkdirSync(preview,{recursive:true});
(async()=>{
const browser=await chromium.launch({executablePath:'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',headless:true,args:['--disable-background-networking']});
const page=await browser.newPage();
for(const [id] of designs){
const normal=readSvg(id+'.svg'),small=readSvg(id+'-small.svg');
const sizes=[16,20,24,32,40,48,64,128,256],header=Buffer.alloc(6+sizes.length*16);header.writeUInt16LE(1,2);header.writeUInt16LE(sizes.length,4);
const parts=[header];let offset=header.length;
for(const [i,n] of sizes.entries()){
const data=await page.evaluate(async ({n,shape})=>{
const cv=document.createElement('canvas');cv.width=cv.height=n;
const img=new Image(n,n);img.src='data:image/svg+xml;charset=utf-8,'+encodeURIComponent(shape.replace('width="64" height="64"','width="'+n+'" height="'+n+'"'));await img.decode();
cv.getContext("2d").drawImage(img,0,0,n,n);
return cv.toDataURL('image/png').split(',')[1];
},{n,shape:n<=24?small:normal});
const image=Buffer.from(data,'base64'),idx=6+16*i;
if([16,32,256].includes(n))fs.writeFileSync(path.join(preview,id+n+'.png'),image);
header[idx]=header[idx+1]=n%256;header.writeUInt16LE(1,idx+4);header.writeUInt16LE(32,idx+6);header.writeUInt32LE(image.length,idx+8);header.writeUInt32LE(offset,idx+12);
parts.push(image);offset+=image.length;
}
fs.writeFileSync(path.join(ui,id+'.ico'),Buffer.concat(parts));
}
const preferred=process.argv[2]||'Ink';
if(!designs.some(([id])=>id===preferred))throw Error('Unknown design');
fs.copyFileSync(path.join(ui,preferred+'.ico'),path.join(ui,'App.ico'));
for(const ext of ['.svg','-small.svg'])fs.copyFileSync(path.join(ui,preferred+ext),path.join(ui,'CakeNet'+ext));
const img=(id,size)=>'data:image/png;base64,'+fs.readFileSync(path.join(preview,id+size+'.png')).toString('base64');
await page.setViewportSize({width:1080,height:398});
await page.setContent(`<!DOCTYPE html><meta charset=utf-8><style>
*{box-sizing:border-box}body{margin:0;background:#f6f5f2;font:16px "Microsoft YaHei UI";color:#272827;padding:32px 42px}
header,main,footer{display:flex;justify-content:space-between;align-items:center}header{margin-bottom:22px}
b{font:600 28px "Segoe UI";letter-spacing:-1px}header span{font-size:15px;color:#797a76}main{gap:16px}
article{flex:1;display:flex;align-items:center;justify-content:center;flex-direction:column;background:white;border:1px solid #e9e8e4;border-radius:20px;height:272px}
img{display:block}strong{font-weight:600;letter-spacing:.5px;font-size:17px;margin:17px 0 19px}footer{align-items:center;gap:21px}
footer i{background:#303230;border-radius:7px;padding:8px}
</style><header><b>CakeNet</b><span>应用图标　/　任务栏　/　托盘</span></header>
<main>${designs.map(([id,label],i)=>`<article><img width="124" src="${img(id,256)}"><strong>${String.fromCharCode(65+i)}　${label}</strong><footer><img src="${img(id,32)}"><img src="${img(id,16)}"><i><img src="${img(id,16)}"></i></footer></article>`).join('')}</main>`);
await page.screenshot({path:path.join(preview,'IconChoices.png')});
await browser.close();})().catch(err=>{console.error(err.message);process.exit(1)});
