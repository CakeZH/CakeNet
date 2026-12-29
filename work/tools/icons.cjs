const fs=require('fs'),path=require('path');
const base=path.resolve(__dirname,'../../FlowRoute/UI');
const names='shuffle split git-fork route workflow activity panels-top-left network settings-2 settings layers layers-2 shield shield-check shield-alert monitor monitor-cog app-window app-window-mac layout-grid arrow-right arrow-up-right arrow-down arrow-left arrow-down-up move-right plus minus check check-check circle-check circle-help circle-dot circle-alert circle-x x pencil power power-off play square pause rotate-ccw refresh-cw zap search list-filter list-filter-plus list-restart list-tree file-json file-up copy copy-plus trash-2 folder-open download upload star lock-keyhole link link-2 unlink globe globe-lock server server-cog hard-drive ethernet-port cable wifi wifi-off radio radar router plug plug-zap unplug cloud cloud-cog key-round eye eye-off panels-left-right between-horizontal-start pin pin-off ellipsis ellipsis-vertical message-square-warning triangle-alert chevron-right chevron-down chevrons-up-down chevron-left external-link cpu box package component panel-left circle-power book-open terminal scan-search bell list-checks text-search smile clipboard clipboard-check mouse-pointer-click flask-conical sliders-horizontal filter info history clock-3 laptop badge-check ban save shield-off fingerprint laptop-minimal circle-minus square-arrow-out-up-right split circle-play git-branch corner-down-right plus-circle circle-plus tag square-terminal compass sparkle sparkles brain-circuit database'.split(' ');
const obj={};
for(const key of names) {
 const file=path.join(__dirname,'node_modules','lucide-static','icons',key+'.svg');
 if(!fs.existsSync(file)){console.log('missing',key);continue}
 obj[key]=fs.readFileSync(file,'utf8').split('linejoin="round"')[1]?.replace(/^[^>]*>/,'').split('</svg>')[0].trim().replace(/\s+/g,' ');
 if(!obj[key])throw Error(key);
}
fs.writeFileSync(path.join(base,'icons.js'),'const glyphs='+JSON.stringify(obj)+';');
fs.mkdirSync(path.resolve(__dirname,'../../Licenses'),{recursive:true});
fs.copyFileSync(path.join(__dirname,'node_modules/lucide-static/LICENSE'),path.resolve(__dirname,'../../Licenses/Lucide.txt'));
