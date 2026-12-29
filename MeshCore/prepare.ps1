# This script runs with MeshCore as the current directory. It rebuilds the
# overlay from the pinned, verified module without editing the module cache.
$ErrorActionPreference='Stop'
$tags='ts_omit_logtail,ts_omit_netlog,ts_omit_portmapper,ts_omit_serve,ts_omit_webclient,ts_omit_ssh,ts_omit_clientupdate,ts_omit_advertiseexitnode,ts_omit_advertiseroutes,ts_omit_portlist,ts_omit_drive,ts_omit_capture,ts_omit_acme,ts_omit_useexitnode,ts_omit_useroutes,ts_omit_appconnectors,ts_omit_oauthkey,ts_omit_cachenetmap'
$stage=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\work\mesh-build'))
$null=New-Item -ItemType Directory -Path $stage -Force
$utf8=[Text.UTF8Encoding]::new($false)
$mod=go mod download -json tailscale.com | ConvertFrom-Json
if($LASTEXITCODE -ne 0 -or $mod.Sum -ne 'h1:bb6JzjVaZep7yubUtNWRtkZuuTHkznY0Q6L5qxzbhp8=' -or $mod.Version -ne 'v1.106.8'){throw 'Unexpected Tailscale module.'}
if((Get-FileHash -LiteralPath $mod.Zip).Hash -ne '6970A1BF582920CAF8A389DF3CB0D5E8CB2ED7F85FD4014EC803FB4689B9534B'){throw 'Unexpected Go archive.'}
$version='tailscale.com@v1.106.8'
$ts=Join-Path $stage $version
Add-Type -AssemblyName System.IO.Compression.FileSystem
if(!(Test-Path -LiteralPath $ts)){[IO.Compression.ZipFile]::ExtractToDirectory($mod.Zip,$stage)}
# A local copy is required because Go disallows overlays in the module cache.
# Check the complete input tree against the verified download before re-use.
$orig=[IO.Compression.ZipFile]::OpenRead($mod.Zip)
$sha=[Security.Cryptography.SHA256]::Create()
try{
    $count=0
    foreach($part in $orig.Entries){
        if(!$part.Name){continue}
        $path=[IO.Path]::GetFullPath((Join-Path $stage $part.FullName))
        if(!$path.StartsWith($ts+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Unexpected component path.'}
        $local=[IO.File]::OpenRead($path)
        try{$a=[Convert]::ToBase64String($sha.ComputeHash($local))}finally{$local.Dispose()}
        $upstream=$part.Open()
        try{$b=[Convert]::ToBase64String($sha.ComputeHash($upstream))}finally{$upstream.Dispose()}
        if($a -cne $b){throw 'Component input file differs from the pinned release.'}
        $count++
    }
    if([IO.Directory]::GetFiles($ts,'*',[IO.SearchOption]::AllDirectories).Length -ne $count){throw 'Unexpected files in build module.'}
}finally{$sha.Dispose();$orig.Dispose()}
$modfile=Join-Path $stage 'core.mod'
Copy-Item -LiteralPath 'go.mod' -Destination $modfile -Force
Copy-Item -LiteralPath 'go.sum' -Destination (Join-Path $stage 'core.sum') -Force
go mod edit -modfile "$modfile" "-replace=tailscale.com=../work/mesh-build/$version"
if($LASTEXITCODE){throw 'Unable to prepare Go source.'}
$shell=Join-Path $ts 'util\osshare\filesharingstatus_windows.go'
$peer=Join-Path $ts 'feature\taildrop\peerapi.go'
if((Get-FileHash -LiteralPath $shell).Hash -ne '2C1AB9A51A93D461C2023E8244AD60C4E65C4F7E2AC581380BCE3B64A84FCCCA' -or
   (Get-FileHash -LiteralPath $peer).Hash -ne 'CC700AA938A5171A2DD3724BA03B4506BDFA4969DF71A3C6D451BF4EE15908FB'){throw 'Unexpected Taildrop source. Review compatibility before upgrading.'}
$before=[IO.File]::ReadAllText($peer)
$anchor='func handlePeerPut(h ipnlocal.PeerAPIHandler, w http.ResponseWriter, r *http.Request) {'
$guard=@'
    release, allowed := dropgate.Begin(h.IsSelfUntagged(), w, r)
    if !allowed { return }
    defer release()
'@
$after=$before.Replace('import (',"import (`n    `"cakenet.local/meshcore/dropgate`"").Replace($anchor,$anchor+"`n"+$guard)
if(!$after.Contains('defer release()') -or !$after.Contains('"cakenet.local/meshcore/dropgate"')){throw 'Unknown Taildrop layout.'}
$inbound=Join-Path $stage 'guarded.go'
[IO.File]::WriteAllText($inbound,$after,$utf8)
$replace=@{}
$replace[$peer]=$inbound
$replace[$shell]=Join-Path $PSScriptRoot 'compat\shell.go.txt'
$overlay=Join-Path $stage 'overlay.json'
[IO.File]::WriteAllText($overlay,(@{Replace=$replace}|ConvertTo-Json -Depth 4),$utf8)
