# Include licensing for both direct clients. No network code is patched.
$rootDir=(Resolve-Path -LiteralPath '..').Path
$goRoot=go env GOROOT
$modules=@()
try{
    foreach($platform in 'windows','darwin'){
        $env:GOOS=$platform
        $modules+=@(go list -mod=readonly -deps -f '{{with .Module}}{{.Path}}|{{.Version}}|{{.Dir}}{{end}}' . | Where-Object {$_ -and !$_.StartsWith('cakenet.local/')})
        if($LASTEXITCODE){throw 'Cannot enumerate linked dependencies.'}
    }
}finally{$env:GOOS='windows'}
$modules=@($modules|Sort-Object -Unique)
if(!$modules.Count -or ($modules|Select-String -Pattern 'tailscale|tsnet|wireguard')){throw 'Unexpected device host dependencies.'}
$notices=[Text.StringBuilder]::new()
[void]$notices.AppendLine('CakeNet Direct for Windows and macOS')
[void]$notices.AppendLine('Pinned module versions are in NativeLink/go.mod and NativeLink/go.sum.')
function Add-CoreNotice([string] $name,[string] $file){
    [void]$notices.AppendLine()
    [void]$notices.AppendLine("-----------------------------------------------------------------------")
    [void]$notices.AppendLine("$name  /  $([IO.Path]::GetFileName($file))")
    [void]$notices.AppendLine()
    [void]$notices.AppendLine([IO.File]::ReadAllText($file).TrimEnd())
}
Add-CoreNotice 'Go 1.27.5 runtime' (Join-Path $goRoot 'LICENSE')
foreach($entry in $modules){
    $part=$entry.Split('|')
    $title="$($part[0]) $($part[1])"
    $files=@(Get-ChildItem -LiteralPath $part[2] -File|Where-Object {$_.Name -match '^(LICENSE|LICENCE|COPYING|NOTICE|PATENTS|AUTHORS)(\.(txt|md))?$'}|Sort-Object Name)
    if(!$files.Count){throw "Missing notices for $title"}
    foreach($file in $files){Add-CoreNotice $title $file.FullName}
}
[IO.File]::WriteAllText((Join-Path $rootDir 'Licenses\Embedded-Notices.txt'),$notices.ToString().Replace("`r`n","`n"),[Text.UTF8Encoding]::new($false))
"Included licenses for $($modules.Count) embedded dependencies and Go."
