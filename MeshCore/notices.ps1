# Collect the notices of the modules actually linked into the Windows host.
$rootDir=(Resolve-Path -LiteralPath '..').Path
$goRoot=go env GOROOT
$modules=@(go list -modfile "$modfile" -tags "$tags" -overlay "$overlay" -mod=readonly -deps -f '{{with .Module}}{{.Path}}|{{.Version}}|{{.Dir}}{{end}}' . | Where-Object {$_ -and !$_.StartsWith('cakenet.local/')} | Sort-Object -Unique)
if($LASTEXITCODE -or $modules.Count -lt 1){throw 'Unable to enumerate linked modules.'}
$notices=[Text.StringBuilder]::new()
[void]$notices.AppendLine("CakeNet embedded device connectivity host")
[void]$notices.AppendLine("Uses Tailscale tsnet v1.106.8 with local changes to omit Windows shell integration and require consent for same-user Taildrop receipt.")
[void]$notices.AppendLine("Upstream source available at https://github.com/tailscale/tailscale/tree/v1.106.8")
[void]$notices.AppendLine("The local adaptations and pinned dependency versions are in MeshCore in the source distribution.")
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
