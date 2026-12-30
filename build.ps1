[CmdletBinding()]
param([switch]$Test,[switch]$Stage,[switch]$Mac)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$env:DOTNET_CLI_TELEMETRY_OPTOUT='1'
Push-Location -LiteralPath $PSScriptRoot
try {
    $version=([xml](Get-Content -LiteralPath 'FlowRoute\FlowRoute.csproj' -Encoding UTF8 -Raw)).Project.PropertyGroup.Version
    if($version -notmatch '^\d+\.\d+\.\d+(-preview\.\d+)?$'){throw 'Invalid project version.'}
    if(!(Get-Command dotnet -ErrorAction SilentlyContinue)){throw 'Install .NET 10 SDK as described in BUILD.md.'}
    $sdk=dotnet --version
    if($LASTEXITCODE -or $sdk -notmatch '^10\.0\.4\d\d$'){throw 'Use .NET SDK 10.0.405 or a later 10.0.4xx patch as specified in global.json.'}
    $deps=Join-Path $PSScriptRoot 'work\dependencies'
    $bundle=Join-Path $deps 'Xray.zip'
    $archiveHash='911102B2E68F91E38C44A54081657C25C586A1F4119A809B68E24C2E382A369D'
    $exeHash='AE822A90C80378365C4656B6606B3F226D36AA7CD4C1255C37FB8F031FCAB3EB'
    $driverHash='E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'
    New-Item -Path $deps -ItemType Directory -Force | Out-Null
    if(!(Test-Path -LiteralPath $bundle)){
        Invoke-WebRequest -Uri 'https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-windows-64.zip' -UseBasicParsing -OutFile $bundle -TimeoutSec 240
    }
    if((Get-FileHash -LiteralPath $bundle -Algorithm SHA256).Hash -ne $archiveHash){throw 'Unexpected Xray release archive.'}
    Expand-Archive -LiteralPath $bundle -DestinationPath (Join-Path $deps 'xray') -Force
    if((Get-FileHash -LiteralPath (Join-Path $deps 'xray\xray.exe') -Algorithm SHA256).Hash -ne $exeHash){throw 'Unexpected core binary.'}
    if((Get-FileHash -LiteralPath (Join-Path $deps 'xray\wintun.dll') -Algorithm SHA256).Hash -ne $driverHash){throw 'Unexpected Wintun binary.'}
    if((Get-AuthenticodeSignature -LiteralPath (Join-Path $deps 'xray\wintun.dll')).Status -ne 'Valid'){throw 'Invalid driver signature.'}
    & (Join-Path $PSScriptRoot 'NativeLink\build.ps1') -Test:$Test -Mac:$Mac -Stage:$Stage
    if($Test) {
        dotnet run --project Checks
        if($LASTEXITCODE){throw 'Local tests failed.'}
        dotnet run --no-build --project Checks -- --ssh-cross
        if($LASTEXITCODE){throw 'Desktop direct-link integration failed.'}
    }
    $dest=Join-Path $PSScriptRoot 'out\publish'
    dotnet publish FlowRoute\FlowRoute.csproj -c Release -r win-x64 --self-contained true -p:RuntimeFrameworkVersion=10.0.16 -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o $dest -v:minimal
    if($LASTEXITCODE){throw 'Publish failed.'}
    $releaseBase=if($Stage){'out\candidate'}else{'dist'}
    $release=Join-Path (Join-Path $PSScriptRoot $releaseBase) $version
    $output=Join-Path $release 'CakeNet'
    $null=New-Item -Path $output -ItemType Directory -Force
    $file=Join-Path $output 'CakeNet.exe'
    if(Get-Process -Name 'CakeNet' -ErrorAction SilentlyContinue|Where-Object {$_.Path -eq $file}){
        throw 'Exit the copy running in this output folder or use -Stage.'
    }
    $published=Join-Path $dest 'CakeNet.exe'
    if((Get-Item -LiteralPath $published).VersionInfo.ProductVersion -ne $version){throw 'Release version mismatch.'}
    Copy-Item -LiteralPath $published -Destination $file -Force
    $hash=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    ($hash+'  CakeNet.exe')|Set-Content -LiteralPath (Join-Path $output 'SHA256.txt') -Encoding ASCII

    # Explicit allowlist. Runtime data, developer logs, unrelated output files and
    # credentials cannot be picked up by a recursive archive or a loose wildcard.
    $notices=@('Domain-List-Community.txt','DotNet-Desktop.txt','DotNet-Notices.txt','DotNet.txt','Embedded-Notices.txt',
        'Lucide.txt','README.md','WebView2-Notices.txt','WebView2.txt','Wintun.txt','Xray-MPL-2.0.txt')
    $documents=@('LICENSE','QUICKSTART.txt','PRIVACY.md','SECURITY.md','docs/GUIDE.md','docs/ENGLISH.md','docs/DIRECT.md','docs/MACOS.md')+
        @($notices|ForEach-Object {'Licenses/'+$_})
    foreach($relative in $documents){
        $source=Get-Item -LiteralPath (Join-Path $PSScriptRoot $relative)
        if($source.Attributes -band [IO.FileAttributes]::ReparsePoint -or $source.Length -gt 2000000){throw 'Unexpected release document.'}
        $to=Join-Path $output $relative
        $null=New-Item -Path (Split-Path -LiteralPath $to) -ItemType Directory -Force
        Copy-Item -LiteralPath $source.FullName -Destination $to -Force
    }
    Add-Type -AssemblyName System.IO.Compression,System.IO.Compression.FileSystem
    $zipName='CakeNet-'+$version+'-win-x64.zip'
    $zip=Join-Path $release $zipName
    $staging=Join-Path $PSScriptRoot ('out\app-'+[guid]::NewGuid().ToString('N')+'.zip')
    $bundleFiles=@('CakeNet.exe','SHA256.txt')+$documents
    $writer=[IO.Compression.ZipFile]::Open($staging,[IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach($relative in $bundleFiles){
            $entry=$writer.CreateEntry(('CakeNet/'+$relative),[IO.Compression.CompressionLevel]::Fastest)
            $entry.LastWriteTime=[DateTimeOffset]::new(2026,12,30,0,0,0,[TimeSpan]::Zero)
            $sourceStream=[IO.File]::OpenRead((Join-Path $output $relative))
            try{
                $zipStream=$entry.Open()
                try{$sourceStream.CopyTo($zipStream)}finally{$zipStream.Dispose()}
            }finally{$sourceStream.Dispose()}
        }
    } finally {$writer.Dispose()}
    $check=[IO.Compression.ZipFile]::OpenRead($staging)
    try {
        if($check.Entries.Count -ne $bundleFiles.Count){throw 'Incorrect archive length.'}
        foreach($relative in $bundleFiles){
            $entry=$check.GetEntry('CakeNet/'+$relative)
            if(!$entry){throw 'Missing release file.'}
            $inputStream=$entry.Open()
            try{$sha=(Get-FileHash -InputStream $inputStream -Algorithm SHA256).Hash}finally{$inputStream.Dispose()}
            if($sha -ne (Get-FileHash -LiteralPath (Join-Path $output $relative)).Hash){throw 'Release file hash mismatch.'}
        }
    } finally {$check.Dispose()}
    Move-Item -LiteralPath $staging -Destination $zip -Force
    $zipSha=(Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    $zipSha+'  '+$zipName|Set-Content -LiteralPath (Join-Path $release 'SHA256SUMS.txt') -Encoding ASCII
    Write-Output "Built $file"
    Write-Output "SHA256 $hash"
    Write-Output "Verified $($bundleFiles.Count) files in $zipName"
    Write-Output "Package SHA256 $zipSha"
}
finally {Pop-Location}
