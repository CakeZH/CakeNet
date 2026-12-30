[CmdletBinding()]
param([switch]$Test,[switch]$Mac,[switch]$Stage)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$oldEnv=@{}
foreach($key in 'PATH','GOPATH','GOCACHE','GOENV','GOTOOLCHAIN','GOPROXY','GOSUMDB','GOTELEMETRY','GOMAXPROCS','CGO_ENABLED','GOFLAGS','GOROOT','GOWORK','GOOS','GOARCH','GOEXPERIMENT','GOAMD64'){
    $oldEnv[$key]=[Environment]::GetEnvironmentVariable($key,'Process')
}
Push-Location -LiteralPath $PSScriptRoot
try{
    $work=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\work'))
    $deps=Join-Path $work 'dependencies'
    $null=New-Item -ItemType Directory -Path $deps -Force
    $sdk=Join-Path $deps 'go1.27.5'
    $zip=Join-Path $deps 'go1.27.5.windows-amd64.zip'
    if(!(Test-Path -LiteralPath $zip)){
        curl.exe --fail --silent --show-error --location --max-time 360 --retry 2 --output $zip 'https://dl.google.com/go/go1.27.5.windows-amd64.zip'
        if($LASTEXITCODE){throw 'Go package unavailable.'}
    }
    if((Get-FileHash -LiteralPath $zip).Hash -ne 'D32FAC0B088B92C35DF5C230FD5E8A71F3B68C5196C5C53DD349CBCB989E1847'){throw 'Go SDK archive hash mismatch.'}
    if(!(Test-Path -LiteralPath $sdk)){
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [IO.Compression.ZipFile]::ExtractToDirectory($zip,$sdk)
    }
    $env:GOROOT=Join-Path $sdk 'go'
    $goBin=Join-Path $env:GOROOT 'bin'
    if((Get-FileHash -LiteralPath (Join-Path $goBin 'go.exe')).Hash -ne 'CD2B16395B939317E74E2237612EBD7A95CCA6D423427F71905FB26341CDB109'){throw 'Go toolchain mismatch.'}
    $env:PATH=$goBin+';'+$env:PATH
    $env:GOENV='off'
    $env:GOWORK='off'
    $env:GOFLAGS=''
    $env:GOTOOLCHAIN='local'
    $env:GOPROXY='https://proxy.golang.org'
    $env:GOSUMDB='sum.golang.org'
    $env:GOTELEMETRY='off'
    $env:CGO_ENABLED='0'
    $env:GOMAXPROCS='6'
    $env:GOPATH=Join-Path $work 'go'
    $env:GOCACHE=Join-Path $work 'go-cache'
    $env:GOOS='windows'
    $env:GOARCH='amd64'
    $env:GOAMD64='v1'
    $env:GOEXPERIMENT=''
    go mod download
    if($LASTEXITCODE){throw 'Go module download failed.'}
    go mod verify
    if($LASTEXITCODE){throw 'Go module verification failed.'}
    if($Test){
        go vet -mod=readonly ./...
        if($LASTEXITCODE){throw 'Device host vet failed.'}
        go test -mod=readonly -trimpath -buildvcs=false -timeout 120s -count=1 -v ./...
        if($LASTEXITCODE){throw 'Direct link tests failed.'}
        go test -c -mod=readonly -trimpath -buildvcs=false -o (Join-Path $deps 'CakeNet.Direct.test.exe') .
        if($LASTEXITCODE){throw 'Cross-process test build failed.'}
    }
    $bin=Join-Path $deps 'CakeNet.Direct.exe'
    go build -mod=readonly -trimpath -buildvcs=false -ldflags '-s -w' -o $bin .
    if($LASTEXITCODE){throw 'Device host compilation failed.'}
    $metadata=go version -m $bin
    if($LASTEXITCODE -or ($metadata|Select-String -Pattern 'tailscale|tsnet|derp|wireguard')){throw 'Unexpected dependencies in Windows host.'}
    . .\notices.ps1
    if($Mac){
        $version=([xml](Get-Content -LiteralPath '..\FlowRoute\FlowRoute.csproj' -Encoding UTF8 -Raw)).Project.PropertyGroup.Version
        if($version -notmatch '^\d+\.\d+\.\d+(-preview\.\d+)?$'){throw 'Invalid project version.'}
        $where=if($Stage){'out\candidate'}else{'dist'}
        $release=Join-Path (Split-Path $work -Parent) "$where\$version\macOS"
        $null=New-Item -ItemType Directory -Force -Path $release
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $macCores=@{
            amd64=@('64','FEB840618E02B5DF981A920F19B00222C5FF939DFDE8E56AC2F7B2CF5A91E6DA','139EA095C50636B6A6E15A06D0370ADF1840A30BE0DFC0D9962E248AD095E2C3')
            arm64=@('arm64-v8a','C3557DF4142391C5D10E9F05EF35BD7ED5EA0BB6E6D847EEB03EC350DB2F130D','382A6DA7BA6F36AE88BC2E44BC72D2CF2D22C5F8D18E5F7473BC8121B214AFAD')
        }
        foreach($arch in 'arm64','amd64'){
            $core=$macCores[$arch]
            $name='Xray-macos-'+$core[0]+'.zip'
            $archive=Join-Path $deps $name
            if(!(Test-Path -LiteralPath $archive)){
                curl.exe --fail --silent --show-error --location --max-time 360 --retry 2 --output $archive "https://github.com/XTLS/Xray-core/releases/download/v26.12.22/$name"
                if($LASTEXITCODE){throw 'Mac Xray package unavailable.'}
            }
            if((Get-FileHash -LiteralPath $archive).Hash -ne $core[1]){throw 'Mac Xray archive mismatch.'}
            $tool=Join-Path $deps ('xray-'+$arch)
            $bundle=[IO.Compression.ZipFile]::OpenRead($archive)
            try{[IO.Compression.ZipFileExtensions]::ExtractToFile($bundle.GetEntry('xray'),$tool,$true)}
            finally{$bundle.Dispose()}
            if((Get-FileHash -LiteralPath $tool).Hash -ne $core[2]){throw 'Mac Xray executable mismatch.'}
            $env:GOOS='darwin'
            $env:GOARCH=$arch
            go vet -mod=readonly ./...
            if($LASTEXITCODE){throw 'Mac checks failed.'}
            $bin=Join-Path $deps ('CakeNet-mac-'+$arch)
            $helper=Join-Path $deps ('network-'+$arch)
            go build -mod=readonly -trimpath -buildvcs=false -ldflags '-s -w' -o $helper ./cmd/netagent
            if($LASTEXITCODE){throw 'Mac network agent build failed.'}
            $digest=(Get-FileHash -LiteralPath $helper).Hash.ToLowerInvariant()
            go build -mod=readonly -trimpath -buildvcs=false -ldflags "-s -w -X cakenet.local/link/internal/macproxy.agentHash=$digest" -o $bin .
            if($LASTEXITCODE){throw 'Mac host build failed.'}
            $metadata=go version -m $bin
            if($LASTEXITCODE -or ($metadata|Select-String -Pattern 'tailscale|tsnet|derp|wireguard')){throw 'Unexpected Mac dependencies.'}
            $env:GOOS='windows'
            $env:GOARCH='amd64'
        }
        go run -mod=readonly -trimpath -buildvcs=false ./cmd/packmac $version (Join-Path $deps 'CakeNet-mac-amd64') (Join-Path $deps 'CakeNet-mac-arm64') $release
        if($LASTEXITCODE){throw 'Mac packaging failed.'}
    }
}
finally{
    foreach($key in $oldEnv.Keys){[Environment]::SetEnvironmentVariable($key,$oldEnv[$key],'Process')}
    Pop-Location
}
