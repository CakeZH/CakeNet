[CmdletBinding()]
param([switch]$Test)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$oldEnv=@{}
foreach($key in 'PATH','GOPATH','GOCACHE','GOENV','GOTOOLCHAIN','GOPROXY','GOSUMDB','GOTELEMETRY','GOMAXPROCS','CGO_ENABLED','GOFLAGS','GOROOT','GOWORK'){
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
    go mod download
    if($LASTEXITCODE){throw 'Go module download failed.'}
    go mod verify
    if($LASTEXITCODE){throw 'Go module verification failed.'}
    . .\prepare.ps1
    if($Test) {
        go test -modfile "$modfile" -mod=readonly -tags "$tags" -overlay "$overlay" -trimpath -buildvcs=false -timeout 140s -count=1 -v ./...
        if($LASTEXITCODE){throw 'Local embedded network tests failed.'}
        # Separate test binary, never embedded or distributed. This lets the
        # .NET checks verify named-pipe identities in both directions.
        go test -c -modfile "$modfile" -mod=readonly -tags "$tags" -overlay "$overlay" -trimpath -buildvcs=false -o (Join-Path $deps 'CakeNet.Ssh.test.exe') .
        if($LASTEXITCODE){throw 'Cross-process test build failed.'}
    }
    go build -modfile "$modfile" -mod=readonly -tags "$tags" -overlay "$overlay" -trimpath -buildvcs=false -ldflags '-s -w' -o (Join-Path $deps 'CakeNet.Link.exe') .
    if($LASTEXITCODE){throw 'Embedded network host compilation failed.'}
    . .\notices.ps1
}
finally{
    foreach($key in $oldEnv.Keys){[Environment]::SetEnvironmentVariable($key,$oldEnv[$key],'Process')}
    Pop-Location
}
