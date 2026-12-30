# Optional, offline-only. The desktop application embeds the reviewed output.
# Input https://codeload.github.com/v2fly/domain-list-community/zip/4cd51a28285acfbbc095d6e1d92dd625b9e365f0
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Archive)
$ErrorActionPreference='Stop'
$revision='4cd51a28285acfbbc095d6e1d92dd625b9e365f0'
$expected='D837A4EDCCD73AACB42BC449365595B6F065282A9C78036458098FD8F08A141F'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
Add-Type -AssemblyName System.IO.Compression,System.IO.Compression.FileSystem
$stream=[IO.File]::Open((Resolve-Path -LiteralPath $Archive).Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
try {
    $sha=[Security.Cryptography.SHA256]::Create()
    try { $actual=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','') }finally{$sha.Dispose()}
    if($actual -cne $expected){throw 'Expected the pinned domain-list-community archive.'}
    $stream.Position=0
    $zip=[IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Read)
    function Read-CakeDomainData([string]$Name) {
        $part=$zip.GetEntry("domain-list-community-$revision/$Name")
        if(!$part -or $part.Length -gt 150000){throw "Unexpected data file $Name"}
        $reader=[IO.StreamReader]::new($part.Open())
        try { $reader.ReadToEnd().Replace("$([char]13)",'') }finally{$reader.Dispose()}
    }
    $groups=[ordered]@{
        google=@('google','google-play','google-deepmind','google-scholar','googlefcm','google-trust-services')
        youtube=@('youtube')
        openai=@('openai')
        source=@('github','github-copilot','gitlab')
        ai=@('anthropic','cursor','windsurf','jetbrains-ai','huggingface')
        packages=@('npmjs','python','rust','golang','nodejs','docker')
    }
    # Small service-specific additions. Never add a shared cloud provider suffix.
    $extra=@{
        google=@('google.dev','googleapis.com','gstatic.com','googleusercontent.com','gemini.google')
        openai=@('auth0.openai.com','oaistatic.com','oaiusercontent.com','chatgpt.com','openai.com','openaiassets.blob.core.windows.net','cdn.oaistatic.com')
        youtube=@('ytimg.com','youtu.be','googlevideo.com','youtube-nocookie.com','youtube.com','youtubei.googleapis.com')
        source=@('github.com','githubassets.com','githubusercontent.com','githubcopilot.com','bitbucket.org','bitbucket.io','visualstudio.com','vscode.dev','vscode-cdn.net','vscode-unpkg.net','vscode-webview.net','dev.azure.com')
        ai=@('openrouter.ai','claude.ai','claude.com','anthropic.com','cursor.com','cursor.sh','codeium.com')
        packages=@('nuget.org','yarnpkg.com','rubygems.org','maven.org','gradle.org','packagist.org')
    }
    $lines=[Collections.Generic.List[string]]::new()
    foreach($key in $groups.Keys){
        $set=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach($name in $groups[$key]){
            $body=Read-CakeDomainData "data/$name"
            foreach($line in ($body -split "\n")){
                $part=($line -split '#',2)[0].Trim().ToLowerInvariant()
                if(!$part -or $part -match '^(?:include|regexp|keyword):|\s+@(?:ads|telemetry)\b'){continue}
                $value=($part -split '\s+')[0]
                if($value -notmatch '^(?:full:)?[a-z0-9-]+(?:\.[a-z0-9-]+)+$'){continue}
                # Exclude typos, ad networks and unrelated acquisitions from the Google preset.
                if($name -eq 'google' -and $value -notmatch '^(?:full:)?(?:google\.[a-z.]{2,12}|(?:gmail|googlemail|googleapis|googleusercontent|googledrive|googlephotos|googlemaps|googleearth|googlecloud|googlesource|googlecode|googleblog|googleplus|googleplay|gstatic|gstaticcnapps|gmodules|recaptcha|chromium|chrome|chromebook|chromecast|gvt[123]|googlezip|googlebot|gcr|1e100|goo|googleweblight|blogger|blogspot)\.[a-z.]+|g\.(?:co|cn|page|dev)|[a-z0-9.-]+\.(?:google|goog|google\.com|googleapis\.com))$'){continue}
                $null=$set.Add($value)
            }
        }
        foreach($name in $extra[$key]){$null=$set.Add($name)}
        $values=[string[]]@($set)
        [Array]::Sort($values,[StringComparer]::Ordinal)
        $lines.Add("[$key]")
        foreach($value in $values){
            $hostName=$value -replace '^full:',''
            if($value -ne $hostName -and $set.Contains($hostName)){continue}
            $covered=$false
            while($hostName.Contains('.')){
                $hostName=$hostName.Substring($hostName.IndexOf('.')+1)
                if($set.Contains($hostName)){$covered=$true;break}
            }
            if(!$covered){$lines.Add($value)}
        }
    }
    $license=Read-CakeDomainData 'LICENSE'
    if(!$license.StartsWith('MIT License')){throw 'Review upstream licensing.'}
    $utf=[Text.UTF8Encoding]::new($false)
    [IO.File]::WriteAllText((Join-Path $root 'NativeLink\internal\macproxy\SiteLists.txt'),(($lines -join [char]10)+[char]10),$utf)
    [IO.File]::WriteAllText((Join-Path $root 'Licenses\Domain-List-Community.txt'),("v2fly/domain-list-community`nhttps://github.com/v2fly/domain-list-community/tree/$revision`n`n"+$license),$utf)
    'Wrote '+($lines.Count-$groups.Count)+' selected domain entries.'
}finally{
    if($zip){$zip.Dispose()}
    $stream.Dispose()
}
