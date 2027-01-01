# Native Windows PowerShell 5.1 / PowerShell 7. No WSL or router SFTP needed.
[CmdletBinding()]
param(
    [ValidateSet('Install', 'Prepare', 'Rollback', 'FixDns', 'RollbackDns', 'AutoWanStatus', 'FixAutoWan', 'RollbackAutoWan', 'Diagnose')]
    [string]$Action = 'Install',
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9.-]*$')]
    [string]$Router = '192.168.131.1',
    [ValidatePattern('^[A-Za-z0-9_][A-Za-z0-9_.-]*$')]
    [string]$SshUser = 'admin',
    [ValidateRange(1, 65535)]
    [int]$Port = 22,
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9.-]*$')]
    [string]$EndpointDomain
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$ssh = (Get-Command ssh.exe -ErrorAction Stop).Source
$target = "$SshUser@$Router"
$originalHash = '06eadcdf069f6c97547e95e062f37c212db8205ade327d9a9d9a3e56143ca879'
$patchedHash = '562befadda20cf8f9e66cc43a4c01971dd7193ec802dec4aa795dd4f17f7af0a'

function Get-ScpLegacyOptions([string]$Scp) {
    # Old OpenSSH uses SCP by default and rejects -O; newer versions need it.
    $ErrorActionPreference = 'Continue'
    $probe = (& $Scp -O 2>&1 | Out-String)
    if ($probe -match '(?i)(unknown|illegal|invalid)\s+option[^\r\n]*O') {
        return
    }
    return '-O'
}

function Invoke-RouterPayload([hashtable]$Files, [string]$Commands) {
    $scp = (Get-Command scp.exe -ErrorAction Stop).Source
    $id = [Guid]::NewGuid().ToString('N')
    $marker = "JETON_FIX_OK_$id"
    $prefix = "/tmp/jeton-fix-$id"
    $stage = Join-Path ([IO.Path]::GetTempPath()) "jeton-fix-$id"
    $sources = @()
    $remoteFiles = @()
    $checks = @()
    try {
        [IO.Directory]::CreateDirectory($stage) | Out-Null
        foreach ($name in ($Files.Keys | Sort-Object)) {
            $dest = Join-Path $stage "jeton-fix-$id-$name"
            if ($name.EndsWith('.sh')) {
                $source = [IO.File]::ReadAllText($Files[$name])
                $source = $source.Replace([string][char]13, '')
                [IO.File]::WriteAllBytes($dest, [Text.Encoding]::UTF8.GetBytes($source))
            } else {
                [IO.File]::Copy($Files[$name], $dest)
            }
            $hash = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLowerInvariant()
            $remote = "$prefix-$name"
            $remoteFiles += $remote
            $sources += $dest
            $checks += "test `$(sha256sum $remote | cut -d ' ' -f1) = '$hash'"
        }
        $scpOptions = @(Get-ScpLegacyOptions $scp) + @('-P', [string]$Port)
        Write-Host "Uploading files to $target using legacy SCP..."
        & $scp @scpOptions @sources ($target + ':/tmp/')
        if ($LASTEXITCODE -ne 0) { throw "SCP upload failed (exit $LASTEXITCODE). No installation attempted." }

        $wrapper = @'
set -eu
prefix=/tmp/jeton-fix-__ID__
trap 'rm -f __FILES__' EXIT HUP INT TERM
__CHECKS__
__COMMANDS__
echo __MARKER__
'@
        $payload = $wrapper.Replace('__ID__', $id).Replace('__FILES__', ($remoteFiles -join ' ')).Replace('__CHECKS__', ($checks -join "`n")).Replace('__COMMANDS__', $Commands).Replace('__MARKER__', $marker)
        $payload = (($payload -split '\r?\n') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) -join '; '
        if ($payload.Contains('"')) { throw 'Unexpected double quote in remote command.' }
        Write-Host "Running $Action on $target (password may be requested again)..."
        $result = & $ssh -T -p $Port $target $payload
        $code = $LASTEXITCODE
        $result | Where-Object { $_ -ne $marker } | Write-Output
        if ($code -ne 0) { throw "Router operation failed (ssh exit $code)." }
        if ($result -notcontains $marker) { throw 'Router did not confirm completion; check installed hash before retrying.' }
        Write-Host "Router confirmed completion: $Action"
    } finally {
        if (Test-Path -LiteralPath $stage) {
            Remove-Item -LiteralPath $stage -Recurse -Force
        }
    }
}

function Invoke-WatchdogAction([string]$PatchedPath) {
    $files = @{ 'installer.sh' = (Join-Path $PSScriptRoot 'install-watchdog.sh') }
    if ($Action -eq 'Rollback') {
        $body = @'
sh ${prefix}-installer.sh --rollback
sha256sum /usr/bin/wg_endpoint_guard
test $(sha256sum /usr/bin/wg_endpoint_guard | cut -d ' ' -f1) = '__EXPECTED__'
'@
        Invoke-RouterPayload $files ($body.Replace('__EXPECTED__', $originalHash))
        return
    }
    $files['wg_endpoint_guard.patched'] = $PatchedPath
    $body = @'
sh ${prefix}-installer.sh ${prefix}-wg_endpoint_guard.patched
sha256sum /usr/bin/wg_endpoint_guard
test $(sha256sum /usr/bin/wg_endpoint_guard | cut -d ' ' -f1) = '__EXPECTED__'
'@
    Invoke-RouterPayload $files ($body.Replace('__EXPECTED__', $patchedHash))
}

if ($Action -eq 'Rollback') {
    Invoke-WatchdogAction ''
    return
}

if ($Action -eq 'FixDns' -or $Action -eq 'RollbackDns') {
    $files = @{ 'fix-dns.sh' = (Join-Path $PSScriptRoot 'fix-smartvpn-dns.sh') }
    $option = if ($Action -eq 'FixDns') { '--apply' } else { '--rollback' }
    $body = @'
sh ${prefix}-fix-dns.sh __OPTION__
'@
    Invoke-RouterPayload $files ($body.Replace('__OPTION__', $option))
    return
}

if ($Action -in @('AutoWanStatus', 'FixAutoWan', 'RollbackAutoWan')) {
    $files = @{ 'fix-auto-wan.sh' = (Join-Path $PSScriptRoot 'fix-auto-wan.sh') }
    $option = switch ($Action) {
        'AutoWanStatus' { '--status' }
        'FixAutoWan' { '--apply' }
        'RollbackAutoWan' { '--rollback' }
    }
    $body = @'
sh ${prefix}-fix-auto-wan.sh __OPTION__
'@
    Invoke-RouterPayload $files ($body.Replace('__OPTION__', $option))
    return
}

if ($Action -eq 'Diagnose') {
    $files = @{ 'diagnose.sh' = (Join-Path $PSScriptRoot 'diagnose.sh') }
    $arg = if ($EndpointDomain) { "'$EndpointDomain'" } else { '' }
    $body = @'
sh ${prefix}-diagnose.sh __DOMAIN_ARG__
'@
    Invoke-RouterPayload $files ($body.Replace('__DOMAIN_ARG__', $arg))
    return
}

# Install/Prepare: get exact original bytes, patch in an isolated directory
# using Git for Windows, check both hashes, and preserve local copies.
$git = (Get-Command git.exe -ErrorAction Stop).Source
$patchFile = Join-Path $root 'patches\0002-watchdog-wan-recovery.patch'
$work = Join-Path ([IO.Path]::GetTempPath()) ('jeton-watchdog-' + [Guid]::NewGuid().ToString('N'))
$scriptPath = Join-Path $work 'usr\bin\wg_endpoint_guard'
$local = Join-Path $root ('.local\watchdog-' + [Guid]::NewGuid().ToString('N'))
try {
    [IO.Directory]::CreateDirectory((Split-Path -Parent $scriptPath)) | Out-Null
    Write-Host "Reading original watchdog from $target..."
    $encoded = & $ssh -T -p $Port $target 'base64 /usr/bin/wg_endpoint_guard'
    if ($LASTEXITCODE -ne 0) { throw "Could not read watchdog (ssh exit $LASTEXITCODE)." }
    [IO.File]::WriteAllBytes($scriptPath, [Convert]::FromBase64String(($encoded -join '')))
    $actual = (Get-FileHash -LiteralPath $scriptPath -Algorithm SHA256).Hash
    if ($actual -eq $patchedHash) {
        Write-Host 'Watchdog already matches this patch. Nothing changed.'
        return
    }
    [IO.Directory]::CreateDirectory($local) | Out-Null
    $originalPath = Join-Path $local 'wg_endpoint_guard.orig'
    [IO.File]::Copy($scriptPath, $originalPath)
    if ($actual -ne $originalHash) {
        throw "Unsupported original SHA-256: $actual. Original saved to $originalPath. Nothing installed."
    }
    $patchedPath = Join-Path $local 'wg_endpoint_guard.patched'
    & $git -C $work -c core.autocrlf=false apply --no-index --check $patchFile
    if ($LASTEXITCODE -ne 0) { throw 'Patch context check failed.' }
    & $git -C $work -c core.autocrlf=false apply --no-index $patchFile
    if ($LASTEXITCODE -ne 0) { throw 'Patch application failed.' }
    if ((Get-FileHash -LiteralPath $scriptPath -Algorithm SHA256).Hash -ne $patchedHash) {
        throw 'Patched SHA-256 differs; nothing installed.'
    }
    [IO.File]::Copy($scriptPath, $patchedPath)
    Write-Host "Verified original and patched files saved locally: $local"
    if ($Action -eq 'Prepare') {
        Write-Host 'Prepare only: router unchanged.'
        return
    }
    Invoke-WatchdogAction $patchedPath
} finally {
    if (Test-Path -LiteralPath $work) {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}
