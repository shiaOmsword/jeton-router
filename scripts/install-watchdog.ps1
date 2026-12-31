# Native Windows PowerShell 5.1 / PowerShell 7. No WSL or router SFTP needed.
[CmdletBinding()]
param(
    [ValidateSet('Install', 'Prepare', 'Rollback', 'FixDns', 'RollbackDns', 'Diagnose')]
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

function Read-ScriptBase64([string]$Path) {
    # Shell scripts must use LF even if manually copied with a Windows editor.
    $source = [IO.File]::ReadAllText($Path)
    $source = $source.Replace([string][char]13, '')
    return [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($source))
}

function Invoke-RouterPayload([string]$Commands) {
    $id = [Guid]::NewGuid().ToString('N')
    $marker = "JETON_FIX_OK_$id"
    $wrapper = @'
set -eu
umask 077
d=/tmp/jeton-fix-__ID__
mkdir $d
trap 'rm -rf $d' EXIT HUP INT TERM
__COMMANDS__
echo __MARKER__
'@
    $payload = $wrapper.Replace('__ID__', $id).Replace('__COMMANDS__', $Commands).Replace('__MARKER__', $marker)
    # Pass a single remote command, not stdin: Windows OpenSSH must keep
    # access to the console for password authentication. No embedded double
    # quotes, because Windows PowerShell 5.1 handles them inconsistently.
    $payload = (($payload -split '\r?\n') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) -join '; '
    if ($payload.Contains('"')) { throw 'Unexpected double quote in remote command.' }
    if ($payload.Length -gt 30000) { throw 'Remote command too large for safe Windows invocation; use the SCP procedure in README.' }
    Write-Host "Running $Action on $target (password may be requested again)..."
    $result = & $ssh -T -p $Port $target $payload
    $code = $LASTEXITCODE
    $result | Where-Object { $_ -ne $marker } | Write-Output
    if ($code -ne 0) { throw "Router operation failed (ssh exit $code)." }
    if ($result -notcontains $marker) { throw 'Router did not confirm completion; check installed hash before retrying.' }
    Write-Host "Router confirmed completion: $Action"
}

function Invoke-WatchdogAction([string]$PatchedPath) {
    $installer64 = Read-ScriptBase64 (Join-Path $PSScriptRoot 'install-watchdog.sh')
    if ($Action -eq 'Rollback') {
        $body = @'
printf '%s' '__INSTALLER__' | base64 -d > $d/installer.sh
sh $d/installer.sh --rollback
sha256sum /usr/bin/wg_endpoint_guard
test $(sha256sum /usr/bin/wg_endpoint_guard | cut -d ' ' -f1) = '__EXPECTED__'
'@
        Invoke-RouterPayload ($body.Replace('__INSTALLER__', $installer64).Replace('__EXPECTED__', $originalHash))
        return
    }
    $patched64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($PatchedPath))
    $body = @'
printf '%s' '__INSTALLER__' | base64 -d > $d/installer.sh
printf '%s' '__PATCHED__' | base64 -d > $d/wg_endpoint_guard.patched
sh $d/installer.sh $d/wg_endpoint_guard.patched
sha256sum /usr/bin/wg_endpoint_guard
test $(sha256sum /usr/bin/wg_endpoint_guard | cut -d ' ' -f1) = '__EXPECTED__'
'@
    Invoke-RouterPayload ($body.Replace('__INSTALLER__', $installer64).Replace('__PATCHED__', $patched64).Replace('__EXPECTED__', $patchedHash))
}

if ($Action -eq 'Rollback') {
    Invoke-WatchdogAction ''
    return
}

if ($Action -eq 'FixDns' -or $Action -eq 'RollbackDns') {
    $dns64 = Read-ScriptBase64 (Join-Path $PSScriptRoot 'fix-smartvpn-dns.sh')
    $option = if ($Action -eq 'FixDns') { '--apply' } else { '--rollback' }
    $body = @'
printf '%s' '__DNS_SCRIPT__' | base64 -d > $d/fix-dns.sh
sh $d/fix-dns.sh __OPTION__
'@
    Invoke-RouterPayload ($body.Replace('__DNS_SCRIPT__', $dns64).Replace('__OPTION__', $option))
    return
}

if ($Action -eq 'Diagnose') {
    $diagnose64 = Read-ScriptBase64 (Join-Path $PSScriptRoot 'diagnose.sh')
    $arg = if ($EndpointDomain) { "'$EndpointDomain'" } else { '' }
    $body = @'
printf '%s' '__DIAGNOSE__' | base64 -d > $d/diagnose.sh
sh $d/diagnose.sh __DOMAIN_ARG__
'@
    Invoke-RouterPayload ($body.Replace('__DIAGNOSE__', $diagnose64).Replace('__DOMAIN_ARG__', $arg))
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
