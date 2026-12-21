<#
.SYNOPSIS
    Installs the three-server certificate TLS LDE configuration in the SONiC VM.
.DESCRIPTION
    Uses the containers' development CA, preserves an existing base systemd unit,
    and installs a managed YANG-mode override with IPC and a loopback TCP proxy.
    Requires a running VM, key-based SSH, passwordless sudo, and running LDE containers.
.EXAMPLE
    .\Set-SonicLdeAgent.ps1
.EXAMPLE
    .\Set-SonicLdeAgent.ps1 -NoBuild
#>
[CmdletBinding()]
param(
    [ValidateSet('debug', 'release')]
    [string]$Profile = 'debug',
    [string]$CaCertificate,
    [string]$HostName = '127.0.0.1',
    [int]$Port = 2222,
    [string]$User = 'admin',
    [switch]$NoBuild
)

$ErrorActionPreference = 'Stop'
. $PSScriptRoot\SonicVm.Common.ps1

$repoRoot = (Get-SonicRepoRoot).Path
$agentDirectory = Join-Path $repoRoot 'lde\containers\agent'
$connection = @{ HostName = $HostName; Port = $Port; User = $User }
$stage = "/data/lde-agent-$([Guid]::NewGuid().ToString('N'))"
$temporaryConfig = New-TemporaryFile
$temporaryCa = $null
$resumeChaos = $false

function Invoke-LdeCompose {
    param([string[]]$Arguments)
    $output = & wsl --cd $containersWslPath -- docker compose @Arguments
    if ($LASTEXITCODE -ne 0) { throw "The LDE Compose command '$($Arguments -join ' ')' returned exit code $LASTEXITCODE." }
    return $output
}

try {
    Test-SonicRequiredCommand wsl
    $containersWslPath = ConvertTo-SonicWslPath -Path (Join-Path $repoRoot 'lde\containers')
    if ([string]::IsNullOrWhiteSpace($CaCertificate)) {
        $caPem = Invoke-LdeCompose -Arguments @('exec', '-T', 'pki', 'cat', '/public/ca.crt')
        $temporaryCa = New-TemporaryFile
        [IO.File]::WriteAllText($temporaryCa.FullName, ($caPem -join "`n"))
        $CaCertificate = $temporaryCa.FullName
    }
    $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new((Resolve-Path $CaCertificate).Path)
    try {
        $caData = [Convert]::ToBase64String($certificate.RawData)
    } finally {
        $certificate.Dispose()
    }
    $config = (Get-Content -Raw (Join-Path $agentDirectory 'upstreams.json.template')).Replace(
        '__CA_CERTIFICATE_DER_BASE64__', $caData
    )
    $null = $config | ConvertFrom-Json
    [IO.File]::WriteAllText($temporaryConfig.FullName, $config)

    & $PSScriptRoot\Invoke-SonicCommand.ps1 @connection 'sudo -n true'
    if (-not $NoBuild) {
        $repoWslPath = ConvertTo-SonicWslPath -Path $repoRoot
        $profileArgument = if ($Profile -eq 'release') { ' --release' } else { '' }
        $buildCommand = 'source "$HOME/.cargo/env" 2>/dev/null || true; cargo build --locked -p tacacsrs-agentd -p tacon' + $profileArgument
        & wsl --cd $repoWslPath -- bash -lc $buildCommand
        if ($LASTEXITCODE -ne 0) { throw "The WSL cargo build returned exit code $LASTEXITCODE." }
    }

    foreach ($package in @('tacacsrs-agentd', 'tacon')) {
        & $PSScriptRoot\Publish-SonicBinary.ps1 @connection -Package $package -Profile $Profile -NoBuild -RemotePath "$stage/$package"
    }
    & $PSScriptRoot\Copy-ToSonic.ps1 @connection -LocalPath $temporaryConfig.FullName -RemotePath "$stage/lde.json"
    foreach ($file in @('90-lde-yang.conf', 'install.sh')) {
        & $PSScriptRoot\Copy-ToSonic.ps1 @connection -LocalPath (Join-Path $agentDirectory $file) -RemotePath "$stage/$file"
    }
    & $PSScriptRoot\Copy-ToSonic.ps1 @connection -LocalPath (Join-Path $repoRoot 'docs\sonic\tacacsrs-agentd.service') -RemotePath "$stage/tacacsrs-agentd.service"
    $resumeChaos = @(Invoke-LdeCompose -Arguments @('ps', '--status', 'running', '--services', 'chaos')) -contains 'chaos'
    if ($resumeChaos) {
        $null = Invoke-LdeCompose -Arguments @('stop', 'chaos')
    }
    $null = Invoke-LdeCompose -Arguments @('run', '--rm', '--no-deps', '-T', 'chaos', 'python', '/chaos/chaos.py', '--reset')
    & $PSScriptRoot\Invoke-SonicCommand.ps1 @connection -Command @(
        'bash',
        (Quote-SonicShellArgument "$stage/install.sh"),
        (Quote-SonicShellArgument $stage)
    )
} finally {
    Remove-Item -LiteralPath $temporaryConfig.FullName
    if ($temporaryCa) { Remove-Item -LiteralPath $temporaryCa.FullName }
    if ($resumeChaos) { $null = Invoke-LdeCompose -Arguments @('start', 'chaos') }
}

Write-Host 'Configured the LDE agent with three TLS upstreams, hard-fail CRL checks, IPC, and TCP proxy 127.0.0.1:49.'
