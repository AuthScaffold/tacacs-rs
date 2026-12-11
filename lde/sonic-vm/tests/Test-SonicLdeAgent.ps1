<#
.SYNOPSIS
    Tests LDE agent configuration staging without a VM, containers, or Rust builds.
.EXAMPLE
    .\tests\Test-SonicLdeAgent.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$helperDirectory = Split-Path $PSScriptRoot -Parent
$repoRoot = (Resolve-Path (Join-Path $helperDirectory '..\..')).Path
$temporaryDirectory = Join-Path ([IO.Path]::GetTempPath()) "sonic-lde-agent-tests-$([Guid]::NewGuid().ToString('N'))"
$fixtureHelpers = Join-Path $temporaryDirectory 'lde\sonic-vm'
$global:sonicLdeFixture = $null
$assertions = 0

function Assert-True {
    param([bool]$Condition, [string]$Message)
    $script:assertions++
    if (-not $Condition) { throw $Message }
}

function Reset-Fixture {
    $global:sonicLdeFixture = @{
        copies = [Collections.Generic.List[object]]::new()
        published = [Collections.Generic.List[object]]::new()
        commands = [Collections.Generic.List[object]]::new()
        builds = [Collections.Generic.List[object]]::new()
        compose = [Collections.Generic.List[object]]::new()
        failDeployment = $false
        failCaExport = $false
        chaosRunning = $true
        caPem = $script:fixtureCaPem
    }
}

function wsl {
    $global:LASTEXITCODE = 0
    if ($args -contains 'compose') {
        $global:sonicLdeFixture.compose.Add(@($args))
        if ($args[-1] -eq '/public/ca.crt') {
            if ($global:sonicLdeFixture.failCaExport) {
                $global:LASTEXITCODE = 1
            } else {
                $global:sonicLdeFixture.caPem
            }
        } elseif ($args -contains 'ps' -and $global:sonicLdeFixture.chaosRunning) {
            'chaos'
        }
    } else {
        $global:sonicLdeFixture.builds.Add(@($args))
    }
}

try {
    foreach ($directory in @('lde\sonic-vm', 'lde\containers\agent', 'docs\sonic')) {
        New-Item -ItemType Directory -Path (Join-Path $temporaryDirectory $directory) -Force | Out-Null
    }
    foreach ($file in @('Set-SonicLdeAgent.ps1', 'SonicVm.Common.ps1')) {
        Copy-Item (Join-Path $helperDirectory $file) $fixtureHelpers
    }
    Copy-Item (Join-Path $repoRoot 'lde\containers\agent\*') (Join-Path $temporaryDirectory 'lde\containers\agent')
    Copy-Item (Join-Path $repoRoot 'docs\sonic\tacacsrs-agentd.service') (Join-Path $temporaryDirectory 'docs\sonic')
    $key = [Security.Cryptography.RSA]::Create(2048)
    try {
        $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
            'CN=LDE fixture CA', $key, [Security.Cryptography.HashAlgorithmName]::SHA256,
            [Security.Cryptography.RSASignaturePadding]::Pkcs1
        )
        $certificate = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-1), [DateTimeOffset]::UtcNow.AddDays(1))
        try {
            $caDer = $certificate.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert)
            $expectedCa = [Convert]::ToBase64String($caDer)
            $script:fixtureCaPem = "-----BEGIN CERTIFICATE-----`n$expectedCa`n-----END CERTIFICATE-----`n"
            $fixtureCaPath = Join-Path $temporaryDirectory 'ca.crt'
            [IO.File]::WriteAllText($fixtureCaPath, $script:fixtureCaPem)
        } finally { $certificate.Dispose() }
    } finally { $key.Dispose() }

    [IO.File]::WriteAllText((Join-Path $fixtureHelpers 'Publish-SonicBinary.ps1'), @'
param($HostName, $Port, $User, $Package, $Profile, [switch]$NoBuild, $RemotePath)
$global:sonicLdeFixture.published.Add(@{ package=$Package; profile=$Profile; noBuild=$NoBuild.IsPresent; destination=$RemotePath })
'@)
    [IO.File]::WriteAllText((Join-Path $fixtureHelpers 'Copy-ToSonic.ps1'), @'
param($HostName, $Port, $User, $LocalPath, $RemotePath)
$global:sonicLdeFixture.copies.Add(@{ source=$LocalPath; destination=$RemotePath; content=[IO.File]::ReadAllText($LocalPath) })
'@)
    [IO.File]::WriteAllText((Join-Path $fixtureHelpers 'Invoke-SonicCommand.ps1'), @'
param($HostName, $Port, $User, [Parameter(Position=0)][string[]]$Command)
$global:sonicLdeFixture.commands.Add(@($Command))
if ($Command[0] -eq 'bash' -and $global:sonicLdeFixture.failDeployment) { throw 'Fixture deployment failed.' }
'@)
    $helper = Join-Path $fixtureHelpers 'Set-SonicLdeAgent.ps1'

    Reset-Fixture
    & $helper -NoBuild
    Assert-True ($global:sonicLdeFixture.builds.Count -eq 0) '-NoBuild must not start a build.'
    Assert-True (@($global:sonicLdeFixture.compose | Where-Object { $_[-1] -eq '/public/ca.crt' }).Count -eq 1) 'The default CA must come from the running PKI service.'
    Assert-True ($global:sonicLdeFixture.published.Count -eq 2) 'The helper must publish the agent and validation client.'
    Assert-True (@($global:sonicLdeFixture.published | Where-Object { -not $_.noBuild }).Count -eq 0) 'Publishers must reuse the shared build.'
    $stagedConfig = @($global:sonicLdeFixture.copies | Where-Object { $_.destination.EndsWith('/lde.json') })[0]
    $config = $stagedConfig.content | ConvertFrom-Json
    $tacacs = $config.'ietf-system-tacacs-plus:tacacs-plus'
    Assert-True (($tacacs.server.port -join ',') -eq '5449,6449,7449') 'All three same-IP TLS endpoints must be staged in order.'
    foreach ($server in $tacacs.server) {
        Assert-True ($server.address -eq '10.0.2.2' -and $server.'sni-enabled' -and $server.'domain-name' -eq 'MyServer') 'Each upstream must retain the QEMU address and certificate identity.'
        Assert-True ($server.'server-authentication'.'ca-certs'.'inline-definition'.certificate[0].'cert-data' -ceq $expectedCa) 'The staged configuration must embed CA DER, not a certificate filename or placeholder.'
    }
    Assert-True ($tacacs.'tacacsrs:certificate-revocation'.enforcement -eq 'hard-fail') 'The generated agent configuration must enforce CRLs.'
    Assert-True (-not (Test-Path $stagedConfig.source)) 'The generated local configuration must be removed after success.'
    $override = @($global:sonicLdeFixture.copies | Where-Object { $_.destination.EndsWith('/90-lde-yang.conf') })[0].content
    Assert-True ($override.Contains('--service-mode both') -and $override.Contains('--proxy-endpoint 127.0.0.1:49')) 'The installed override must keep IPC and the loopback proxy enabled.'
    Assert-True (@($global:sonicLdeFixture.copies | Where-Object { $_.source.EndsWith('.key') }).Count -eq 0) 'Deployment must not stage CA private keys.'
    Assert-True (@($global:sonicLdeFixture.compose | Where-Object { $_ -contains 'stop' }).Count -eq 1) 'Running chaos must be stopped before guest preflights.'
    Assert-True (@($global:sonicLdeFixture.compose | Where-Object { $_ -contains '--reset' }).Count -eq 1) 'Preflights must clear any stale faults.'
    Assert-True (@($global:sonicLdeFixture.compose | Where-Object { $_ -contains 'start' }).Count -eq 1) 'The helper must resume previously running chaos.'

    Reset-Fixture
    $global:sonicLdeFixture.chaosRunning = $false
    & $helper -NoBuild -CaCertificate $fixtureCaPath
    Assert-True (@($global:sonicLdeFixture.compose | Where-Object { $_[-1] -eq '/public/ca.crt' }).Count -eq 0) 'An explicit CA certificate must bypass container CA export.'
    Assert-True (@($global:sonicLdeFixture.compose | Where-Object { $_ -contains 'stop' -or $_ -contains 'start' }).Count -eq 0) 'Previously stopped chaos must stay stopped.'

    Reset-Fixture
    & $helper -Profile release
    Assert-True ($global:sonicLdeFixture.builds.Count -eq 1) 'Both packages must be built in one Cargo invocation.'
    Assert-True ($global:sonicLdeFixture.builds[0][-1].EndsWith('cargo build --locked -p tacacsrs-agentd -p tacon --release')) 'The shared build must honor the selected release profile.'
    Assert-True (@($global:sonicLdeFixture.published | Where-Object { $_.profile -ne 'release' }).Count -eq 0) 'The build profile must reach both publishers.'

    Reset-Fixture
    $global:sonicLdeFixture.failDeployment = $true
    $failure = ''
    try { & $helper -NoBuild } catch { $failure = $_.Exception.Message }
    Assert-True ($failure -eq 'Fixture deployment failed.') 'Deployment failures must be reported.'
    Assert-True (@($global:sonicLdeFixture.compose | Where-Object { $_ -contains 'start' }).Count -eq 1) 'Deployment failure must still resume previously running chaos.'
    $stagedConfig = @($global:sonicLdeFixture.copies | Where-Object { $_.destination.EndsWith('/lde.json') })[0]
    Assert-True (-not (Test-Path $stagedConfig.source)) 'The local generated configuration must be removed after failure.'

    Reset-Fixture
    $global:sonicLdeFixture.failCaExport = $true
    $failure = ''
    try { & $helper -NoBuild } catch { $failure = $_.Exception.Message }
    Assert-True ($failure -like "*returned exit code 1.*") 'CA export failures must stop deployment with an error.'
    Assert-True ($global:sonicLdeFixture.published.Count -eq 0) 'CA export failure must not stage binaries or alter the guest.'
    Write-Host "Passed $assertions LDE agent assertions."
} finally {
    Remove-Item -LiteralPath $temporaryDirectory -Recurse -Force
    Remove-Variable -Name sonicLdeFixture -Scope Global
}
