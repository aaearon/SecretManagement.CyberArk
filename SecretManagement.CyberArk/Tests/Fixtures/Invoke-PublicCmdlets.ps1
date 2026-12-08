# Runs inside a child PowerShell whose HOME/USERPROFILE/XDG_* point at a temporary directory (see PublicCmdlets.Tests.ps1).
# Checks that isolation first, then registers vaults with the real SecretManagement cmdlets, calls the public cmdlets and
# emits one JSON document as the last line of stdout.
param ([Parameter(Mandatory)] [string] $TestsRoot)

$ErrorActionPreference = 'Continue'
$Out = [ordered]@{ Isolated = $false; Reason = $null; RegistryUnderTemp = $false }

# True when $Path is $Root or inside it (directory-boundary aware, so C:\tmp\ab is not under C:\tmp\a).
function Test-UnderPath ([string] $Path, [string] $Root, [StringComparison] $Comparison) {
    if (-not $Path -or -not $Root) { return $false }
    $Sep = [IO.Path]::DirectorySeparatorChar
    $P = [IO.Path]::GetFullPath($Path).TrimEnd('\', '/') + $Sep
    $R = [IO.Path]::GetFullPath($Root).TrimEnd('\', '/') + $Sep
    $P.StartsWith($R, $Comparison)
}

# Preflight, before SecretManagement is loaded: its registry must resolve under PUBLICTEST_HOME.
$PublicHome = $env:PUBLICTEST_HOME
if ([Environment]::OSVersion.Platform -eq 'Win32NT') {
    $Local = [Environment]::GetFolderPath('LocalApplicationData')
    if (-not (Test-UnderPath $Local $PublicHome ([StringComparison]::OrdinalIgnoreCase))) {
        $Out.Reason = "LocalApplicationData '$Local' is not under PUBLICTEST_HOME '$PublicHome'"
    }
} elseif (-not $PublicHome -or -not $env:HOME -or
    [IO.Path]::GetFullPath($env:HOME).TrimEnd('/') -cne [IO.Path]::GetFullPath($PublicHome).TrimEnd('/')) {
    $Out.Reason = "HOME '$env:HOME' is not PUBLICTEST_HOME '$PublicHome'"
}
if ($Out.Reason) {
    $Out | ConvertTo-Json -Compress
    exit 0
}
$Out.Isolated = $true

Import-Module Microsoft.PowerShell.SecretManagement
$SM = 'Microsoft.PowerShell.SecretManagement'

Register-SecretVault -Name 'CyberArk.PublicTest' -ModuleName "$TestsRoot/../../SecretManagement.CyberArk" -VaultParameters @{ConnectionType = 'REST'; PlatformId = 'VPlat'}
Register-SecretVault -Name 'Echo.PublicTest' -ModuleName "$TestsRoot/Fixtures/EchoVault" -VaultParameters @{ConnectionType = 'REST'}
$Out.RegistryUnderTemp = @(Get-ChildItem -LiteralPath $PublicHome -Recurse -File -Filter 'vaultinfo*' -Force -ErrorAction SilentlyContinue).Count -gt 0

$Secret = ConvertTo-SecureString 'pw' -AsPlainText -Force
$null = & "$SM\Set-Secret" -Vault 'CyberArk.PublicTest' -Name n -Secret $Secret -Metadata @{SafeName = 'MetaSafe'} -ErrorAction SilentlyContinue -ErrorVariable E1
$Out.SetWithMetadata = "$E1"
$null = & "$SM\Set-Secret" -Vault 'CyberArk.PublicTest' -Name n -Secret $Secret -Metadata @{} -ErrorAction SilentlyContinue -ErrorVariable E2
$Out.SetWithoutSafe = "$E2"

[PSCustomObject]@{ Id = '5'; name = 'acct' } | & "$SM\Get-Secret" -Vault 'Echo.PublicTest' | Out-Null
$Out.PublicGetSecretHasPASAccount = (Get-Command "$SM\Get-Secret").Parameters.ContainsKey('PASAccount')
$Out.Echo = @(Get-Content -LiteralPath $env:ECHOVAULT_LOG | ConvertFrom-Json)

Unregister-SecretVault -Name 'CyberArk.PublicTest'
Unregister-SecretVault -Name 'Echo.PublicTest'
$Out | ConvertTo-Json -Depth 5 -Compress
