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

# A stand-in psPAS (Fixtures/FakePsPAS) comes first on the module path, so the extension runspace loads it instead of psPAS.
$env:PSModulePath = (Join-Path $TestsRoot 'Fixtures/FakePsPAS') + [IO.Path]::PathSeparator + $env:PSModulePath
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
# Does public Set-Secret pass a nested hashtable (with int/bool values) in -Metadata through to the extension?
$Nested = @{ SafeName = 'S'; platformAccountProperties = @{ URL = 'GitHub'; Port = 22; Enabled = $true } }
& "$SM\Set-Secret" -Vault 'Echo.PublicTest' -Name nested -Secret $Secret -Metadata $Nested -ErrorAction SilentlyContinue -ErrorVariable E8
$Out.SetNestedMetadataError = "$E8"
$Out.Echo = @(Get-Content -LiteralPath $env:ECHOVAULT_LOG | ConvertFrom-Json)

# REST authentication through public Unlock-SecretVault; the stand-in psPAS rejects the password 'bad'
$Unlock = @{ConnectionType = 'REST'; BaseURI = 'https://pvwa.example'; AuthType = 'LDAP'; AuthUserName = 'alice'; SafeName = 'S'}
Register-SecretVault -Name 'CyberArk.UnlockTest' -ModuleName "$TestsRoot/../../SecretManagement.CyberArk" -VaultParameters $Unlock
$null = & "$SM\Get-Secret" -Vault 'CyberArk.UnlockTest' -Name acct -ErrorAction SilentlyContinue -ErrorVariable E3
$Out.GetBeforeUnlock = "$E3"
$Out.UnlockOutput = @(& "$SM\Unlock-SecretVault" -Name 'CyberArk.UnlockTest' -Password (ConvertTo-SecureString 'good' -AsPlainText -Force)).Count
$Cred = & "$SM\Get-Secret" -Vault 'CyberArk.UnlockTest' -Name acct -ErrorAction SilentlyContinue -ErrorVariable E4
$Out.GetAfterUnlock = if ($Cred) { $Cred.GetNetworkCredential().Password }
$Out.GetAfterUnlockError = "$E4"
$Out.TestAfterUnlock = & "$SM\Test-SecretVault" -Name 'CyberArk.UnlockTest' -ErrorAction SilentlyContinue
try {
    & "$SM\Unlock-SecretVault" -Name 'CyberArk.UnlockTest' -Password (ConvertTo-SecureString 'bad' -AsPlainText -Force) -ErrorAction Stop
    $Out.FailedUnlock = 'no error'
} catch {
    $Out.FailedUnlock = "$_"
}
$null = & "$SM\Get-Secret" -Vault 'CyberArk.UnlockTest' -Name acct -ErrorAction SilentlyContinue -ErrorVariable E5
$Out.GetAfterFailedUnlock = "$E5"

# Privilege Cloud service user login through public Unlock-SecretVault (the stand-in psPAS mimics 7.0.242, whose
# Get-PASLoggedOnUser is self-hosted only)
$Cloud = @{ConnectionType = 'REST'; AuthType = 'ServiceUser'; TenantSubdomain = 'tenant1'; AuthUserName = 'svc@cyberark.cloud.1'; SafeName = 'S'}
Register-SecretVault -Name 'CyberArk.CloudTest' -ModuleName "$TestsRoot/../../SecretManagement.CyberArk" -VaultParameters $Cloud
$Out.CloudUnlockOutput = @(& "$SM\Unlock-SecretVault" -Name 'CyberArk.CloudTest' -Password (ConvertTo-SecureString 'good' -AsPlainText -Force)).Count
$Cred = & "$SM\Get-Secret" -Vault 'CyberArk.CloudTest' -Name acct -ErrorAction SilentlyContinue -ErrorVariable E6
$Out.CloudGetAfterUnlock = if ($Cred) { $Cred.GetNetworkCredential().Password }
$Out.CloudGetAfterUnlockError = "$E6"
$Out.CloudTest = & "$SM\Test-SecretVault" -Name 'CyberArk.CloudTest' -ErrorAction SilentlyContinue -ErrorVariable E7
$Out.CloudTestError = "$E7"

# Public Get-SecretInfo listing with an account name repeated across safes (no safeName on the vault)
$List = @{ConnectionType = 'REST'; BaseURI = 'https://pvwa.example'; AuthUserName = 'alice'}
Register-SecretVault -Name 'CyberArk.ListTest' -ModuleName "$TestsRoot/../../SecretManagement.CyberArk" -VaultParameters $List
& "$SM\Unlock-SecretVault" -Name 'CyberArk.ListTest' -Password (ConvertTo-SecureString 'good' -AsPlainText -Force)
try {
    $Out.ListNames = @(& "$SM\Get-SecretInfo" -Vault 'CyberArk.ListTest' -ErrorAction Stop -WarningAction SilentlyContinue | ForEach-Object Name)
    $Out.ListError = $null
} catch {
    $Out.ListNames = @()
    $Out.ListError = "$_"
}
Unregister-SecretVault -Name 'CyberArk.ListTest'

Unregister-SecretVault -Name 'CyberArk.CloudTest'
Unregister-SecretVault -Name 'CyberArk.UnlockTest'
Unregister-SecretVault -Name 'CyberArk.PublicTest'
Unregister-SecretVault -Name 'Echo.PublicTest'
$Out | ConvertTo-Json -Depth 5 -Compress
