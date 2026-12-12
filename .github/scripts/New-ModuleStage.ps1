# Copies only the production module files into <Destination>/SecretManagement.CyberArk, checks that no tests or
# test fixtures were staged, validates the staged manifest and returns the staged module path.
param (
    [Parameter(Mandatory)]
    [string] $Destination
)

$ErrorActionPreference = 'Stop'
$Source = Join-Path $PSScriptRoot '../../SecretManagement.CyberArk'
$Stage = Join-Path $Destination 'SecretManagement.CyberArk'
if (Test-Path $Stage) { Remove-Item $Stage -Recurse -Force }
New-Item -ItemType Directory -Path $Stage -Force | Out-Null

Copy-Item (Join-Path $Source 'SecretManagement.CyberArk.psd1') -Destination $Stage
Copy-Item (Join-Path $Source 'SecretManagement.CyberArk.Extension') -Destination $Stage -Recurse

$Leaked = @(Get-ChildItem $Stage -Recurse -Force | Where-Object { ($_.PSIsContainer -and $_.Name -eq 'Tests') -or $_.Name -like '*.Tests.ps1' })
if ($Leaked.Count -gt 0) {
    throw "Staged module contains test files: $($Leaked.FullName -join ', ')"
}

Test-ModuleManifest (Join-Path $Stage 'SecretManagement.CyberArk.psd1') | Out-Null
(Resolve-Path $Stage).Path
