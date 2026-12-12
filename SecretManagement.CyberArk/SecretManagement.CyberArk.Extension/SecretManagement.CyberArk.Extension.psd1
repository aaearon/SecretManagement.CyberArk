@{
    ModuleVersion     = '3.0.0'
    RootModule        = 'SecretManagement.CyberArk.Extension.psm1'
    FunctionsToExport = @('Set-Secret', 'Get-Secret', 'Remove-Secret', 'Get-SecretInfo', 'Test-SecretVault', 'Unlock-SecretVault', 'Unregister-SecretVault')
}