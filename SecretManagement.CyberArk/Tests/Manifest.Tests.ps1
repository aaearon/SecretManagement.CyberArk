BeforeAll {
    $ManifestPath = "$PSScriptRoot/../SecretManagement.CyberArk.psd1"
}

Describe 'Root module manifest' {
    Context 'Test-ModuleManifest' {
        BeforeAll {
            $Manifest = Test-ModuleManifest -Path $ManifestPath
        }

        It 'exports no commands' {
            $Manifest.ExportedFunctions.Count | Should -Be 0
            $Manifest.ExportedCmdlets.Count | Should -Be 0
            $Manifest.ExportedAliases.Count | Should -Be 0
            $Manifest.ExportedVariables.Count | Should -Be 0
        }

        It 'declares Desktop and Core editions' {
            $Manifest.CompatiblePSEditions | Should -Be @('Desktop', 'Core')
        }
    }

    Context 'when imported after Microsoft.PowerShell.SecretManagement' {
        BeforeAll {
            Get-Module 'SecretManagement.CyberArk' | Remove-Module -Force
            Import-Module Microsoft.PowerShell.SecretManagement
            $RootModule = Import-Module $ManifestPath -Force -PassThru
        }

        AfterAll {
            Remove-Module $RootModule -Force
        }

        It '<_> resolves to Microsoft.PowerShell.SecretManagement' -ForEach @('Get-Secret', 'Set-Secret', 'Remove-Secret', 'Get-SecretInfo', 'Test-SecretVault') {
            (Get-Command $_).Source | Should -Be 'Microsoft.PowerShell.SecretManagement'
        }
    }
}
