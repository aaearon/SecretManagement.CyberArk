BeforeAll {
    Get-Module 'SecretManagement.CyberArk' | Remove-Module -Force
    Get-Module 'Microsoft.Powershell.SecretManagement' | Remove-Module -Force

    Import-Module Microsoft.PowerShell.SecretManagement
    $ExtensionModule = Import-Module "$PSScriptRoot/../SecretManagement.CyberArk.Extension/*.psd1" -Force -PassThru
    $VaultName = 'CyberArk.Test'
    $VaultParams = @{ConnectionType = 'REST' }
    $Name = '10.150.5.230-root2'
}

AfterAll {
    Remove-Module $ExtensionModule -Force
}

# CyberArk -search is word/field based: it can miss an account whose name it should match exactly
# (for example '10.150.5.230-root2'), so exact name lookups fall back to listing and matching client-side.
Describe 'REST exact name lookup' {
    BeforeEach {
        Mock Get-PASSession -MockWith { [PSCustomObject]@{ BaseURI = 'https://pvwa' } } -ModuleName $ExtensionModule.Name
        # -search finds nothing for the hyphenated name; the listing (optionally per safe) contains it
        Mock Get-PASAccount -ModuleName $ExtensionModule.Name -MockWith {
            if ($PesterBoundParameters.ContainsKey('search')) { return }
            @(
                [PSCustomObject]@{ id = '1'; name = '10.150.5.230-root2'; userName = 'root2'; safeName = 'SafeA' }
                [PSCustomObject]@{ id = '2'; name = 'other'; userName = 'o'; safeName = 'SafeA' }
                [PSCustomObject]@{ id = '3'; name = 'dup-name'; userName = 'd1'; safeName = 'SafeA' }
                [PSCustomObject]@{ id = '4'; name = 'DUP-NAME'; userName = 'd2'; safeName = 'SafeB' }
            ) | Where-Object { -not $PesterBoundParameters.ContainsKey('safeName') -or $_.safeName -eq $safeName }
        }
        Mock Get-PASAccountPassword -ModuleName $ExtensionModule.Name -MockWith {
            [PSCustomObject]@{} | Add-Member -MemberType ScriptMethod -Name ToSecureString -Value { ConvertTo-SecureString 'pw' -AsPlainText -Force } -PassThru
        }
        Mock Remove-PASAccount -ModuleName $ExtensionModule.Name -MockWith {}
        Mock Add-PASAccount -ModuleName $ExtensionModule.Name -MockWith {}
        Mock Invoke-PASCPMOperation -ModuleName $ExtensionModule.Name -MockWith {}
    }

    It 'Get-Secret searches first, then finds the account in the full listing' {
        $Cred = Get-Secret -Name $Name -VaultName $VaultName -AdditionalParameters $VaultParams
        $Cred.UserName | Should -Be 'root2'
        Should -Invoke Get-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter { $search -eq $Name }
        Should -Invoke Get-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
            -not $PesterBoundParameters.ContainsKey('search') -and -not $PesterBoundParameters.ContainsKey('safeName')
        }
        Should -Invoke Get-PASAccountPassword -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter { $AccountID -eq '1' }
    }

    It 'does not list when the search already finds the exact name' {
        Mock Get-PASAccount -ModuleName $ExtensionModule.Name -MockWith {
            [PSCustomObject]@{ id = '1'; name = '10.150.5.230-root2'; userName = 'root2'; safeName = 'SafeA' }
        }
        $null = Get-Secret -Name $Name -VaultName $VaultName -AdditionalParameters $VaultParams
        Should -Invoke Get-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly
        Should -Invoke Get-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter { $search -eq $Name }
    }

    It 'lists only the vault safe when safeName is set, and keeps the safe scope' {
        $Cred = Get-Secret -Name $Name -VaultName $VaultName -AdditionalParameters ($VaultParams + @{ safeName = 'SafeA' })
        $Cred.UserName | Should -Be 'root2'
        Should -Invoke Get-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
            -not $PesterBoundParameters.ContainsKey('search') -and $safeName -eq 'SafeA'
        }
        Get-Secret -Name $Name -VaultName $VaultName -AdditionalParameters ($VaultParams + @{ safeName = 'SafeB' }) | Should -BeNullOrEmpty
    }

    It 'returns $null when neither the search nor the listing has the exact name' {
        Get-Secret -Name '10.150.5.230' -VaultName $VaultName -AdditionalParameters $VaultParams | Should -BeNullOrEmpty
        Should -Invoke Get-PASAccountPassword -ModuleName $ExtensionModule.Name -Times 0 -Exactly
    }

    It 'reports several matches from the listing as an error, as for the search' {
        Get-Secret -Name 'dup-name' -VaultName $VaultName -AdditionalParameters $VaultParams -ErrorAction SilentlyContinue -ErrorVariable Err | Should -BeNullOrEmpty
        "$Err" | Should -Not -BeNullOrEmpty
        Should -Invoke Get-PASAccountPassword -ModuleName $ExtensionModule.Name -Times 0 -Exactly
    }

    It 'Get-SecretInfo with an exact name finds it through the listing' {
        $Info = @(Get-SecretInfo -Filter $Name -VaultName $VaultName -AdditionalParameters $VaultParams)
        $Info.Name | Should -Be @($Name)
    }

    It 'Get-SecretInfo with a wildcard falls back to the listing when the search finds nothing' {
        $Info = @(Get-SecretInfo -Filter '10.150.5.230-root*' -VaultName $VaultName -AdditionalParameters $VaultParams)
        $Info.Name | Should -Be @($Name)
    }

    It 'Remove-Secret removes the account found through the listing' {
        Remove-Secret -Name $Name -VaultName $VaultName -AdditionalParameters $VaultParams
        Should -Invoke Remove-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter { $id -eq '1' }
    }

    It 'Remove-Secret does not remove anything for several matches from the listing' {
        Remove-Secret -Name 'dup-name' -VaultName $VaultName -AdditionalParameters $VaultParams -ErrorAction SilentlyContinue -ErrorVariable Err
        "$Err" | Should -BeLike '*Multiple*'
        Should -Invoke Remove-PASAccount -ModuleName $ExtensionModule.Name -Times 0 -Exactly
    }

    It 'Set-Secret updates the account found through the listing instead of adding a duplicate' {
        $Secret = ConvertTo-SecureString 'new' -AsPlainText -Force
        Set-Secret -Name $Name -Secret $Secret -VaultName $VaultName -AdditionalParameters ($VaultParams + @{ safeName = 'SafeA'; PlatformId = 'P' })
        Should -Invoke Invoke-PASCPMOperation -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter { $AccountID -eq '1' }
        Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 0 -Exactly
    }
}
