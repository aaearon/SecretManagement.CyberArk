BeforeAll {
    Get-Module 'SecretManagement.CyberArk' | Remove-Module -Force
    Get-Module 'Microsoft.Powershell.SecretManagement' | Remove-Module -Force

    $ExtensionModule = Import-Module "$PSScriptRoot/../SecretManagement.CyberArk.Extension/*.psd1" -Force -PassThru
    $VaultName = 'CyberArk.Test'

    # Errors Set-Secret itself writes. -ErrorVariable on a direct call also collects inner errors the function caught
    # (PowerShell engine behaviour); SecretManagement runs the extension in a nested pipeline and forwards only these.
    function Get-OwnError ($Records) { $Records | Where-Object { $_.FullyQualifiedErrorId -like '*WriteErrorException,Set-Secret' } }
}

AfterAll {
    Remove-Module $ExtensionModule -Force
}

Describe 'Set-Secret' {
    Context 'when connection method is REST' {
        BeforeAll {
            $VaultParams = @{ConnectionType = 'REST' }
            Mock Get-PASSession -MockWith { [PSCustomObject]@{ BaseURI = 'https://pvwa' } } -ModuleName $ExtensionModule.Name
            Mock Get-PASAccount -MockWith {} -ModuleName $ExtensionModule.Name
        }

        It 'calls Add-PASAccount' {
            Mock Add-PASAccount -MockWith {} -ModuleName $ExtensionModule.Name

            Set-Secret -VaultName $VaultName -Name 'test' -AdditionalParameters ($VaultParams + @{PlatformId = 'Test'; SafeName = 'TestSafe' }) -Secret ('test' | ConvertTo-SecureString -AsPlainText -Force)
            Should -Invoke -CommandName Add-PASAccount -ModuleName $ExtensionModule.Name
        }

        It 'writes an error when SafeName and PlatformId are missing' {
            Mock Add-PASAccount -MockWith {} -ModuleName $ExtensionModule.Name

            Set-Secret -VaultName $VaultName -AdditionalParameters $VaultParams -Name 'test' -Secret ('test' | ConvertTo-SecureString -AsPlainText -Force) -ErrorAction SilentlyContinue -ErrorVariable Err
            "$Err" | Should -BeLike '*SafeName and PlatformId are required*'
            Should -Invoke -CommandName Add-PASAccount -ModuleName $ExtensionModule.Name -Times 0 -Exactly
        }

    }

    Context 'when connection method is REST and Metadata is supplied' {
        BeforeAll {
            Mock Get-PASSession -MockWith { [PSCustomObject]@{ BaseURI = 'https://pvwa' } } -ModuleName $ExtensionModule.Name
            Mock Get-PASAccount -MockWith {} -ModuleName $ExtensionModule.Name
            $Plain = 'Zq9-UniqueSecretValue-81!'
            $Sec = ConvertTo-SecureString $Plain -AsPlainText -Force
            $Full = @{ SafeName = 'MSafe'; PlatformId = 'MPlat'; address = 'm.host'; userName = 'muser' }
        }

        BeforeEach {
            Mock Add-PASAccount -MockWith {} -ModuleName $ExtensionModule.Name
        }

        It 'takes all four values from Metadata when vault parameters lack them' {
            Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters @{ConnectionType = 'REST' } -Metadata $Full
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                $SafeName -eq 'MSafe' -and $platformID -eq 'MPlat' -and $address -eq 'm.host' -and $userName -eq 'muser' -and $name -eq 'n'
            }
        }

        It 'keeps working from vault parameters only' {
            $vp = @{ConnectionType = 'REST'; SafeName = 'VSafe'; PlatformId = 'VPlat'; address = 'v.host'; userName = 'vuser' }
            Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $vp -Metadata @{}
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                $SafeName -eq 'VSafe' -and $platformID -eq 'VPlat' -and $address -eq 'v.host' -and $userName -eq 'vuser'
            }
        }

        It 'lets Metadata win per key over vault parameters' {
            $vp = @{ConnectionType = 'REST'; SafeName = 'VSafe'; PlatformId = 'VPlat'; address = 'v.host'; userName = 'vuser' }
            Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $vp -Metadata $Full
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                $SafeName -eq 'MSafe' -and $platformID -eq 'MPlat' -and $address -eq 'm.host' -and $userName -eq 'muser'
            }
        }

        It 'mixes sources: SafeName from Metadata, PlatformId and userName from vault' {
            $vp = @{ConnectionType = 'REST'; SafeName = 'VSafe'; PlatformId = 'VPlat'; userName = 'vuser' }
            Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $vp -Metadata @{ SafeName = 'MSafe' }
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                $SafeName -eq 'MSafe' -and $platformID -eq 'VPlat' -and $userName -eq 'vuser' -and -not $PesterBoundParameters.ContainsKey('address')
            }
        }

        It 'falls back to vault parameters when a Metadata value is empty' {
            $vp = @{ConnectionType = 'REST'; SafeName = 'VSafe'; PlatformId = 'VPlat' }
            Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $vp -Metadata @{ SafeName = '' }
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter { $SafeName -eq 'VSafe' }
        }

        It 'writes an error naming <Missing> and does not call Add-PASAccount' -ForEach @(
            @{ Meta = @{ PlatformId = 'P' }; Vp = @{ConnectionType = 'REST' }; Missing = 'SafeName' }
            @{ Meta = @{ SafeName = 'S' }; Vp = @{ConnectionType = 'REST' }; Missing = 'PlatformId' }
            @{ Meta = @{}; Vp = @{ConnectionType = 'REST' }; Missing = 'SafeName, PlatformId' }
        ) {
            Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata $Meta -ErrorAction SilentlyContinue -ErrorVariable Err
            "$Err" | Should -BeLike "*missing*$Missing*"
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 0 -Exactly
        }

        It 'accepts case variants of keys in Metadata' -ForEach @('safename', 'SAFENAME', 'SafeName') {
            $m = @{ PLATFORMID = 'P'; ADDRESS = 'a'; USERNAME = 'u' }
            $m[$_] = 'CaseSafe'
            Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters @{ConnectionType = 'REST' } -Metadata $m
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                $SafeName -eq 'CaseSafe' -and $platformID -eq 'P' -and $address -eq 'a' -and $userName -eq 'u'
            }
        }

        It 'accepts case variants of keys in case-sensitive AdditionalParameters' -ForEach @('safename', 'SAFENAME', 'SafeName') {
            $vp = [System.Collections.Hashtable]::new([System.StringComparer]::Ordinal)
            $vp['ConnectionType'] = 'REST'; $vp['platformid'] = 'P'; $vp['ADDRESS'] = 'a'; $vp['USERNAME'] = 'u'
            $vp[$_] = 'CaseSafe'
            Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $vp -Metadata @{}
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                $SafeName -eq 'CaseSafe' -and $platformID -eq 'P' -and $address -eq 'a' -and $userName -eq 'u'
            }
        }

        It 'ignores unknown Metadata keys, names them only as keys, and never leaks the secret' {
            $m = $Full + @{ Colour = 'blue'; Owner = 'bob' }
            $out = Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters @{ConnectionType = 'REST'; Verbose = $true } -Metadata $m -Verbose -WarningAction Continue *>&1 | Out-String
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                -not $PesterBoundParameters.ContainsKey('Colour') -and -not $PesterBoundParameters.ContainsKey('Owner') -and $SafeName -eq 'MSafe'
            }
            $out | Should -BeLike '*Colour*'
            $out | Should -BeLike '*Owner*'
            $out | Should -Not -BeLike '*blue*'
            $out | Should -Not -BeLike "*$Plain*"
        }

        It 'omits name when no Name is given' {
            Set-Secret -Secret $Sec -VaultName $VaultName -AdditionalParameters @{ConnectionType = 'REST' } -Metadata $Full
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter { -not $PesterBoundParameters.ContainsKey('name') }
        }

        It 'names unknown keys in verbose output on a direct -Verbose call' {
            $out = Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters @{ConnectionType = 'REST' } -Metadata ($Full + @{ Bogus = 'x' }) -Verbose 4>&1 | Out-String
            $out | Should -BeLike '*Bogus*'
            $out | Should -Not -BeLike "*$Plain*"
        }

        It 'does not leak the secret in the missing-key error' {
            Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters @{ConnectionType = 'REST' } -Metadata @{} -ErrorAction SilentlyContinue -ErrorVariable Err -WarningVariable Warn
            "$Err $Warn" | Should -Not -BeLike "*$Plain*"
        }

        Context 'secret types' {
            BeforeAll { $Base = @{ SafeName = 'S'; PlatformId = 'P' } }

            It 'converts a string secret to a SecureString' {
                Set-Secret -Name 'n' -Secret 'plain-pw' -VaultName $VaultName -AdditionalParameters @{ConnectionType = 'REST' } -Metadata $Base
                Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                    $secret -is [securestring] -and [System.Net.NetworkCredential]::new('', $secret).Password -eq 'plain-pw'
                }
            }

            It 'passes a SecureString through' {
                Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters @{ConnectionType = 'REST' } -Metadata $Base
                Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                    $secret -is [securestring] -and [System.Net.NetworkCredential]::new('', $secret).Password -eq $Plain
                }
            }

            It 'uses the password of a PSCredential and its UserName when userName is not supplied' {
                $Cred = [pscredential]::new('cred-user', $Sec)
                Set-Secret -Name 'n' -Secret $Cred -VaultName $VaultName -AdditionalParameters @{ConnectionType = 'REST' } -Metadata $Base
                Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                    $secret -is [securestring] -and [System.Net.NetworkCredential]::new('', $secret).Password -eq $Plain -and $userName -eq 'cred-user'
                }
            }

            It 'prefers a userName from Metadata over the PSCredential UserName' {
                $Cred = [pscredential]::new('cred-user', $Sec)
                Set-Secret -Name 'n' -Secret $Cred -VaultName $VaultName -AdditionalParameters @{ConnectionType = 'REST' } -Metadata ($Base + @{ userName = 'meta-user' })
                Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter { $userName -eq 'meta-user' }
            }

            It 'writes an error without calling Add-PASAccount for an unsupported secret type and never echoes the value' {
                Set-Secret -Name 'n' -Secret @{ pw = $Plain } -VaultName $VaultName -AdditionalParameters @{ConnectionType = 'REST' } -Metadata $Base -ErrorAction SilentlyContinue -ErrorVariable Err
                "$Err" | Should -BeLike '*secret type*'
                "$Err" | Should -Not -BeLike "*$Plain*"
                Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 0 -Exactly
            }
        }

        It 'writes a sanitized error without raw exception text or the secret when Add-PASAccount throws' {
            Mock Add-PASAccount -MockWith { throw "safe is full for $Plain" } -ModuleName $ExtensionModule.Name
            $out = Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters @{ConnectionType = 'REST' } -Metadata $Full -ErrorAction Continue -ErrorVariable Err *>&1 | Out-String
            "$Err" | Should -BeLike "*Failed to add account 'n'*"
            "$(Get-OwnError $Err) $out" | Should -Not -BeLike '*safe is full*'
            "$(Get-OwnError $Err) $out" | Should -Not -BeLike "*$Plain*"
        }

        It 'works when called exactly as SecretManagement calls it' {
            $params = @{
                Name                 = 'n'
                Secret               = $Sec
                VaultName            = $VaultName
                AdditionalParameters = @{ConnectionType = 'REST'; Verbose = $false }
                Metadata             = $Full
            }
            Set-Secret @params
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter { $SafeName -eq 'MSafe' -and $secret }
        }

    }

    Context 'when connection method is REST and the account may already exist' {
        BeforeAll {
            Mock Get-PASSession -MockWith { [PSCustomObject]@{ BaseURI = 'https://pvwa' } } -ModuleName $ExtensionModule.Name
            $Plain = 'Up-8-NewSecretValue-42!'
            $Sec = ConvertTo-SecureString $Plain -AsPlainText -Force
            $Meta = @{ SafeName = 'MSafe'; PlatformId = 'MPlat'; address = 'm.host'; userName = 'muser' }
            $Vp = @{ConnectionType = 'REST' }
        }

        BeforeEach {
            Mock Add-PASAccount -MockWith { [PSCustomObject]@{ id = 'new_1'; name = 'n' } } -ModuleName $ExtensionModule.Name
            Mock Invoke-PASCPMOperation -MockWith { [PSCustomObject]@{ result = 'ok' } } -ModuleName $ExtensionModule.Name
            Mock Set-PASAccount -MockWith {} -ModuleName $ExtensionModule.Name
        }

        It 'creates the account when none with that exact name exists in the safe' {
            Mock Get-PASAccount -MockWith {
                [PSCustomObject]@{ id = '1_1'; name = 'n-other'; safeName = 'MSafe' }
                [PSCustomObject]@{ id = '1_2'; name = 'n'; safeName = 'OtherSafe' }
            } -ModuleName $ExtensionModule.Name
            $out = Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata $Meta
            Should -Invoke Get-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter { $search -eq 'n' -and $safeName -eq 'MSafe' }
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly
            Should -Invoke Invoke-PASCPMOperation -ModuleName $ExtensionModule.Name -Times 0 -Exactly
            $out | Should -BeNullOrEmpty
        }

        It 'updates the stored secret of the single matching account and does not add one' {
            Mock Get-PASAccount -MockWith { [PSCustomObject]@{ id = '12_3'; name = 'n'; safeName = 'MSafe' } } -ModuleName $ExtensionModule.Name
            $out = Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata $Meta
            Should -Invoke Invoke-PASCPMOperation -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                $AccountID -eq '12_3' -and $ChangeTask -and $NewCredentials -is [securestring] -and
                [System.Net.NetworkCredential]::new('', $NewCredentials).Password -eq $Plain
            }
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 0 -Exactly
            Should -Invoke Set-PASAccount -ModuleName $ExtensionModule.Name -Times 0 -Exactly
            $out | Should -BeNullOrEmpty
        }

        It 'updates with the password of a PSCredential secret' {
            Mock Get-PASAccount -MockWith { [PSCustomObject]@{ id = '12_3'; name = 'n'; safeName = 'MSafe' } } -ModuleName $ExtensionModule.Name
            Set-Secret -Name 'n' -Secret ([pscredential]::new('cred-user', $Sec)) -VaultName $VaultName -AdditionalParameters $Vp -Metadata $Meta
            Should -Invoke Invoke-PASCPMOperation -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                $AccountID -eq '12_3' -and [System.Net.NetworkCredential]::new('', $NewCredentials).Password -eq $Plain
            }
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 0 -Exactly
        }

        It 'updates with a string secret converted to a SecureString' {
            Mock Get-PASAccount -MockWith { [PSCustomObject]@{ id = '12_3'; name = 'n'; safeName = 'MSafe' } } -ModuleName $ExtensionModule.Name
            Set-Secret -Name 'n' -Secret 'plain-pw' -VaultName $VaultName -AdditionalParameters $Vp -Metadata $Meta
            Should -Invoke Invoke-PASCPMOperation -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                $NewCredentials -is [securestring] -and [System.Net.NetworkCredential]::new('', $NewCredentials).Password -eq 'plain-pw'
            }
        }

        It 'writes an error and neither adds nor updates when several accounts match' {
            Mock Get-PASAccount -MockWith {
                [PSCustomObject]@{ id = '1_1'; name = 'n'; safeName = 'MSafe' }
                [PSCustomObject]@{ id = '1_2'; name = 'n'; safeName = 'MSafe' }
            } -ModuleName $ExtensionModule.Name
            $out = Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata $Meta -ErrorAction SilentlyContinue -ErrorVariable Err
            "$Err" | Should -BeLike '*2 accounts*n*'
            "$Err" | Should -Not -BeLike "*$Plain*"
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 0 -Exactly
            Should -Invoke Invoke-PASCPMOperation -ModuleName $ExtensionModule.Name -Times 0 -Exactly
            $out | Should -BeNullOrEmpty
        }

        It 'writes a sanitized error and does not add when the lookup fails' {
            Mock Get-PASAccount -MockWith { throw "lookup broke near $Plain" } -ModuleName $ExtensionModule.Name
            $out = Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata $Meta -ErrorAction Continue -ErrorVariable Err *>&1 | Out-String
            "$Err" | Should -BeLike "*Failed to look up account 'n'*"
            "$(Get-OwnError $Err) $out" | Should -Not -BeLike '*lookup broke*'
            "$(Get-OwnError $Err) $out" | Should -Not -BeLike "*$Plain*"
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 0 -Exactly
            Should -Invoke Invoke-PASCPMOperation -ModuleName $ExtensionModule.Name -Times 0 -Exactly
        }

        It 'writes a sanitized error without raw exception text or the secret when the update fails' {
            Mock Get-PASAccount -MockWith { [PSCustomObject]@{ id = '12_3'; name = 'n'; safeName = 'MSafe' } } -ModuleName $ExtensionModule.Name
            Mock Invoke-PASCPMOperation -MockWith { throw "update denied: newCredentials=$Plain" } -ModuleName $ExtensionModule.Name
            $out = Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata $Meta -ErrorAction Continue -ErrorVariable Err *>&1 | Out-String
            "$Err" | Should -BeLike "*Failed to update the secret of account 'n'*"
            "$(Get-OwnError $Err) $out" | Should -Not -BeLike '*update denied*'
            "$(Get-OwnError $Err) $out" | Should -Not -BeLike "*$Plain*"
        }

        It 'reports the HTTP status and CyberArk error code of a psPAS error, but not its message' {
            Mock Get-PASAccount -MockWith { [PSCustomObject]@{ id = '12_3'; name = 'n'; safeName = 'MSafe' } } -ModuleName $ExtensionModule.Name
            Mock Invoke-PASCPMOperation -MockWith {
                throw [System.Management.Automation.ErrorRecord]::new([System.Exception]::new("[403] Rejected value $Plain"), 'PASWS013E', 'NotSpecified', $null)
            } -ModuleName $ExtensionModule.Name
            $out = Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata $Meta -ErrorAction Continue -ErrorVariable Err *>&1 | Out-String
            "$Err" | Should -BeLike '*403*PASWS013E*'
            "$(Get-OwnError $Err) $out" | Should -Not -BeLike '*Rejected*'
            "$(Get-OwnError $Err) $out" | Should -Not -BeLike "*$Plain*"
        }

        It 'redacts the secret if it appears in an extracted error code' {
            $CodeLike = 'ABCD1234E'
            $CodeSec = ConvertTo-SecureString $CodeLike -AsPlainText -Force
            Mock Get-PASAccount -MockWith { [PSCustomObject]@{ id = '12_3'; name = 'n'; safeName = 'MSafe' } } -ModuleName $ExtensionModule.Name
            Mock Invoke-PASCPMOperation -MockWith {
                throw [System.Management.Automation.ErrorRecord]::new([System.Exception]::new('x'), 'ABCD1234E', 'NotSpecified', $null)
            } -ModuleName $ExtensionModule.Name
            $out = Set-Secret -Name 'n' -Secret $CodeSec -VaultName $VaultName -AdditionalParameters $Vp -Metadata $Meta -ErrorAction Continue -ErrorVariable Err *>&1 | Out-String
            "$(Get-OwnError $Err) $out" | Should -Not -BeLike "*$CodeLike*"
        }
    }

    Context 'when connection method is REST and Set-Secret must stay within the vault lookup scope' {
        BeforeAll {
            Mock Get-PASSession -MockWith { [PSCustomObject]@{ BaseURI = 'https://pvwa' } } -ModuleName $ExtensionModule.Name
            $Sec = ConvertTo-SecureString 'Scope-7-Secret!' -AsPlainText -Force
        }

        BeforeEach {
            Mock Add-PASAccount -MockWith {} -ModuleName $ExtensionModule.Name
            Mock Invoke-PASCPMOperation -MockWith {} -ModuleName $ExtensionModule.Name
        }

        It '<Case>' -ForEach @(
            @{ Case = 'errors and does nothing when the account exists only in the Metadata safe, not the registered safe'
                VaultSafe = 'A'; MetaSafe = 'B'; Safes = @('B'); Expect = 'error' }
            @{ Case = 'errors and does nothing when the registered safe holds a different account with that name'
                VaultSafe = 'A'; MetaSafe = 'B'; Safes = @('A', 'B'); Expect = 'error' }
            @{ Case = 'updates when the Metadata safe equals the registered safe'
                VaultSafe = 'A'; MetaSafe = 'A'; Safes = @('A'); Expect = 'update' }
            @{ Case = 'updates when the registered safe is used without Metadata'
                VaultSafe = 'A'; MetaSafe = $null; Safes = @('A'); Expect = 'update' }
            @{ Case = 'updates when no safe is registered and the name is unique across safes'
                VaultSafe = $null; MetaSafe = 'B'; Safes = @('B'); Expect = 'update' }
            @{ Case = 'errors and does nothing when no safe is registered and the name exists in several safes'
                VaultSafe = $null; MetaSafe = 'B'; Safes = @('B', 'C'); Expect = 'error' }
            @{ Case = 'adds when the name exists in the registered safe but not in the Metadata safe'
                VaultSafe = 'A'; MetaSafe = 'B'; Safes = @('A'); Expect = 'add' }
        ) {
            $script:ScopeSafes = $Safes
            Mock Get-PASAccount -MockWith {
                foreach ($S in $script:ScopeSafes) {
                    if (-not $safeName -or $safeName -eq $S) { [PSCustomObject]@{ id = "id_$S"; name = 'n'; safeName = $S } }
                }
            } -ModuleName $ExtensionModule.Name
            $Vp = @{ ConnectionType = 'REST'; PlatformId = 'P' }
            if ($VaultSafe) { $Vp.SafeName = $VaultSafe }
            $Meta = @{}
            if ($MetaSafe) { $Meta.SafeName = $MetaSafe }

            Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata $Meta -ErrorAction SilentlyContinue -ErrorVariable Err

            $TargetSafe = if ($MetaSafe) { $MetaSafe } else { $VaultSafe }
            switch ($Expect) {
                'error' {
                    "$Err" | Should -BeLike "*'n'*$TargetSafe*"
                    Should -Invoke Invoke-PASCPMOperation -ModuleName $ExtensionModule.Name -Times 0 -Exactly
                    Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 0 -Exactly
                }
                'update' {
                    $Err | Should -BeNullOrEmpty
                    Should -Invoke Invoke-PASCPMOperation -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter { $AccountID -eq "id_$TargetSafe" }
                    Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 0 -Exactly
                }
                'add' {
                    $Err | Should -BeNullOrEmpty
                    Should -Invoke Invoke-PASCPMOperation -ModuleName $ExtensionModule.Name -Times 0 -Exactly
                    Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter { $SafeName -eq $TargetSafe }
                }
            }
        }
    }

    Context 'when connection type is Credential Provider' {
        It 'writes an error' {
            $VaultParams = @{ConnectionType = 'CredentialProvider' }
            Set-Secret -Name 'admin' -VaultName $VaultName -AdditionalParameters $VaultParams -ErrorAction SilentlyContinue -ErrorVariable Err
            "$Err" | Should -BeLike '*Set-Secret is not supported for Credential Provider*'
        }
    }

    Context 'when connection type is Central Credential Provider' {
        It 'writes an error' {
            $VaultParams = @{ConnectionType = 'CentralCredentialProvider' }
            Set-Secret -Name 'admin' -VaultName $VaultName -AdditionalParameters $VaultParams -ErrorAction SilentlyContinue -ErrorVariable Err
            "$Err" | Should -BeLike '*Set-Secret is not supported for Central Credential Provider*'
        }
    }
}
