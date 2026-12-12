BeforeAll {
    Get-Module 'SecretManagement.CyberArk' | Remove-Module -Force
    Get-Module 'Microsoft.Powershell.SecretManagement' | Remove-Module -Force

    $ExtensionModule = Import-Module "$PSScriptRoot/../SecretManagement.CyberArk.Extension/*.psd1" -Force -PassThru
    $VaultName = 'CyberArk.Test'

    # Errors Set-Secret itself writes. -ErrorVariable on a direct call also collects inner errors the function caught
    # (PowerShell engine behaviour); SecretManagement runs the extension in a nested pipeline and forwards only these.
    function Get-OwnError ($Records) { $Records | Where-Object { $_.FullyQualifiedErrorId -like '*WriteErrorException,Set-Secret' -or $_.FullyQualifiedErrorId -like '*WriteErrorException,Write-RestError' } }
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

    Context 'when connection method is REST and platform account properties are supplied' {
        BeforeAll {
            Mock Get-PASSession -MockWith { [PSCustomObject]@{ BaseURI = 'https://pvwa' } } -ModuleName $ExtensionModule.Name
            $Plain = 'Pp-7-PlatformSecret-33!'
            $Sec = ConvertTo-SecureString $Plain -AsPlainText -Force
            $Core = @{ SafeName = 'MSafe'; PlatformId = 'SwsExample'; address = 'github.com'; userName = 'muser' }
            $Vp = @{ConnectionType = 'REST' }
        }

        BeforeEach {
            $script:Calls = [System.Collections.Generic.List[string]]::new()
            Mock Get-PASAccount -MockWith {} -ModuleName $ExtensionModule.Name
            Mock Add-PASAccount -MockWith { [PSCustomObject]@{ id = 'new_1' } } -ModuleName $ExtensionModule.Name
            Mock Set-PASAccount -MockWith { $script:Calls.Add('Set-PASAccount') } -ModuleName $ExtensionModule.Name
            Mock Invoke-PASCPMOperation -MockWith { $script:Calls.Add('Invoke-PASCPMOperation') } -ModuleName $ExtensionModule.Name
        }

        It 'passes platformAccountProperties to Add-PASAccount with the exact keys and values' {
            $m = $Core + @{ platformAccountProperties = @{ URL = 'GitHub'; Port = 22; Enabled = $true } }
            Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata $m
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                $P = $PesterBoundParameters['platformAccountProperties']
                $P -is [hashtable] -and $P.Count -eq 3 -and
                @($P.Keys) -ccontains 'URL' -and $P['URL'] -ceq 'GitHub' -and
                $P['Port'] -is [int] -and $P['Port'] -eq 22 -and $P['Enabled'] -is [bool] -and $P['Enabled'] -eq $true -and
                $SafeName -eq 'MSafe' -and $PlatformId -eq 'SwsExample' -and $address -eq 'github.com' -and $userName -eq 'muser'
            }
        }

        It 'accepts the container key in any case' -ForEach @('platformaccountproperties', 'PLATFORMACCOUNTPROPERTIES') {
            Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata ($Core + @{ $_ = @{ URL = 'GitHub' } })
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                $PesterBoundParameters['platformAccountProperties']['URL'] -eq 'GitHub'
            }
        }

        It 'does not copy core keys or other Metadata keys into platformAccountProperties' {
            $m = $Core + @{ Colour = 'blue'; platformAccountProperties = @{ URL = 'GitHub' } }
            Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata $m
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                $P = $PesterBoundParameters['platformAccountProperties']
                $P.Count -eq 1 -and $P.ContainsKey('URL') -and -not $PesterBoundParameters.ContainsKey('Colour')
            }
        }

        It 'does not bind platformAccountProperties when none are supplied' -ForEach @(
            @{ Extra = @{} }
            @{ Extra = @{ platformAccountProperties = @{} } }
        ) {
            Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata ($Core + $Extra)
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                -not $PesterBoundParameters.ContainsKey('platformAccountProperties')
            }
        }

        It 'writes an error naming the property and calls nothing for an invalid value (<Case>)' -ForEach @(
            @{ Case = 'array'; Value = @('a', 'b') }
            @{ Case = 'hashtable'; Value = @{ a = 'b' } }
            @{ Case = 'DateTime'; Value = [datetime]'2026-01-01' }
            @{ Case = 'null'; Value = $null }
            @{ Case = 'SecureString'; Value = (ConvertTo-SecureString 'Inner-Hidden-77' -AsPlainText -Force) }
        ) {
            $m = $Core + @{ platformAccountProperties = @{ URL = 'GitHub'; Odd = $Value } }
            $out = Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata $m -ErrorAction SilentlyContinue -ErrorVariable Err *>&1 | Out-String
            "$Err" | Should -BeLike "*platform account propert*'Odd'*string, int or bool*"
            "$Err $out" | Should -Not -BeLike "*$Plain*"
            "$Err $out" | Should -Not -BeLike '*Inner-Hidden-77*'
            Should -Invoke Get-PASAccount -ModuleName $ExtensionModule.Name -Times 0 -Exactly
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 0 -Exactly
            Should -Invoke Set-PASAccount -ModuleName $ExtensionModule.Name -Times 0 -Exactly
            Should -Invoke Invoke-PASCPMOperation -ModuleName $ExtensionModule.Name -Times 0 -Exactly
        }

        It 'writes an error and calls nothing when platformAccountProperties is not a hashtable' {
            $m = $Core + @{ platformAccountProperties = 'URL=GitHub' }
            Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata $m -ErrorAction SilentlyContinue -ErrorVariable Err
            "$Err" | Should -BeLike '*platformAccountProperties*hashtable*'
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 0 -Exactly
        }

        It 'writes an error and calls nothing when a property is given twice in different case' {
            $Props = [hashtable]::new([StringComparer]::Ordinal)
            $Props['URL'] = 'a'; $Props['url'] = 'b'
            Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata ($Core + @{ platformAccountProperties = $Props }) -ErrorAction SilentlyContinue -ErrorVariable Err
            "$Err" | Should -BeLike '*more than once*'
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 0 -Exactly
        }

        Context 'and the account already exists' {
            BeforeEach {
                Mock Get-PASAccount -MockWith {
                    [PSCustomObject]@{ id = '12_3'; name = 'n'; safeName = 'MSafe'; platformAccountProperties = [PSCustomObject]@{ URL = 'Old' } }
                } -ModuleName $ExtensionModule.Name
            }

            It 'updates the platform account properties with Set-PASAccount (replace existing, add new), then the secret' {
                $m = $Core + @{ platformAccountProperties = @{ url = 'GitHub'; Port = 22 } }
                $out = Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata $m
                Should -Invoke Set-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                    $Ops = @($PesterBoundParameters['operations'])
                    $Replace = @($Ops | Where-Object { $_.path -ceq '/platformAccountProperties/URL' })
                    $Add = @($Ops | Where-Object { $_.path -ceq '/platformAccountProperties/Port' })
                    $AccountID -eq '12_3' -and $Ops.Count -eq 2 -and
                    $Replace.Count -eq 1 -and $Replace[0].op -eq 'replace' -and $Replace[0].value -ceq 'GitHub' -and
                    $Add.Count -eq 1 -and $Add[0].op -eq 'add' -and $Add[0].value -eq 22
                }
                Should -Invoke Invoke-PASCPMOperation -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                    $AccountID -eq '12_3' -and [System.Net.NetworkCredential]::new('', $NewCredentials).Password -eq $Plain
                }
                Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 0 -Exactly
                @($script:Calls) | Should -Be @('Set-PASAccount', 'Invoke-PASCPMOperation')
                $out | Should -BeNullOrEmpty
            }

            It 'does not call Set-PASAccount when no platform account properties are supplied' {
                Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata $Core
                Should -Invoke Set-PASAccount -ModuleName $ExtensionModule.Name -Times 0 -Exactly
                Should -Invoke Invoke-PASCPMOperation -ModuleName $ExtensionModule.Name -Times 1 -Exactly
            }

            It 'does not update the secret when updating the properties fails, and says so without the secret' {
                Mock Set-PASAccount -MockWith {
                    throw [System.Management.Automation.ErrorRecord]::new([System.Exception]::new('[400] Property URL is invalid.'), 'PASWS164E,Set-PASAccount', 'NotSpecified', $null)
                } -ModuleName $ExtensionModule.Name
                $m = $Core + @{ platformAccountProperties = @{ URL = 'GitHub' } }
                $out = Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata $m -ErrorAction Continue -ErrorVariable Err *>&1 | Out-String
                "$(Get-OwnError $Err)" | Should -BeLike "*platform account properties of account 'n'*secret was not updated*Property URL is invalid*HTTP 400*PASWS164E*"
                "$(Get-OwnError $Err) $out" | Should -Not -BeLike "*$Plain*"
                Should -Invoke Invoke-PASCPMOperation -ModuleName $ExtensionModule.Name -Times 0 -Exactly
            }

            It 'says the properties were updated when the secret update fails afterwards' {
                Mock Invoke-PASCPMOperation -MockWith {
                    throw [System.Management.Automation.ErrorRecord]::new([System.Exception]::new('[403] Not authorized.'), 'PASWS013E,Invoke-PASCPMOperation', 'NotSpecified', $null)
                } -ModuleName $ExtensionModule.Name
                $m = $Core + @{ platformAccountProperties = @{ URL = 'GitHub' } }
                Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata $m -ErrorAction SilentlyContinue -ErrorVariable Err
                "$(Get-OwnError $Err)" | Should -BeLike "*Failed to update the secret of account 'n'*platform account properties were updated*Not authorized*"
            }
        }
    }

    Context 'when connection method is REST and a psPAS call reports a CyberArk error' {
        BeforeAll {
            Mock Get-PASSession -MockWith { [PSCustomObject]@{ BaseURI = 'https://pvwa' } } -ModuleName $ExtensionModule.Name
            Mock Get-PASAccount -MockWith {} -ModuleName $ExtensionModule.Name
            $Plain = 'Er-5-EchoedSecretValue-19!'
            $Sec = ConvertTo-SecureString $Plain -AsPlainText -Force
            $Meta = @{ SafeName = 'MSafe'; PlatformId = 'SwsExample' }
            $Vp = @{ConnectionType = 'REST' }
            # The shape psPAS Invoke-PASRestMethod throws: message "[status] ErrorMessage", id "ErrorCode,<function>"
            function New-PsPasError ([string] $Text, [string] $Code = 'PASWS017E') {
                [System.Management.Automation.ErrorRecord]::new([System.Exception]::new($Text), "$Code,Add-PASAccount", 'NotSpecified', $null)
            }
        }

        It 'includes the CyberArk message, HTTP status and error code' {
            Mock Add-PASAccount -MockWith { throw (New-PsPasError '[400] Missing Mandatory parameter: [URL].') } -ModuleName $ExtensionModule.Name
            Set-Secret -Name 'x' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata $Meta -ErrorAction SilentlyContinue -ErrorVariable Err
            "$(Get-OwnError $Err)" | Should -BeExactly "Failed to add account 'x': Missing Mandatory parameter: [URL]. (HTTP 400, PASWS017E)"
        }

        It 'withholds a message that contains the secret (<Case>) but keeps status and code' -ForEach @(
            @{ Case = 'verbatim'; Form = { param($s) "[400] Value $s is invalid" } }
            @{ Case = 'other case'; Form = { param($s) "[400] Value $($s.ToUpperInvariant()) is invalid" } }
            @{ Case = 'partial'; Form = { param($s) "[400] Value $($s.Substring(0, 8))... is invalid" } }
            @{ Case = 'URL-encoded'; Form = { param($s) "[400] Value $([uri]::EscapeDataString($s)) is invalid" } }
            @{ Case = 'JSON-escaped'; Form = { param($s) "[400] Value $((ConvertTo-Json $s).Trim('`"')) is invalid" } }
            @{ Case = 'base64'; Form = { param($s) "[400] Value $([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($s))) is invalid" } }
        ) {
            $Text = & $Form $Plain
            Mock Add-PASAccount -MockWith { throw (New-PsPasError $Text) } -ModuleName $ExtensionModule.Name
            $out = Set-Secret -Name 'x' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata $Meta -ErrorAction Continue -ErrorVariable Err *>&1 | Out-String
            $Own = "$(Get-OwnError $Err)"
            $Own | Should -BeLike "Failed to add account 'x': *(HTTP 400, PASWS017E)"
            $Own | Should -Not -BeLike '*is invalid*'
            "$Own $out" | Should -Not -BeLike "*$($Plain.Substring(0, 8))*"
        }

        It 'withholds a message that echoes the secret <Case>' -ForEach @(
            @{ Case = 'as a URL-encoded fragment'; Secret = '!@#$%^&*()'; Text = '[400] Value %21%40%23%24%25%5E is invalid' }
            @{ Case = 'as a double URL-encoded fragment'; Secret = '!@#$%^&*()'; Text = '[400] Value %2521%2540%2523%2524%2525%255E is invalid' }
            @{ Case = 'as numeric HTML entities'; Secret = 'A&B<C"D'; Text = '[400] Value &#65;&#38;&#66;&#60;&#67;&#34;&#68; is invalid' }
            @{ Case = 'as hex HTML entities'; Secret = 'A&B<C"D'; Text = '[400] Value &#x41;&#x26;&#x42;&#x3c;&#x43;&#x22;&#x44; is invalid' }
            @{ Case = 'as JSON \u escapes'; Secret = 'A&B<C"D'; Text = '[400] Value \u0041\u0026\u0042\u003c\u0043\u0022\u0044 is invalid' }
            @{ Case = 'with repeated whitespace'; Secret = 'ab  cd  ef'; Text = '[400] Value ab  cd  ef is invalid' }
            @{ Case = 'with whitespace collapsed'; Secret = 'ab  cd  ef'; Text = '[400] Value ab cd ef is invalid' }
        ) {
            $S = ConvertTo-SecureString $Secret -AsPlainText -Force
            Mock Add-PASAccount -MockWith { throw (New-PsPasError $Text) } -ModuleName $ExtensionModule.Name
            $out = Set-Secret -Name 'x' -Secret $S -VaultName $VaultName -AdditionalParameters $Vp -Metadata $Meta -ErrorAction Continue -ErrorVariable Err *>&1 | Out-String
            $Own = "$(Get-OwnError $Err)"
            $Own | Should -BeLike "Failed to add account 'x': *(HTTP 400, PASWS017E)"
            $Own | Should -Not -BeLike '*is invalid*'
            "$Own $out" | Should -Not -BeLike '*ab cd ef*'
        }

        It 'withholds a secret with supplementary-plane characters echoed <Case>' -ForEach @(
            # Rocket U+1F680 is a surrogate pair in UTF-16; 'ab<rocket>cd' is exactly 6 UTF-16 code units
            @{ Case = 'as decimal entities, whole'; Secret = "ab$([char]::ConvertFromUtf32(0x1F680))cd"; Part = { param($s) $s }; Layer = 'Decimal' }
            @{ Case = 'as hex entities, whole'; Secret = "ab$([char]::ConvertFromUtf32(0x1F680))cd"; Part = { param($s) $s }; Layer = 'Hex' }
            @{ Case = 'as decimal entities, fragment'; Secret = "xy$([char]::ConvertFromUtf32(0x1F680))z1$([char]::ConvertFromUtf32(0x1F680))w9"; Part = { param($s) $s.Substring(1, 7) }; Layer = 'Decimal' }
            @{ Case = 'as hex entities, URL-encoded'; Secret = "ab$([char]::ConvertFromUtf32(0x1F680))cd"; Part = { param($s) $s }; Layer = 'Hex'; Url = $true }
            @{ Case = 'as JSON surrogate escapes, whole'; Secret = "ab$([char]::ConvertFromUtf32(0x1F680))cd"; Part = { param($s) $s }; Layer = 'Json' }
            @{ Case = 'as JSON surrogate escapes, fragment, URL-encoded'; Secret = "xy$([char]::ConvertFromUtf32(0x1F680))z1$([char]::ConvertFromUtf32(0x1F680))w9"; Part = { param($s) $s.Substring(1, 7) }; Layer = 'Json'; Url = $true }
        ) {
            $Value = & $Part $Secret
            $Encoded = switch ($Layer) {
                'Json' { -join ($Value.ToCharArray() | ForEach-Object { '\u{0:x4}' -f [int]$_ }) }
                default {
                    $Sb = [System.Text.StringBuilder]::new()
                    for ($i = 0; $i -lt $Value.Length; $i++) {
                        $Cp = [char]::ConvertToUtf32($Value, $i)
                        if ($Cp -gt 0xFFFF) { $i++ }
                        $null = if ($Layer -eq 'Hex') { $Sb.AppendFormat('&#x{0:x};', $Cp) } else { $Sb.AppendFormat('&#{0};', $Cp) }
                    }
                    $Sb.ToString()
                }
            }
            if ($Url) { $Encoded = [uri]::EscapeDataString($Encoded) }
            $Text = "[400] Value $Encoded invalid"
            $S = ConvertTo-SecureString $Secret -AsPlainText -Force
            Mock Add-PASAccount -MockWith { throw (New-PsPasError $Text) } -ModuleName $ExtensionModule.Name
            Set-Secret -Name 'x' -Secret $S -VaultName $VaultName -AdditionalParameters $Vp -Metadata $Meta -ErrorAction SilentlyContinue -ErrorVariable Err
            $Own = "$(Get-OwnError $Err)"
            $Own | Should -BeLike "Failed to add account 'x': *(HTTP 400, PASWS017E)"
            $Own | Should -Not -BeLike '*invalid*'
        }

        It 'keeps an invalid numeric entity as is and still shows a message without the secret' {
            Mock Add-PASAccount -MockWith { throw (New-PsPasError '[400] Bad &#1114112; and &#xD800; and &#99999999999; here.') } -ModuleName $ExtensionModule.Name
            Set-Secret -Name 'x' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata $Meta -ErrorAction SilentlyContinue -ErrorVariable Err
            "$(Get-OwnError $Err)" | Should -BeExactly "Failed to add account 'x': Bad &#1114112; and &#xD800; and &#99999999999; here. (HTTP 400, PASWS017E)"
        }

        It 'withholds a JSON \u-escaped secret with literal backslashes (<Case>)' -ForEach @(
            # Secrets are literal strings: \n, \t, \\ and A are backslash sequences, not control characters
            @{ Case = 'literal \n, whole'; Secret = 'ab\ndef'; Encode = { param($s) $s } }
            @{ Case = 'literal \t, whole'; Secret = 'tab\tq9z'; Encode = { param($s) $s } }
            @{ Case = 'literal \\ and A, whole'; Secret = 'q\tw\\eAr'; Encode = { param($s) $s } }
            @{ Case = 'literal \\ and A, 6-character fragment'; Secret = 'q\tw\\eAr'; Encode = { param($s) $s.Substring(3, 6) } }
            @{ Case = 'literal \n, URL-encoded after escaping'; Secret = 'ab\ndef'; Encode = { param($s) $s }; Url = $true }
            @{ Case = 'literal \\ and A, fragment URL-encoded after escaping'; Secret = 'q\tw\\eAr'; Encode = { param($s) $s.Substring(3, 6) }; Url = $true }
        ) {
            $Escaped = -join ((& $Encode $Secret).ToCharArray() | ForEach-Object { '\u{0:x4}' -f [int]$_ })
            if ($Url) { $Escaped = [uri]::EscapeDataString($Escaped) }
            $Text = "[400] Value $Escaped is invalid"
            $S = ConvertTo-SecureString $Secret -AsPlainText -Force
            Mock Add-PASAccount -MockWith { throw (New-PsPasError $Text) } -ModuleName $ExtensionModule.Name
            $out = Set-Secret -Name 'x' -Secret $S -VaultName $VaultName -AdditionalParameters $Vp -Metadata $Meta -ErrorAction Continue -ErrorVariable Err *>&1 | Out-String
            $Own = "$(Get-OwnError $Err)"
            $Own | Should -BeLike "Failed to add account 'x': *(HTTP 400, PASWS017E)"
            $Own | Should -Not -BeLike '*is invalid*'
        }

        It 'still shows a message with backslashes, percent signs and entities that does not contain the secret' {
            Mock Add-PASAccount -MockWith { throw (New-PsPasError '[400] Path C:\temp\new is 100% full &amp; locked %zz.') } -ModuleName $ExtensionModule.Name
            Set-Secret -Name 'x' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata $Meta -ErrorAction SilentlyContinue -ErrorVariable Err
            "$(Get-OwnError $Err)" | Should -BeExactly "Failed to add account 'x': Path C:\temp\new is 100% full &amp; locked %zz. (HTTP 400, PASWS017E)"
        }
    }

    Context 'when platform account property names collide with hashtable members' {
        BeforeAll {
            Mock Get-PASSession -MockWith { [PSCustomObject]@{ BaseURI = 'https://pvwa' } } -ModuleName $ExtensionModule.Name
            $Sec = ConvertTo-SecureString 'Cc-3-CollisionSecret-55!' -AsPlainText -Force
            $Core = @{ SafeName = 'MSafe'; PlatformId = 'SwsExample' }
            $Vp = @{ConnectionType = 'REST' }
        }

        BeforeEach {
            Mock Add-PASAccount -MockWith {} -ModuleName $ExtensionModule.Name
            Mock Set-PASAccount -MockWith {} -ModuleName $ExtensionModule.Name
            Mock Invoke-PASCPMOperation -MockWith {} -ModuleName $ExtensionModule.Name
        }

        It 'sends property <Member> and URL to Add-PASAccount' -ForEach @(
            @{ Member = 'Count'; Value = 0 }
            @{ Member = 'Keys'; Value = 'URL' }
            @{ Member = 'Values'; Value = 'x' }
            @{ Member = 'Item'; Value = 'y' }
        ) {
            Mock Get-PASAccount -MockWith {} -ModuleName $ExtensionModule.Name
            Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata ($Core + @{ platformAccountProperties = @{ $Member = $Value; URL = 'new' } })
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                $P = $PesterBoundParameters['platformAccountProperties']
                $P.psbase.Count -eq 2 -and $P.ContainsKey($Member) -and $P[$Member] -eq $Value -and $P['URL'] -eq 'new'
            }
        }

        It 'patches property <Member> and URL with Set-PASAccount' -ForEach @(
            @{ Member = 'Count'; Value = 0 }
            @{ Member = 'Keys'; Value = 'URL' }
            @{ Member = 'Values'; Value = 'x' }
            @{ Member = 'Item'; Value = 'y' }
        ) {
            Mock Get-PASAccount -MockWith { [PSCustomObject]@{ id = '9_1'; name = 'n'; safeName = 'MSafe'; platformAccountProperties = [PSCustomObject]@{ URL = 'old' } } } -ModuleName $ExtensionModule.Name
            Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters ($Vp + @{ SafeName = 'MSafe' }) -Metadata ($Core + @{ platformAccountProperties = @{ $Member = $Value; URL = 'new' } })
            Should -Invoke Set-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                $Ops = @($PesterBoundParameters['operations'])
                $Ops.Count -eq 2 -and
                @($Ops | Where-Object { $_.op -eq 'add' -and $_.path -ceq "/platformAccountProperties/$Member" -and $_.value -eq $Value }).Count -eq 1 -and
                @($Ops | Where-Object { $_.op -eq 'replace' -and $_.path -ceq '/platformAccountProperties/URL' -and $_.value -eq 'new' }).Count -eq 1
            }
            Should -Invoke Invoke-PASCPMOperation -ModuleName $ExtensionModule.Name -Times 1 -Exactly
        }

        It 'finds platformAccountProperties when Metadata also has a key named Keys' {
            Mock Get-PASAccount -MockWith {} -ModuleName $ExtensionModule.Name
            Set-Secret -Name 'n' -Secret $Sec -VaultName $VaultName -AdditionalParameters $Vp -Metadata ($Core + @{ Keys = 'SafeName'; platformAccountProperties = @{ URL = 'new' } })
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                $PesterBoundParameters['platformAccountProperties']['URL'] -eq 'new' -and $SafeName -eq 'MSafe' -and $PlatformId -eq 'SwsExample'
            }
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
