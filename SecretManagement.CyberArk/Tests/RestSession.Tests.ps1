BeforeAll {
    Get-Module 'SecretManagement.CyberArk' | Remove-Module -Force
    Get-Module 'Microsoft.Powershell.SecretManagement' | Remove-Module -Force

    Import-Module Microsoft.PowerShell.SecretManagement
    $ExtensionModule = Import-Module "$PSScriptRoot/../SecretManagement.CyberArk.Extension/*.psd1" -Force -PassThru

    # Emulated psPAS module state: the ambient session plus a record of which session each psPAS call ran under.
    function New-TestSession ([string] $User, [string] $BaseURI = 'https://pvwa.example') {
        [PSCustomObject]@{ PSTypeName = 'psPAS.CyberArk.Vault.Session'; BaseURI = $BaseURI; User = $User; LastCommandResults = $null }
    }
    function Reset-PASState {
        $global:SmcaTest = @{
            Ambient = New-TestSession -User 'ambient' -BaseURI 'https://ambient.example'
            Calls   = New-Object System.Collections.Generic.List[string]
            Uses    = New-Object System.Collections.Generic.List[object]
            Seen    = New-Object System.Collections.Generic.List[string]
            Fail    = @{}
        }
    }
    # Throws the next queued failure for $Command (e.g. '[401] ...'), if any.
    function Invoke-QueuedFailure ([string] $Command) {
        $Queue = $global:SmcaTest.Fail[$Command]
        if ($Queue -and $Queue.Count -gt 0) {
            $Message = $Queue[0]
            $global:SmcaTest.Fail[$Command] = @($Queue | Select-Object -Skip 1)
            throw $Message
        }
    }

    $Pw = @{ConnectionType = 'REST'; BaseURI = 'https://pvwa.example'; AuthType = 'CyberArk'; AuthUserName = 'alice' }
    $Pw2 = @{ConnectionType = 'REST'; BaseURI = 'https://pvwa2.example'; AuthType = 'LDAP'; AuthUserName = 'bob' }
    $Win = @{ConnectionType = 'REST'; BaseURI = 'https://pvwa.example'; AuthType = 'Windows' }
    $Password = ConvertTo-SecureString 'Unique-Login-Pw-42' -AsPlainText -Force
}

AfterAll {
    Remove-Module $ExtensionModule -Force
    Remove-Variable -Name SmcaTest -Scope Global -ErrorAction SilentlyContinue
}

Describe 'REST sessions per vault' {
    BeforeEach {
        Reset-PASState
        foreach ($V in 'A', 'B', 'W') { Unregister-SecretVault -VaultName $V -AdditionalParameters @{} }

        Mock Get-PASSession -ModuleName $ExtensionModule.Name -MockWith {
            if ($null -ne $global:SmcaTest.Ambient) { $global:SmcaTest.Ambient.PSObject.Copy() }
        }
        Mock Use-PASSession -ModuleName $ExtensionModule.Name -MockWith {
            $global:SmcaTest.Ambient = $Session
            $global:SmcaTest.Uses.Add($Session)
        }
        Mock New-PASSession -ModuleName $ExtensionModule.Name -MockWith {
            Invoke-QueuedFailure 'New-PASSession'
            $User = if ($Credential) { $Credential.UserName } else { 'WINUSER' }
            $global:SmcaTest.Ambient = New-TestSession -User $User -BaseURI $BaseURI
        }
        Mock Get-PASAccount -ModuleName $ExtensionModule.Name -MockWith {
            $global:SmcaTest.Calls.Add("Get-PASAccount:$($global:SmcaTest.Ambient.User)")
            Invoke-QueuedFailure 'Get-PASAccount'
            $global:SmcaTest.Seen.Add("$($global:SmcaTest.Ambient.LastCommandResults)")
            $global:SmcaTest.Ambient.LastCommandResults = 'response-data'
            [PSCustomObject]@{ id = '7'; name = 'acct'; userName = 'acctuser'; safeName = 'S' }
        }
        Mock Get-PASAccountPassword -ModuleName $ExtensionModule.Name -MockWith {
            $global:SmcaTest.Calls.Add("Get-PASAccountPassword:$($global:SmcaTest.Ambient.User)")
            Invoke-QueuedFailure 'Get-PASAccountPassword'
            [PSCustomObject]@{} | Add-Member -MemberType ScriptMethod -Name ToSecureString -Value { ConvertTo-SecureString 'pw' -AsPlainText -Force } -PassThru
        }
        Mock Get-PASLoggedOnUser -ModuleName $ExtensionModule.Name -MockWith {
            $global:SmcaTest.Calls.Add("Get-PASLoggedOnUser:$($global:SmcaTest.Ambient.User)")
            Invoke-QueuedFailure 'Get-PASLoggedOnUser'
            [PSCustomObject]@{ UserName = $global:SmcaTest.Ambient.User }
        }
        Mock Add-PASAccount -ModuleName $ExtensionModule.Name -MockWith {
            $global:SmcaTest.Calls.Add("Add-PASAccount:$($global:SmcaTest.Ambient.User)")
            Invoke-QueuedFailure 'Add-PASAccount'
        }
        Mock Remove-PASAccount -ModuleName $ExtensionModule.Name -MockWith {
            $global:SmcaTest.Calls.Add("Remove-PASAccount:$($global:SmcaTest.Ambient.User)")
        }
    }

    Context 'extension manifest' {
        It 'exports <_>' -ForEach @('Unlock-SecretVault', 'Unregister-SecretVault') {
            (Get-Command -Module $ExtensionModule.Name).Name | Should -Contain $_
        }
    }

    Context 'Unlock-SecretVault' {
        It 'logs in with the vault BaseURI, AuthType and AuthUserName and writes no output' {
            $Out = @(Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters $Pw)
            $Out.Count | Should -Be 0
            Should -Invoke New-PASSession -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                $BaseURI -eq 'https://pvwa.example' -and $type -eq 'CyberArk' -and $Credential.UserName -eq 'alice' -and
                $Credential.GetNetworkCredential().Password -eq 'Unique-Login-Pw-42' -and
                -not $PesterBoundParameters.ContainsKey('UseDefaultCredentials') -and -not $PesterBoundParameters.ContainsKey('PVWAAppName') -and
                -not $PesterBoundParameters.ContainsKey('SkipCertificateCheck')
            }
        }

        It 'passes PVWAAppName when set' {
            Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters ($Pw + @{ PVWAAppName = 'PasswordVault2' })
            Should -Invoke New-PASSession -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                $PVWAAppName -eq 'PasswordVault2'
            }
        }

        It 'does not pass SkipCertificateCheck when it is false' {
            Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters ($Pw + @{ SkipCertificateCheck = $false })
            Should -Invoke New-PASSession -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                -not $PesterBoundParameters.ContainsKey('SkipCertificateCheck')
            }
        }

        It 'defaults AuthType to CyberArk' {
            $NoType = @{ConnectionType = 'REST'; BaseURI = 'https://pvwa.example'; AuthUserName = 'alice' }
            Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters $NoType
            Should -Invoke New-PASSession -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter { $type -eq 'CyberArk' }
        }

        It 'uses the integrated parameter set for Windows' {
            Unlock-SecretVault -Password $Password -VaultName 'W' -AdditionalParameters $Win
            Should -Invoke New-PASSession -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter {
                $UseDefaultCredentials -eq $true -and $BaseURI -eq 'https://pvwa.example' -and
                -not $PesterBoundParameters.ContainsKey('Credential') -and -not $PesterBoundParameters.ContainsKey('type')
            }
        }

        It 'restores the previous ambient psPAS session' {
            Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters $Pw
            $global:SmcaTest.Ambient.User | Should -Be 'ambient'
        }

        It 'throws without echoing the password and leaves the vault locked when the login fails' {
            $global:SmcaTest.Fail['New-PASSession'] = @('[401] Authentication failure', '[401] Authentication failure')
            { Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters $Pw } | Should -Throw -ExpectedMessage '*Authentication failure*'
            try { Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters $Pw } catch { "$_" | Should -Not -BeLike '*Unique-Login-Pw-42*' }
            $global:SmcaTest.Ambient.User | Should -Be 'ambient'
        }

        It 'invalidates the vault''s previous session when a new unlock fails, but not other vaults' {
            Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters $Pw
            Unlock-SecretVault -Password $Password -VaultName 'B' -AdditionalParameters $Pw2
            $global:SmcaTest.Fail['New-PASSession'] = @('[401] Authentication failure')
            { Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters $Pw } | Should -Throw

            Get-Secret -Name 'acct' -VaultName 'A' -AdditionalParameters $Pw -ErrorAction SilentlyContinue -ErrorVariable Err | Should -BeNullOrEmpty
            "$Err" | Should -BeLike '*Unlock-SecretVault*'
            Get-Secret -Name 'acct' -VaultName 'B' -AdditionalParameters $Pw2 | Should -Not -BeNullOrEmpty
            $global:SmcaTest.Calls | Should -Be @('Get-PASAccount:bob', 'Get-PASAccountPassword:bob')
        }

        It 'invalidates the vault''s previous session when the new configuration is invalid' {
            Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters $Pw
            $Bad = $Pw.Clone(); $Bad.AuthType = 'RADIUS'
            { Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters $Bad } | Should -Throw -ExpectedMessage '*AuthType*'
            Get-Secret -Name 'acct' -VaultName 'A' -AdditionalParameters $Pw -ErrorAction SilentlyContinue -ErrorVariable Err | Should -BeNullOrEmpty
            "$Err" | Should -BeLike '*Unlock-SecretVault*'
            Should -Invoke Get-PASAccount -ModuleName $ExtensionModule.Name -Times 0 -Exactly
        }

        It 'throws on invalid configuration without logging in: <Case>' -ForEach @(
            @{ Case = 'missing AuthUserName'; Params = @{ConnectionType = 'REST'; BaseURI = 'https://pvwa.example'; AuthType = 'LDAP' }; Message = '*AuthUserName*' }
            @{ Case = 'unknown AuthType'; Params = @{ConnectionType = 'REST'; BaseURI = 'https://pvwa.example'; AuthType = 'RADIUS'; AuthUserName = 'a' }; Message = '*AuthType*' }
            @{ Case = 'non-HTTPS BaseURI'; Params = @{ConnectionType = 'REST'; BaseURI = 'http://pvwa.example'; AuthUserName = 'a' }; Message = '*BaseURI*' }
            @{ Case = 'bad SkipCertificateCheck'; Params = @{ConnectionType = 'REST'; BaseURI = 'https://pvwa.example'; AuthUserName = 'a'; SkipCertificateCheck = 'yes' }; Message = '*SkipCertificateCheck*' }
            @{ Case = 'SkipCertificateCheck true'; Params = @{ConnectionType = 'REST'; BaseURI = 'https://pvwa.example'; AuthUserName = 'a'; SkipCertificateCheck = 'true' }; Message = '*SkipCertificateCheck*not supported*' }
            @{ Case = 'no BaseURI'; Params = @{ConnectionType = 'REST' }; Message = '*BaseURI*' }
            @{ Case = 'not REST'; Params = @{ConnectionType = 'CredentialProvider'; AppID = 'x' }; Message = '*REST*' }
        ) {
            { Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters $Params } | Should -Throw -ExpectedMessage $Message
            Should -Invoke New-PASSession -ModuleName $ExtensionModule.Name -Times 0 -Exactly
        }
    }

    Context 'REST operations with BaseURI' {
        It 'Get-Secret runs under the vault''s own session and restores the ambient session' {
            Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters $Pw
            Unlock-SecretVault -Password $Password -VaultName 'B' -AdditionalParameters $Pw2
            $Cred = Get-Secret -Name 'acct' -VaultName 'B' -AdditionalParameters $Pw2
            $Cred.UserName | Should -Be 'acctuser'
            $global:SmcaTest.Calls | Should -Be @('Get-PASAccount:bob', 'Get-PASAccountPassword:bob')
            $global:SmcaTest.Ambient.User | Should -Be 'ambient'
        }

        It 'never falls back to the ambient session' {
            Get-Secret -Name 'acct' -VaultName 'A' -AdditionalParameters $Pw -ErrorAction SilentlyContinue -ErrorVariable Err | Should -BeNullOrEmpty
            "$Err" | Should -BeLike "*Unlock-SecretVault*"
            Should -Invoke Get-PASAccount -ModuleName $ExtensionModule.Name -Times 0 -Exactly
            Should -Invoke New-PASSession -ModuleName $ExtensionModule.Name -Times 0 -Exactly
        }

        It 'never falls back to another vault''s session' {
            Unlock-SecretVault -Password $Password -VaultName 'B' -AdditionalParameters $Pw2
            Get-Secret -Name 'acct' -VaultName 'A' -AdditionalParameters $Pw -ErrorAction SilentlyContinue -ErrorVariable Err | Should -BeNullOrEmpty
            "$Err" | Should -BeLike '*Unlock-SecretVault*'
            Should -Invoke Get-PASAccount -ModuleName $ExtensionModule.Name -Times 0 -Exactly
        }

        It 'treats a changed authentication configuration as locked' {
            Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters $Pw
            $Changed = $Pw.Clone(); $Changed.AuthUserName = 'carol'
            Get-Secret -Name 'acct' -VaultName 'A' -AdditionalParameters $Changed -ErrorAction SilentlyContinue -ErrorVariable Err | Should -BeNullOrEmpty
            "$Err" | Should -BeLike '*Unlock-SecretVault*'
            Should -Invoke Get-PASAccount -ModuleName $ExtensionModule.Name -Times 0 -Exactly
        }

        It 'treats a BaseURI path that differs only in case as a different configuration' {
            $TenantA = $Pw.Clone(); $TenantA.BaseURI = 'https://pvwa.example/TenantA'
            $Lower = $Pw.Clone(); $Lower.BaseURI = 'https://pvwa.example/tenanta'
            Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters $TenantA
            Get-Secret -Name 'acct' -VaultName 'A' -AdditionalParameters $Lower -ErrorAction SilentlyContinue -ErrorVariable Err | Should -BeNullOrEmpty
            "$Err" | Should -BeLike '*Unlock-SecretVault*'
            Should -Invoke Get-PASAccount -ModuleName $ExtensionModule.Name -Times 0 -Exactly
        }

        It 'treats a different PVWAAppName case as a different configuration' {
            Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters ($Pw + @{ PVWAAppName = 'PasswordVault' })
            Get-Secret -Name 'acct' -VaultName 'A' -AdditionalParameters ($Pw + @{ PVWAAppName = 'passwordvault' }) -ErrorAction SilentlyContinue -ErrorVariable Err | Should -BeNullOrEmpty
            "$Err" | Should -BeLike '*Unlock-SecretVault*'
        }

        It 'keeps the session when only the scheme or host case differs' {
            $TenantA = $Pw.Clone(); $TenantA.BaseURI = 'https://pvwa.example/TenantA/'
            $Upper = $Pw.Clone(); $Upper.BaseURI = 'HTTPS://PVWA.Example/TenantA'
            Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters $TenantA
            Get-Secret -Name 'acct' -VaultName 'A' -AdditionalParameters $Upper | Should -Not -BeNullOrEmpty
        }

        It 'does not keep psPAS response data in the cached session' {
            Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters $Pw
            $null = Get-Secret -Name 'acct' -VaultName 'A' -AdditionalParameters $Pw
            $null = Get-Secret -Name 'acct' -VaultName 'A' -AdditionalParameters $Pw
            $global:SmcaTest.Seen | Should -Be @('', '')
        }

        It 'password mode: a 401 invalidates the session and asks for Unlock-SecretVault, without retrying' {
            Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters $Pw
            $global:SmcaTest.Fail['Get-PASAccountPassword'] = @('[401] The session token is missing or invalid')
            Get-Secret -Name 'acct' -VaultName 'A' -AdditionalParameters $Pw -ErrorAction SilentlyContinue -ErrorVariable Err | Should -BeNullOrEmpty
            "$Err" | Should -BeLike "*Unlock-SecretVault*"
            Should -Invoke Get-PASAccountPassword -ModuleName $ExtensionModule.Name -Times 1 -Exactly
            Should -Invoke New-PASSession -ModuleName $ExtensionModule.Name -Times 1 -Exactly
            $global:SmcaTest.Ambient.User | Should -Be 'ambient'

            Get-Secret -Name 'acct' -VaultName 'A' -AdditionalParameters $Pw -ErrorAction SilentlyContinue -ErrorVariable Err2 | Should -BeNullOrEmpty
            "$Err2" | Should -BeLike '*Unlock-SecretVault*'
            Should -Invoke Get-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly
        }

        It 'a 403 is reported as is and keeps the session' {
            Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters $Pw
            $global:SmcaTest.Fail['Get-PASAccountPassword'] = @('[403] Not authorized')
            Get-Secret -Name 'acct' -VaultName 'A' -AdditionalParameters $Pw -ErrorAction SilentlyContinue -ErrorVariable Err | Should -BeNullOrEmpty
            "$Err" | Should -BeLike '*403*'
            "$Err" | Should -Not -BeLike '*Unlock-SecretVault*'
            Get-Secret -Name 'acct' -VaultName 'A' -AdditionalParameters $Pw | Should -Not -BeNullOrEmpty
        }

        It 'Windows: logs in automatically when there is no session' {
            $Cred = Get-Secret -Name 'acct' -VaultName 'W' -AdditionalParameters $Win
            $Cred | Should -Not -BeNullOrEmpty
            Should -Invoke New-PASSession -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter { $UseDefaultCredentials -eq $true }
            $global:SmcaTest.Calls | Should -Be @('Get-PASAccount:WINUSER', 'Get-PASAccountPassword:WINUSER')
            $null = Get-Secret -Name 'acct' -VaultName 'W' -AdditionalParameters $Win
            Should -Invoke New-PASSession -ModuleName $ExtensionModule.Name -Times 1 -Exactly
            $global:SmcaTest.Ambient.User | Should -Be 'ambient'
        }

        It 'Windows: re-authenticates once after a 401 and retries' {
            Unlock-SecretVault -Password $Password -VaultName 'W' -AdditionalParameters $Win
            $global:SmcaTest.Fail['Get-PASAccount'] = @('[401] Session expired')
            Get-Secret -Name 'acct' -VaultName 'W' -AdditionalParameters $Win | Should -Not -BeNullOrEmpty
            Should -Invoke New-PASSession -ModuleName $ExtensionModule.Name -Times 2 -Exactly
            Should -Invoke Get-PASAccount -ModuleName $ExtensionModule.Name -Times 2 -Exactly
        }

        It 'Windows: re-authenticates only once' {
            Unlock-SecretVault -Password $Password -VaultName 'W' -AdditionalParameters $Win
            $global:SmcaTest.Fail['Get-PASAccount'] = @('[401] Session expired', '[401] Session expired', '[401] Session expired')
            Get-Secret -Name 'acct' -VaultName 'W' -AdditionalParameters $Win -ErrorAction SilentlyContinue -ErrorVariable Err | Should -BeNullOrEmpty
            "$Err" | Should -Not -BeNullOrEmpty
            Should -Invoke New-PASSession -ModuleName $ExtensionModule.Name -Times 2 -Exactly
            Should -Invoke Get-PASAccount -ModuleName $ExtensionModule.Name -Times 2 -Exactly
        }

        It 'passes the known account user name so psPAS makes no follow-up request after the password retrieval' {
            Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters $Pw
            $null = Get-Secret -Name 'acct' -VaultName 'A' -AdditionalParameters $Pw
            Should -Invoke Get-PASAccountPassword -ModuleName $ExtensionModule.Name -Times 1 -Exactly -ParameterFilter { $UserName -eq 'acctuser' }
        }

        It 'Windows: a 401 after a successful password POST does not cause a second retrieval' {
            # Emulates psPAS: the password POST succeeds, then without -UserName it requests the account again
            Mock Get-PASAccountPassword -ModuleName $ExtensionModule.Name -MockWith {
                $global:SmcaTest.Calls.Add("POST:$($global:SmcaTest.Ambient.User)")
                if (-not $PesterBoundParameters.ContainsKey('UserName')) { throw '[401] Session expired' }
                [PSCustomObject]@{} | Add-Member -MemberType ScriptMethod -Name ToSecureString -Value { ConvertTo-SecureString 'pw' -AsPlainText -Force } -PassThru
            }
            $null = Get-Secret -Name 'acct' -VaultName 'W' -AdditionalParameters $Win -ErrorAction SilentlyContinue
            @($global:SmcaTest.Calls | Where-Object { $_ -like 'POST:*' }).Count | Should -Be 1
        }

        It 'Windows: a 401 from the password retrieval invalidates the session and is not retried' {
            $global:SmcaTest.Fail['Get-PASAccountPassword'] = @('[401] Session expired')
            Get-Secret -Name 'acct' -VaultName 'W' -AdditionalParameters $Win -ErrorAction SilentlyContinue -ErrorVariable Err | Should -BeNullOrEmpty
            "$Err" | Should -BeLike '*again*'
            Should -Invoke Get-PASAccountPassword -ModuleName $ExtensionModule.Name -Times 1 -Exactly
            Should -Invoke New-PASSession -ModuleName $ExtensionModule.Name -Times 1 -Exactly
            # The rejected session was dropped: the next call logs in again
            $null = Get-Secret -Name 'acct' -VaultName 'W' -AdditionalParameters $Win
            Should -Invoke New-PASSession -ModuleName $ExtensionModule.Name -Times 2 -Exactly
        }

        It 'Windows: a 401 from <Command> is not retried' -ForEach @(
            @{ Command = 'Add-PASAccount'; Op = 'Set' }
            @{ Command = 'Remove-PASAccount'; Op = 'Remove' }
        ) {
            Mock Remove-PASAccount -ModuleName $ExtensionModule.Name -MockWith {
                $global:SmcaTest.Calls.Add("Remove-PASAccount:$($global:SmcaTest.Ambient.User)")
                Invoke-QueuedFailure 'Remove-PASAccount'
            }
            $global:SmcaTest.Fail[$Command] = @('[401] Session expired')
            if ($Op -eq 'Set') {
                Mock Get-PASAccount -ModuleName $ExtensionModule.Name -MockWith { $global:SmcaTest.Calls.Add("Get-PASAccount:$($global:SmcaTest.Ambient.User)") }
                Set-Secret -Name 'n' -Secret $Password -VaultName 'W' -AdditionalParameters ($Win + @{ SafeName = 'S'; PlatformId = 'P' }) -ErrorAction SilentlyContinue -ErrorVariable Err
            } else {
                Remove-Secret -Name 'acct' -VaultName 'W' -AdditionalParameters $Win -ErrorAction SilentlyContinue -ErrorVariable Err
            }
            "$Err" | Should -BeLike '*again*'
            Should -Invoke $Command -ModuleName $ExtensionModule.Name -Times 1 -Exactly
            Should -Invoke New-PASSession -ModuleName $ExtensionModule.Name -Times 1 -Exactly
        }

        It 'Windows: does not retry a mutation after a non-401 failure' {
            Mock Get-PASAccount -ModuleName $ExtensionModule.Name -MockWith { $global:SmcaTest.Calls.Add("Get-PASAccount:$($global:SmcaTest.Ambient.User)") }
            $global:SmcaTest.Fail['Add-PASAccount'] = @('The operation has timed out')
            Set-Secret -Name 'n' -Secret $Password -VaultName 'W' -AdditionalParameters ($Win + @{ SafeName = 'S'; PlatformId = 'P' }) -ErrorAction SilentlyContinue -ErrorVariable Err
            "$Err" | Should -BeLike '*timed out*'
            Should -Invoke Add-PASAccount -ModuleName $ExtensionModule.Name -Times 1 -Exactly
            Should -Invoke New-PASSession -ModuleName $ExtensionModule.Name -Times 1 -Exactly
        }

        It 'Get-SecretInfo, Set-Secret and Remove-Secret run under the vault''s session' {
            Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters $Pw
            @(Get-SecretInfo -Filter 'acct' -VaultName 'A' -AdditionalParameters $Pw).Count | Should -Be 1
            Remove-Secret -Name 'acct' -VaultName 'A' -AdditionalParameters $Pw
            Mock Get-PASAccount -ModuleName $ExtensionModule.Name -MockWith { $global:SmcaTest.Calls.Add("Get-PASAccount:$($global:SmcaTest.Ambient.User)") }
            Set-Secret -Name 'n' -Secret $Password -VaultName 'A' -AdditionalParameters ($Pw + @{ SafeName = 'S'; PlatformId = 'P' })
            $global:SmcaTest.Calls | Should -Be @('Get-PASAccount:alice', 'Get-PASAccount:alice', 'Remove-PASAccount:alice', 'Get-PASAccount:alice', 'Add-PASAccount:alice')
            $global:SmcaTest.Ambient.User | Should -Be 'ambient'
        }
    }

    Context 'certificate validation' {
        It 'alternating vault A (bypass requested) and vault B never logs in or runs B without validation' {
            $SkipA = $Pw + @{ SkipCertificateCheck = $true }
            $SkipW = $Win + @{ SkipCertificateCheck = $true }
            for ($i = 0; $i -lt 2; $i++) {
                { Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters $SkipA } | Should -Throw -ExpectedMessage '*SkipCertificateCheck*'
                Get-Secret -Name 'acct' -VaultName 'A' -AdditionalParameters $SkipA -ErrorAction SilentlyContinue -ErrorVariable ErrA | Should -BeNullOrEmpty
                "$ErrA" | Should -BeLike '*SkipCertificateCheck*'
                Get-Secret -Name 'acct' -VaultName 'W' -AdditionalParameters $SkipW -ErrorAction SilentlyContinue -ErrorVariable ErrW | Should -BeNullOrEmpty
                "$ErrW" | Should -BeLike '*SkipCertificateCheck*'
                @(Test-SecretVault -VaultName 'A' -AdditionalParameters $SkipA -ErrorAction SilentlyContinue) | Should -Be @($false)
                Unlock-SecretVault -Password $Password -VaultName 'B' -AdditionalParameters $Pw2
                Get-Secret -Name 'acct' -VaultName 'B' -AdditionalParameters $Pw2 | Should -Not -BeNullOrEmpty
            }
            Should -Invoke New-PASSession -ModuleName $ExtensionModule.Name -Times 0 -Exactly -ParameterFilter { $PesterBoundParameters.ContainsKey('SkipCertificateCheck') }
            Should -Invoke New-PASSession -ModuleName $ExtensionModule.Name -Times 2 -Exactly
            $global:SmcaTest.Calls | Should -Be @('Get-PASAccount:bob', 'Get-PASAccountPassword:bob', 'Get-PASAccount:bob', 'Get-PASAccountPassword:bob')
        }
    }

    Context 'Test-SecretVault with BaseURI' {
        It 'password mode without a session returns one $false and the unlock instruction, without prompting or logging in' {
            $Out = @(Test-SecretVault -VaultName 'A' -AdditionalParameters $Pw -ErrorAction SilentlyContinue -ErrorVariable Err)
            $Out.Count | Should -Be 1
            $Out[0] | Should -BeFalse
            "$Err" | Should -BeLike '*Unlock-SecretVault*'
            Should -Invoke New-PASSession -ModuleName $ExtensionModule.Name -Times 0 -Exactly
            Should -Invoke Get-PASLoggedOnUser -ModuleName $ExtensionModule.Name -Times 0 -Exactly
        }

        It 'returns one $true after an authenticated read-only call under the vault''s session' {
            Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters $Pw
            $Out = @(Test-SecretVault -VaultName 'A' -AdditionalParameters $Pw)
            $Out.Count | Should -Be 1
            $Out[0] | Should -BeTrue
            $global:SmcaTest.Calls | Should -Be @('Get-PASLoggedOnUser:alice')
        }

        It 'returns one $false when the read-only call fails' {
            Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters $Pw
            $global:SmcaTest.Fail['Get-PASLoggedOnUser'] = @('Unable to connect to the remote server')
            $Out = @(Test-SecretVault -VaultName 'A' -AdditionalParameters $Pw -ErrorAction SilentlyContinue -ErrorVariable Err)
            $Out.Count | Should -Be 1
            $Out[0] | Should -BeFalse
            "$Err" | Should -BeLike '*Unable to connect*'
        }

        It 'returns one $false with the unlock instruction on a 401' {
            Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters $Pw
            $global:SmcaTest.Fail['Get-PASLoggedOnUser'] = @('[401] Session expired')
            $Out = @(Test-SecretVault -VaultName 'A' -AdditionalParameters $Pw -ErrorAction SilentlyContinue -ErrorVariable Err)
            $Out.Count | Should -Be 1
            $Out[0] | Should -BeFalse
            "$Err" | Should -BeLike '*Unlock-SecretVault*'
        }

        It 'Windows mode logs in and returns one $true' {
            $Out = @(Test-SecretVault -VaultName 'W' -AdditionalParameters $Win)
            $Out.Count | Should -Be 1
            $Out[0] | Should -BeTrue
            Should -Invoke New-PASSession -ModuleName $ExtensionModule.Name -Times 1 -Exactly
        }

        It 'returns one $false on invalid configuration' {
            $Out = @(Test-SecretVault -VaultName 'A' -AdditionalParameters @{ConnectionType = 'REST'; BaseURI = 'https://pvwa.example'; AuthType = 'Bogus' } -ErrorAction SilentlyContinue -ErrorVariable Err)
            $Out.Count | Should -Be 1
            $Out[0] | Should -BeFalse
            "$Err" | Should -BeLike '*AuthType*'
        }
    }

    Context 'Unregister-SecretVault' {
        It 'removes only that vault''s cached session and writes no output' {
            Unlock-SecretVault -Password $Password -VaultName 'A' -AdditionalParameters $Pw
            Unlock-SecretVault -Password $Password -VaultName 'B' -AdditionalParameters $Pw2
            @(Unregister-SecretVault -VaultName 'A' -AdditionalParameters $Pw).Count | Should -Be 0
            Get-Secret -Name 'acct' -VaultName 'A' -AdditionalParameters $Pw -ErrorAction SilentlyContinue -ErrorVariable Err | Should -BeNullOrEmpty
            "$Err" | Should -BeLike '*Unlock-SecretVault*'
            Get-Secret -Name 'acct' -VaultName 'B' -AdditionalParameters $Pw2 | Should -Not -BeNullOrEmpty
        }
    }
}
