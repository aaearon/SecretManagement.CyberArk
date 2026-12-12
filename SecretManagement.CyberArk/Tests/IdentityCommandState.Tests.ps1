# Uses the real psPAS and IdentityCommand modules (only HTTP and IdentityCommand's response parser are mocked) to check
# that no login credential stays retrievable from either module's state after a service user unlock, a failed unlock,
# or unregistering. Skipped only when IdentityCommand is not installed.
BeforeDiscovery {
    $NoIdentityCommand = $null -eq (Get-Module -ListAvailable -Name IdentityCommand)
}

BeforeAll {
    Get-Module 'SecretManagement.CyberArk' | Remove-Module -Force
    Get-Module 'Microsoft.Powershell.SecretManagement' | Remove-Module -Force
    Import-Module Microsoft.PowerShell.SecretManagement
    $ExtensionModule = Import-Module "$PSScriptRoot/../SecretManagement.CyberArk.Extension/*.psd1" -Force -PassThru

    $Svc = @{ConnectionType = 'REST'; AuthType = 'ServiceUser'; IdentityTenantURL = 'https://abc1234.id.cyberark.cloud'
        PrivilegeCloudURL = 'https://tenant1.privilegecloud.cyberark.cloud'; AuthUserName = 'svc@cyberark.cloud.1' }
    $PlainPassword = 'Unique-Svc-Pw-77'
    $Password = ConvertTo-SecureString $PlainPassword -AsPlainText -Force

    # Every value reachable from $Value (depth-limited) that is a PSCredential or contains the password
    function Find-Secret ($Value, [int] $Depth = 0) {
        if ($null -eq $Value -or $Depth -gt 6) { return }
        if ($Value -is [pscredential]) { 'PSCredential'; return }
        if ($Value -is [string]) { if ($Value.Contains($PlainPassword)) { 'password string' }; return }
        if ($Value -is [ValueType]) { return }
        if ($Value -is [System.Collections.IDictionary]) {
            foreach ($K in @($Value.Keys)) { Find-Secret $Value[$K] ($Depth + 1) }
            return
        }
        if ($Value -is [System.Collections.IEnumerable]) {
            foreach ($Item in @($Value | Select-Object -First 50)) { Find-Secret $Item ($Depth + 1) }
            return
        }
        foreach ($Name in 'BoundParameters', 'LastCommand', 'TargetObject', 'Exception', 'InvocationInfo', 'Body') {
            $P = $Value.PSObject.Properties[$Name]
            if ($null -ne $P) { try { Find-Secret $P.Value ($Depth + 1) } catch { $null = $_ } }
        }
    }
    function Get-RetainedSecret {
        $Found = @()
        foreach ($Module in @(Get-Module -Name IdentityCommand -All)) {
            $Found += @(& $Module { Find-Secret $script:ISPSSSession } | ForEach-Object { "IdentityCommand: $_" })
        }
        foreach ($Module in @(Get-Module -Name psPAS -All)) {
            $Found += @(& $Module { $script:psPASSession } | ForEach-Object { Find-Secret $_ } | ForEach-Object { "psPAS: $_" })
        }
        $Found += @(& $ExtensionModule { $script:VaultSessions } | ForEach-Object { Find-Secret $_ } | ForEach-Object { "extension: $_" })
        $Found
    }
    # Puts a credential, a token WebSession and a last command into every IdentityCommand instance's session
    function Set-IdentityCommandSecretState {
        $Cred = [pscredential]::new('svc@cyberark.cloud.1', $Password)
        foreach ($Module in @(Get-Module -Name IdentityCommand -All)) {
            & $Module {
                param($Cred)
                $Web = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                $Web.Headers['Authorization'] = 'Bearer seeded-token'
                $script:ISPSSSession.WebSession = $Web
                $script:ISPSSSession.User = $Cred.UserName
                $script:ISPSSSession.LastCommand = [PSCustomObject]@{ BoundParameters = @{ Credential = $Cred } }
            } $Cred
        }
    }
    function Assert-IdentityCommandStateCleared {
        foreach ($Module in @(Get-Module -Name IdentityCommand -All)) {
            (& $Module { $script:ISPSSSession.WebSession }) | Should -BeNullOrEmpty
            (& $Module { $script:ISPSSSession.LastCommand }) | Should -BeNullOrEmpty
            (& $Module { $script:ISPSSSession.User }) | Should -BeNullOrEmpty
        }
    }
}

AfterAll {
    Remove-Module $ExtensionModule -Force
}

Describe 'IdentityCommand and psPAS state after a service user login' -Skip:$NoIdentityCommand {
    BeforeAll {
        Import-Module psPAS
        Import-Module IdentityCommand
        # Find-Secret must be callable inside the module scopes
        foreach ($Module in @(Get-Module -Name IdentityCommand -All) + @(Get-Module -Name psPAS -All)) {
            & $Module { param($Definition) Set-Item -Path function:script:Find-Secret -Value $Definition } ${function:Find-Secret}
            & $Module { param($Plain) $script:PlainPassword = $Plain } $PlainPassword
        }
    }

    BeforeEach {
        Unregister-SecretVault -VaultName 'S' -AdditionalParameters @{}
        # IdentityCommand: Invoke-WebRequest with -SessionVariable; the session variable is read back from its scope chain
        & (Get-Module IdentityCommand) { $script:IDSession = [Microsoft.PowerShell.Commands.WebRequestSession]::new() }
        Mock Invoke-WebRequest -ModuleName IdentityCommand -MockWith {
            if ($global:SmcaIdcFail) { throw 'invalid_client' }
            [PSCustomObject]@{ StatusCode = 200 }
        }
        Mock Get-IDResponse -ModuleName IdentityCommand -RemoveParameterType APIResponse -MockWith {
            [PSCustomObject]@{ token_type = 'Bearer'; access_token = 'token-value'; expires_in = 3600 }
        }
        # psPAS calls after the token (version check, current user) fail like an unreachable server; psPAS ignores that
        Mock Invoke-WebRequest -ModuleName psPAS -MockWith { throw 'unreachable in test' }
        $global:SmcaIdcFail = $false
    }

    AfterAll {
        Remove-Variable -Name SmcaIdcFail -Scope Global -ErrorAction SilentlyContinue
    }

    It 'logs in through the real modules and leaves no credential in their state' {
        Unlock-SecretVault -Password $Password -VaultName 'S' -AdditionalParameters $Svc
        Should -Invoke Get-IDResponse -ModuleName IdentityCommand -Times 1 -Exactly
        (& $ExtensionModule { $script:VaultSessions['S'].Session.BaseURI }) | Should -Be 'https://tenant1.privilegecloud.cyberark.cloud/PasswordVault'
        Get-RetainedSecret | Should -BeNullOrEmpty
    }

    It 'leaves no credential after a failed login' {
        $global:SmcaIdcFail = $true
        { Unlock-SecretVault -Password $Password -VaultName 'S' -AdditionalParameters $Svc } | Should -Throw
        Get-RetainedSecret | Should -BeNullOrEmpty
    }

    It 'leaves no credential or token after Unregister-SecretVault' {
        Unlock-SecretVault -Password $Password -VaultName 'S' -AdditionalParameters $Svc
        # The login already cleared IdentityCommand; seed state so this checks Unregister's own cleanup
        Set-IdentityCommandSecretState
        Get-RetainedSecret | Should -Not -BeNullOrEmpty
        Unregister-SecretVault -VaultName 'S' -AdditionalParameters $Svc
        Get-RetainedSecret | Should -BeNullOrEmpty
        Assert-IdentityCommandStateCleared
    }

    It 'clears IdentityCommand state when a 401 discards the session' {
        Unlock-SecretVault -Password $Password -VaultName 'S' -AdditionalParameters $Svc
        Mock Get-PASAccount -ModuleName $ExtensionModule.Name -MockWith { throw '[401] Session expired' }
        Set-IdentityCommandSecretState
        Get-Secret -Name 'acct' -VaultName 'S' -AdditionalParameters $Svc -ErrorAction SilentlyContinue -ErrorVariable Err | Should -BeNullOrEmpty
        "$Err" | Should -BeLike '*Unlock-SecretVault*'
        Get-RetainedSecret | Should -BeNullOrEmpty
        Assert-IdentityCommandStateCleared
    }
}
