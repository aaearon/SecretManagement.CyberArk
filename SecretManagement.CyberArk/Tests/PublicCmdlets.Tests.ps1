# Drives the real public SecretManagement cmdlets in a child PowerShell whose HOME/USERPROFILE/XDG_* point at a temporary
# directory, so the user's own SecretManagement registry is never touched (a child process is needed because SecretManagement
# fixes its registry path when first loaded). The fixture checks that isolation before registering anything. SecretManagement
# loads extensions in its own runspace, so Pester Mock cannot reach psPAS calls inside it; the CyberArk extension is checked
# through its observable errors, and pipeline binding through a fixture vault that records what it receives.
BeforeAll {
    # Runs the fixture with every profile location pointed at $TempHome; $PublicHome is where the fixture expects them.
    # Works on Windows PowerShell 5.1 (.NET Framework has no ProcessStartInfo.ArgumentList) and PowerShell 7.
    function Invoke-PublicFixture ([string] $TempHome, [string] $PublicHome) {
        foreach ($Dir in 'AppData\Local', 'AppData\Roaming') { New-Item -ItemType Directory -Path (Join-Path $TempHome $Dir) -Force | Out-Null }
        $Info = New-Object Diagnostics.ProcessStartInfo (Get-Process -Id $PID).Path
        $Info.UseShellExecute = $false
        $Arguments = '-NoProfile', '-File', "$PSScriptRoot/Fixtures/Invoke-PublicCmdlets.ps1", '-TestsRoot', $PSScriptRoot
        if ($null -ne $Info.ArgumentList) {
            foreach ($Arg in $Arguments) { $Info.ArgumentList.Add($Arg) }
        } else {
            $Info.Arguments = ($Arguments | ForEach-Object { '"' + $_ + '"' }) -join ' '
        }
        $Paths = @{
            HOME = $TempHome; USERPROFILE = $TempHome; XDG_DATA_HOME = $TempHome; XDG_CONFIG_HOME = $TempHome; XDG_CACHE_HOME = $TempHome
            LOCALAPPDATA = Join-Path $TempHome 'AppData\Local'; APPDATA = Join-Path $TempHome 'AppData\Roaming'
            PUBLICTEST_HOME = $PublicHome; ECHOVAULT_LOG = Join-Path $TempHome 'echo.jsonl'
        }
        foreach ($Name in $Paths.Keys) { $Info.EnvironmentVariables[$Name] = $Paths[$Name] }
        $Info.RedirectStandardOutput = $true
        $Info.RedirectStandardError = $true
        $Process = [Diagnostics.Process]::Start($Info)
        $StderrTask = $Process.StandardError.ReadToEndAsync()
        $Stdout = $Process.StandardOutput.ReadToEnd()
        $Process.WaitForExit()
        $Stderr = $StderrTask.Result
        if ($Process.ExitCode -ne 0) { throw "Fixture exited with $($Process.ExitCode). stdout: $Stdout stderr: $Stderr" }
        $Last = @($Stdout.Trim() -split "`r?`n")[-1]
        try { $Result = $Last | ConvertFrom-Json -ErrorAction Stop } catch { $Result = $null }
        if ($null -eq $Result -or $null -eq $Result.PSObject.Properties['Isolated']) { throw "Fixture output is not the expected JSON. stdout: $Stdout stderr: $Stderr" }
        [PSCustomObject]@{ Result = $Result; Stderr = $Stderr }
    }

    function New-TempHome { Join-Path ([IO.Path]::GetTempPath()) ('smca-' + [guid]::NewGuid().ToString('N')) }

    # Skips (locally) or fails (in CI) a test when the fixture could not confirm isolation.
    function Assert-Isolated {
        if ($Result.Isolated) { return }
        if ($env:CI) { throw "Fixture was not isolated: $($Result.Reason)" }
        Set-ItResult -Skipped -Because "fixture was not isolated: $($Result.Reason)"
    }

    $TempHome = New-TempHome
    try {
        $Run = Invoke-PublicFixture -TempHome $TempHome -PublicHome $TempHome
    } finally {
        Remove-Item -LiteralPath $TempHome -Recurse -Force -ErrorAction SilentlyContinue
    }
    $Result = $Run.Result
    $Stderr = $Run.Stderr
}

Describe 'Public SecretManagement cmdlets' {
    It 'ran with its registry under the temporary home' {
        Assert-Isolated
        $Result.RegistryUnderTemp | Should -BeTrue -Because $Stderr
    }

    It 'passes -Metadata and vault parameters from public Set-Secret to the CyberArk extension' {
        Assert-Isolated
        # SafeName only in Metadata, PlatformId only in the vault parameters: both resolved, so it reaches the session check
        $Result.SetWithMetadata | Should -BeLike '*Failed to get PASSession*'
        $Result.SetWithMetadata | Should -Not -BeLike '*missing*'
    }

    It 'reports what is missing when Metadata lacks SafeName and the vault has no default' {
        Assert-Isolated
        $Result.SetWithoutSafe | Should -BeLike '*missing: SafeName*'
    }

    It 'passes a nested platformAccountProperties hashtable in -Metadata from public Set-Secret to the extension' {
        Assert-Isolated
        $Result.SetNestedMetadataError | Should -BeNullOrEmpty
        $Record = $Result.Echo | Where-Object { $_.Function -eq 'Set-Secret' -and $_.Name -eq 'nested' } | Select-Object -Last 1
        $Record | Should -Not -BeNullOrEmpty
        $Record.Metadata.platformAccountProperties.Type | Should -Be 'Hashtable'
        $Record.Metadata.platformAccountProperties.Value.URL | Should -Be 'GitHub'
        $Record.Metadata.platformAccountProperties.Value.Port | Should -Be 22
        $Record.Metadata.platformAccountProperties.Value.Enabled | Should -BeTrue
    }

    It 'binds a piped object to -Name only; the extension PASAccount parameter is not reachable through public Get-Secret' {
        Assert-Isolated
        $Result.PublicGetSecretHasPASAccount | Should -BeFalse
        $Record = $Result.Echo | Where-Object Function -eq 'Get-Secret' | Select-Object -Last 1
        $Record.Bound | Should -Contain 'Name'
        $Record.Bound | Should -Not -Contain 'PASAccount'
        $Record.Name | Should -BeLike '*acct*'
    }
}

Describe 'Public Unlock-SecretVault (REST, stand-in psPAS)' {
    It 'reports the vault as locked before unlocking' {
        Assert-Isolated
        $Result.GetBeforeUnlock | Should -BeLike '*Unlock-SecretVault*' -Because $Stderr
    }

    It 'reaches the extension and keeps the session for a following public Get-Secret' {
        Assert-Isolated
        $Result.UnlockOutput | Should -Be 0
        $Result.GetAfterUnlockError | Should -BeNullOrEmpty
        $Result.GetAfterUnlock | Should -Be 'alice@https://pvwa.example'
        $Result.TestAfterUnlock | Should -BeTrue
    }

    It 'propagates a failed unlock and locks the vault again' {
        Assert-Isolated
        $Result.FailedUnlock | Should -BeLike '*Authentication failure*'
        $Result.GetAfterFailedUnlock | Should -BeLike '*Unlock-SecretVault*'
    }

    It 'public Get-SecretInfo lists a vault whose account names repeat across safes, leaving out the repeated name' {
        Assert-Isolated
        $Result.ListError | Should -BeNullOrEmpty -Because $Stderr
        @($Result.ListNames) | Should -Be @('listed')
    }

    It 'logs in a Privilege Cloud service user and keeps the session for a following public Get-Secret' {
        Assert-Isolated
        $Result.CloudUnlockOutput | Should -Be 0 -Because $Stderr
        $Result.CloudGetAfterUnlockError | Should -BeNullOrEmpty
        $Result.CloudGetAfterUnlock | Should -Be 'svc@cyberark.cloud.1@https://tenant1.privilegecloud.cyberark.cloud/PasswordVault'
    }

    It 'Test-SecretVault on a service user vault names the psPAS version it needs when psPAS is older than 8.0.0' {
        Assert-Isolated
        $Result.CloudTest | Should -BeFalse
        $Result.CloudTestError | Should -BeLike '*psPAS 8.0.0*'
    }
}

Describe 'Public cmdlets fixture isolation check' {
    It 'refuses to register vaults when the profile locations are not under PUBLICTEST_HOME' {
        $OtherHome = New-TempHome
        try {
            $Run = Invoke-PublicFixture -TempHome $OtherHome -PublicHome (Join-Path $OtherHome 'elsewhere')
            $Run.Result.Isolated | Should -BeFalse
            $Run.Result.Reason | Should -Not -BeNullOrEmpty
            @(Get-ChildItem -LiteralPath $OtherHome -Recurse -File -Filter 'vaultinfo*' -Force -ErrorAction SilentlyContinue).Count | Should -Be 0
            Join-Path $OtherHome 'echo.jsonl' | Should -Not -Exist
        } finally {
            Remove-Item -LiteralPath $OtherHome -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
