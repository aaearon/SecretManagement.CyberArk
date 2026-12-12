# Test fixture: a minimal stand-in for psPAS, used by the public-cmdlet harness where Pester mocks cannot reach the
# SecretManagement extension runspace. Logins with the password 'bad' fail; every account password names the session
# user, so tests can see which session a call ran under.
function New-Session ([string] $BaseURI, [string] $User) {
    [PSCustomObject]@{ PSTypeName = 'psPAS.CyberArk.Vault.Session'; BaseURI = $BaseURI; User = $User }
}
$script:psPASSession = New-Session -BaseURI $null -User $null

function New-PASSession {
    [CmdletBinding()]
    param ([pscredential] $Credential, [string] $BaseURI, [string] $type, [switch] $UseDefaultCredentials, [string] $PVWAAppName, [switch] $SkipCertificateCheck,
        [string] $TenantSubdomain, [string] $IdentityTenantURL, [string] $PrivilegeCloudURL, [switch] $ServiceUser)
    if ($Credential -and $Credential.GetNetworkCredential().Password -eq 'bad') { throw '[401] Authentication failure for User' }
    $User = if ($Credential) { $Credential.UserName } else { 'WINUSER' }
    # Like psPAS, a Privilege Cloud login (it needs IdentityCommand) sets BaseURI to <Privilege Cloud URL>/PasswordVault
    if ($ServiceUser) {
        Import-Module IdentityCommand -ErrorAction Stop
        $BaseURI = if ($TenantSubdomain) { "https://$TenantSubdomain.privilegecloud.cyberark.cloud/PasswordVault" } else { "$PrivilegeCloudURL/PasswordVault" }
    }
    $script:psPASSession = New-Session -BaseURI $BaseURI -User $User
}
function Get-PASSession { [CmdletBinding()] param () $script:psPASSession.PSObject.Copy() }
function Use-PASSession { [CmdletBinding()] param ([Parameter(Mandatory)] [psTypeName('psPAS.CyberArk.Vault.Session')] $Session) $script:psPASSession = $Session }
function Assert-Session { if (-not $script:psPASSession.BaseURI) { throw 'Invalid URI: The hostname could not be parsed. Run New-PASSession' } }
function Get-PASLoggedOnUser { [CmdletBinding()] param () Assert-Session; [PSCustomObject]@{ UserName = $script:psPASSession.User } }
function Get-PASAccount {
    [CmdletBinding()]
    param ([string] $search, [string] $safeName, [string] $id)
    Assert-Session
    if (-not $search) {
        # A listing: like a real tenant, account names repeat across safes
        return @(
            [PSCustomObject]@{ id = '1'; name = 'PluginManagerUser'; userName = 'u1'; safeName = 'SafeA' }
            [PSCustomObject]@{ id = '2'; name = 'PluginManagerUser'; userName = 'u2'; safeName = 'SafeB' }
            [PSCustomObject]@{ id = '3'; name = 'listed'; userName = 'u3'; safeName = 'SafeA' }
        ) | Where-Object { -not $safeName -or $_.safeName -eq $safeName }
    }
    [PSCustomObject]@{ id = '1'; name = $search; userName = 'acctuser'; safeName = $safeName }
}
function Get-PASAccountPassword {
    [CmdletBinding()]
    param ([string] $AccountID, [string] $UserName)
    Assert-Session
    $Value = "$($script:psPASSession.User)@$($script:psPASSession.BaseURI)"
    [PSCustomObject]@{ Value = $Value } | Add-Member -MemberType ScriptMethod -Name ToSecureString -Value { ConvertTo-SecureString $this.Value -AsPlainText -Force } -PassThru
}
