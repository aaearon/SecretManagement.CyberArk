# Manual smoke test: Privilege Cloud service user

Run this yourself against your own tenant. Replace every `<...>` placeholder; do not commit the filled-in values.

Prerequisites: the extension from this branch, psPAS 8.0.0 or later (7.0.242 works except `Test-SecretVault`),
IdentityCommand (`Install-Module IdentityCommand`), an Identity service user with access to a test safe, and a throwaway
safe and platform for the optional write test.

```powershell
Import-Module Microsoft.PowerShell.SecretManagement
$Vault = 'CyberArkCloudSmoke'

# 1. Register (either TenantSubdomain, or IdentityTenantURL + PrivilegeCloudURL, not both)
Register-SecretVault -Name $Vault -ModuleName ./SecretManagement.CyberArk -VaultParameters @{
    ConnectionType  = 'REST'
    AuthType        = 'ServiceUser'
    TenantSubdomain = '<subdomain>'
    # IdentityTenantURL = 'https://<identity-tenant-id>.id.cyberark.cloud'
    # PrivilegeCloudURL = 'https://<subdomain>.privilegecloud.cyberark.cloud'
    AuthUserName    = '<service user>'
    safeName        = '<test safe>'
}

# 2. Locked before unlock: expect "Vault '...' is locked. Run Unlock-SecretVault ..."
Get-Secret -Vault $Vault -Name '<account name>'

# 3. Unlock with the service user's password (not echoed, not stored)
Unlock-SecretVault -Name $Vault -Password (Read-Host 'Service user password' -AsSecureString) -ErrorAction Stop

# 4. Read
Test-SecretVault -Name $Vault                     # expect True (psPAS 8.0.0 or later)
Get-SecretInfo -Vault $Vault -Name '*'            # lists accounts in <test safe>
$Cred = Get-Secret -Vault $Vault -Name '<account name>'
$Cred.UserName                                    # do not print the password

# 5. Optional write test, throwaway safe only
$Name = 'smca-smoke-' + (Get-Random)
Set-Secret -Vault $Vault -Name $Name -Secret (Read-Host 'Throwaway secret' -AsSecureString) -Metadata @{
    SafeName = '<test safe>'; PlatformId = '<platform id>'; userName = $Name; address = 'smoke.invalid'
}
Get-SecretInfo -Vault $Vault -Name $Name
Remove-Secret -Vault $Vault -Name $Name

# 6. Wrong password keeps the vault locked: expect an error, then the locked message again
Unlock-SecretVault -Name $Vault -Password (ConvertTo-SecureString 'wrong' -AsPlainText -Force) -ErrorAction SilentlyContinue -ErrorVariable E
"$E"
Get-Secret -Vault $Vault -Name '<account name>'

# 7. Cleanup
Unregister-SecretVault -Name $Vault
```

Optional expiry check: leave the session idle past the tenant's session timeout, then run `Get-Secret` again. Expect an
error asking to run `Unlock-SecretVault` again (HTTP 401). Report any other status code or message, since expiry
behaviour on Privilege Cloud is unverified.
