# SecretManagement.CyberArk

A [SecretManagement](https://github.com/powershell/secretmanagement) extension for [CyberArk](https://www.cyberark.com/). It supports connecting to the Vault by either the REST API, Credential Provider, or Central Credential Provider.

The [psPAS](https://github.com/pspete/psPAS) module (REST) or [CredentialRetriever](https://github.com/pspete/CredentialRetriever) module (Credential Provider and Central Credential Provider) is used to communicate with the Vault.

## Prerequisites

All three modules are declared as `RequiredModules` and are installed with the extension from PowerShell Gallery:

- [psPAS](https://github.com/pspete/psPAS) >= 7.0.242
- [CredentialRetriever](https://github.com/pspete/CredentialRetriever) >= 4.0.0
- [Microsoft.PowerShell.SecretManagement](https://github.com/powershell/secretmanagement) >= 1.1.2

## Installation

From PowerShell Gallery

```powershell
Install-Module SecretManagement.CyberArk
```

## Registration

Once installed, it must be registered as an extension for `SecretManagement`. Depending on how you want to connect to the Vault, you will need to provide the appropriate parameters.

All options are read from the `VaultParameters` given at registration. `Get-Secret`, `Set-Secret`, `Remove-Secret`, `Get-SecretInfo` and `Test-SecretVault` have no per-call extension parameters (there is no `-AdditionalParameters`); to change an option, re-register the vault. `VaultParameters` are stored as plaintext JSON in your SecretManagement registry, so use only simple values (strings, numbers, booleans): never put passwords, `PSCredential`, `SecureString` or certificate objects in them.

### Credential Provider

Specify `CredentialProvider` as the `ConnectionType`, the `AppID` to authenticate as, and optionally a `ClientPath` to the Credential Provider executable (otherwise it will use the existing `ClientPath` previously set via `Set-AIMConfiguration`.)

The vault calls `Set-AIMConfiguration` only when the requested `ClientPath` differs from CredentialRetriever's current configuration. `Set-AIMConfiguration` persists to `$HOME/AIMConfiguration.xml`. SecretManagement runs all extension vaults in one shared runspace, so vaults with different `ClientPath` values switch that shared configuration, and rewrite the file, each time you alternate between them. If setting it fails, the error 'Failed to configure the Credential Provider ClientPath' is written and nothing is retrieved.

`SafeName` is optional: when set, every lookup on that vault is scoped to that safe (passed to `Get-AIMCredential` as `-Safe`). The secret name you request is passed to `Get-AIMCredential` as `-UserName` (not as the object name). Without `SafeName` the lookup is by that UserName only, so it must be unique across the safes `AppID` can see.

```powershell
$VaultParameters = @{
    ConnectionType = 'CredentialProvider'
    AppID          = 'windowsScript'
    ClientPath     = 'C:\Path\To\CLIPasswordSDK.exe'
}

Register-SecretVault -Name CyberArk -ModuleName SecretManagement.CyberArk -VaultParameters $VaultParameters
```

### Central Credential Provider

Specify `CentralCredentialProvider` as the `ConnectionType`, the `AppID` to authenticate as, and the `URL` for the Central Credential Provider.

Only these vault parameters are passed to `Get-CCPCredential`; any other key is ignored with a warning naming it:

`AppID`, `URL`, `SkipCertificateCheck`, `UseDefaultCredentials`, `CertificateThumbPrint`, `WebServiceName`, `ConnectionTimeout`, `Method`, `FailRequestOnPasswordChange`

`ConnectionType` and `Verbose` are ignored silently (SecretManagement adds them); other unknown keys produce the warning. Switch parameters (`SkipCertificateCheck`, `UseDefaultCredentials`, `FailRequestOnPasswordChange`) are passed only when true; a false value is omitted, because `Get-CCPCredential` treats a bound `UseDefaultCredentials` as enabled.

Boolean vault parameters (these switches, and `isUse` for REST) accept `$true`/`$false`, `1`/`0`, or the strings `'true'`/`'false'`/`'1'`/`'0'` (case-insensitive, surrounding spaces ignored). Any other value is rejected with an error naming the parameter, and the secret is not retrieved. `$null` is rejected for the switches above; for REST, a null `isUse` is treated as not set. False values are not passed on.

`Credential` and `Certificate` objects cannot be used because they cannot be persisted; use `CertificateThumbPrint` for certificate authentication.

```powershell
$VaultParameters = @{
    ConnectionType = 'CentralCredentialProvider'
    AppID          = 'windowsScript'
    URL            = 'https://comp01.contoso.com'
}

Register-SecretVault -Name CyberArk -ModuleName SecretManagement.CyberArk -VaultParameters $VaultParameters
```

> **Warning:** `SkipCertificateCheck = $true` disables TLS certificate validation, so the connection can be intercepted. Use it in lab environments only.

### REST API

Specify `REST` as the `ConnectionType` and the PVWA address as `BaseURI`. The vault logs in to CyberArk itself and keeps its own psPAS session; a `PASSession` you create with `New-PASSession` in your own session is not visible to the vault (SecretManagement runs extensions in their own runspace) and does not unlock it.

| Parameter | Meaning |
|---|---|
| `BaseURI` | PVWA address, `https://` only. |
| `AuthType` | `CyberArk` (default), `LDAP`, `Windows` (integrated authentication as the current Windows identity), or `ServiceUser` (Privilege Cloud, see below). Other values are rejected. |
| `AuthUserName` | Login name for `CyberArk`, `LDAP` and `ServiceUser`. It is separate from the `userName` account default used by `Set-Secret`. |
| `PVWAAppName` | Optional PVWA application name, passed to `New-PASSession -PVWAAppName`. |
| `SkipCertificateCheck` | Not supported with `BaseURI`: `true` is rejected with an error (unlock, every operation and `Test-SecretVault`), `false` is accepted. psPAS keeps certificate bypass outside its session (module state on PowerShell 7, process-wide policy on Windows PowerShell 5.1) and does not restore it per session, so it would also apply to other vaults. Trust the PVWA certificate instead. |

Password logins (`CyberArk`, `LDAP`) are started with `Unlock-SecretVault`. The password is used once for `New-PASSession` and is not kept; only the resulting session is kept, per vault, in memory.

```powershell
Register-SecretVault -Name CyberArk -ModuleName SecretManagement.CyberArk -VaultParameters @{
    ConnectionType = 'REST'
    BaseURI        = 'https://pvwa.example.com'
    AuthType       = 'LDAP'
    AuthUserName   = 'alice'
}

$Password = Read-Host 'CyberArk password' -AsSecureString
Unlock-SecretVault -Name CyberArk -Password $Password -ErrorAction Stop

Get-Secret -Name localAdmin01 -Vault CyberArk
```

The login password can come from another vault, as long as you fetch it yourself before unlocking (an extension cannot call SecretManagement from inside a vault). Its user name must match `AuthUserName`:

```powershell
$Login = Get-Secret -Name CyberArkLogin -Vault SecretStore
Unlock-SecretVault -Name CyberArk -Password $Login.Password -ErrorAction Stop
```

- Until it is unlocked, a password-mode vault writes "Vault 'CyberArk' is locked. Run Unlock-SecretVault ..." and never uses any other session. A failed unlock throws and leaves the vault locked, also when it had a session before.
- Sessions live only in the current PowerShell process; unlock again in every new process, and after changing the vault's authentication parameters. Only the scheme and host name of `BaseURI` are compared case-insensitively; a different case in the path, `PVWAAppName` or `AuthUserName` counts as a change.
- **Expiry:** when CyberArk rejects the session (HTTP 401), the session is discarded and the command writes an error asking you to run `Unlock-SecretVault` again. Nothing is retried for password logins. 403, network and server errors are reported as they are.
- **Windows:** no unlock is needed; the vault logs in with `New-PASSession -UseDefaultCredentials` (the identity running PowerShell) on first use. After a 401 from a read-only call (account lookup, `Get-SecretInfo` listing, the `Test-SecretVault` check) it logs in again once and repeats the command once. A 401 from a call with side effects (password retrieval, adding, updating or removing an account) is not repeated: the session is discarded and the command writes an error asking you to run it again, which logs in anew. `Unlock-SecretVault` also works and starts a fresh session (the password is ignored).
- `Unregister-SecretVault` discards the vault's session.

#### Privilege Cloud (Shared Services) with an Identity service user

Set `AuthType = 'ServiceUser'`, `AuthUserName` to the service user (for example `svc-secrets@cyberark.cloud.1234`), and the tenant either as `TenantSubdomain` (the `<subdomain>` of `https://<subdomain>.cyberark.cloud`; psPAS looks up the Identity and Privilege Cloud addresses) or as both `IdentityTenantURL` and `PrivilegeCloudURL` (`https://` only). Do not set `BaseURI`; combining it, or both tenant forms, with `ServiceUser` is rejected, as are the tenant parameters with any other `AuthType`. The vault logs in with `New-PASSession -ServiceUser` and the same `Unlock-SecretVault -Password` flow, session handling and expiry rules as `CyberArk`/`LDAP`.

```powershell
Register-SecretVault -Name CyberArkCloud -ModuleName SecretManagement.CyberArk -VaultParameters @{
    ConnectionType  = 'REST'
    AuthType        = 'ServiceUser'
    TenantSubdomain = '<subdomain>'
    AuthUserName    = '<service user>'
}
Unlock-SecretVault -Name CyberArkCloud -Password (Read-Host 'Service user password' -AsSecureString) -ErrorAction Stop
```

- psPAS logs service users in through the [IdentityCommand](https://github.com/pspete/IdentityCommand) module. It is not installed with this extension: run `Install-Module IdentityCommand`. Without it, `Unlock-SecretVault` fails with an error saying so. IdentityCommand keeps the last login (including the credential) and token in its module state; the vault clears that state after each login, on `Unregister-SecretVault` and when a session is rejected. Do not use IdentityCommand's own session in the vault runspace.
- psPAS 7.0.242 can log in, but its `Get-PASLoggedOnUser` supports only self-hosted PVWA, so `Test-SecretVault` on a `ServiceUser` vault needs psPAS 8.0.0 or later and otherwise returns `$false` with an error naming that version. `Get-Secret` and the other commands do not need it.
- The session is tied to the tenant: changing `TenantSubdomain` (compared case-insensitively), either URL, `AuthUserName` or `PVWAAppName` locks the vault again.

Without `BaseURI` the vault keeps its previous behaviour and uses whatever psPAS session exists in the vault's runspace; through the public cmdlets there is none, so commands write 'Failed to get PASSession. Run New-PASSession again.'

Optional REST vault parameters:

- `Get-Secret`: `safeName` (scopes `Get-Secret`, `Get-SecretInfo` and `Remove-Secret` to that safe; matches in other safes are treated as not found), and the password retrieval options `Reason`, `TicketingSystem`, `TicketId`, `Version`, `ActionType`, `isUse`, `Machine`. They apply to every `Get-Secret` call on that vault, e.g. register a dedicated vault with `Reason = 'To do things'` if policy requires a reason.
- `Set-Secret`: optional defaults `SafeName`, `PlatformId`, `userName` and `address`; `-Metadata` on each call overrides them (see Set-Secret below).

## Usage

You use the typical `SecretManagement` commands such as `Get-Secret` and `Set-Secret`.

### Get-Secret

```powershell
Get-Secret -Name localAdmin01 -Vault CyberArk
```

Pipeline input is not forwarded to the extension: SecretManagement's `Get-Secret` binds piped values to `-Name` (an object is converted to a string), and has no `-PASAccount` parameter. Pipe names only, for example `'localAdmin01' | Get-Secret -Vault CyberArk`.

- **Return type:** a `PSCredential` for all connection types (user name plus password). Callers that previously expected a `SecureString` from Credential Provider or Central Credential Provider should use `.Password` or `.GetNetworkCredential().Password`.
- **REST name matching:** only accounts whose `name` exactly matches (case-insensitive) are used; substring-only hits count as not found. If several accounts match, one error states the count and name and nothing is returned. The vault first searches with `Get-PASAccount -search <name>`; CyberArk's search is word based and can miss names such as `10.150.5.230-root2`, so when it finds no exact match the vault lists the accounts of the `safeName` vault parameter's safe (without `safeName`, every account the user can see) and matches there. The same lookup is used by `Get-SecretInfo`, `Set-Secret` and `Remove-Secret`; a `Get-SecretInfo` filter with wildcards always uses the listing (no search) and matches with `-like`. On large tenants, set `safeName` to keep the fallback listing small.
- **Not found:** the extension returns `$null`, which SecretManagement reports as "The secret ... was not found".

### Set-Secret

REST only. `-Secret` may be a `SecureString`, a string or a `PSCredential` (its password is used, and its user name unless `userName` comes from `-Metadata` or the vault parameters). Pass the target as `-Metadata`; keys are case-insensitive. `SafeName` and `PlatformId` are required, `address` and `userName` optional. Any `VaultParameters` with the same names act as defaults: a non-empty Metadata value wins per key, otherwise the vault parameter is used. Platform account properties (the platform-specific fields of the CyberArk API's `platformAccountProperties`, for example a `URL` the platform makes mandatory) go in a nested hashtable under the Metadata key `platformAccountProperties`; values must be strings, integers or booleans, property names are sent as you spell them. Other Metadata keys are ignored. If `SafeName` or `PlatformId` is missing from both, an error is written and nothing is created.

```powershell
$Secret = ConvertTo-SecureString 'verySecret!' -AsPlainText -Force
Set-Secret -Vault CyberArk -Name localAdmin10 -Secret $Secret -Metadata @{
    SafeName   = 'Windows'
    PlatformId = 'WindowsDomainAccount'
    address    = 'iosharp.lab'
    userName   = 'localAdmin10'
}

# A platform with mandatory platform account properties
Set-Secret -Vault CyberArk -Name github-svc -Secret $Secret -Metadata @{
    SafeName                  = 'Web'
    PlatformId                = 'SwsExample'
    address                   = 'github.com'
    platformAccountProperties = @{ URL = 'https://github.com/login' }
}
```

One vault can therefore serve any safe/platform. To avoid repeating values, register defaults (`SafeName`, `PlatformId`, `address`, `userName`) in the `VaultParameters` and override per call with `-Metadata`.

The value passed to `-Name` is used as the `name` property of the account in CyberArk.

If exactly one account with that exact `name` already exists in the target safe, `Set-Secret` replaces its stored secret in the Vault (`Invoke-PASCPMOperation -ChangeTask -NewCredentials`; the CPM does not change the password on the target system) instead of adding a new account. `PlatformId`, `address`, `userName` and the `PSCredential` user name are not compared with or changed on an existing account. Supplied `platformAccountProperties` are updated first (`Set-PASAccount` JSON-patch operations: `replace` for a property the account already has, `add` for a new one); if that fails, the secret is not updated. If the secret update fails after the properties were updated, the error says so. If no account matches, a new one is added; if several match, an error is written and nothing is added or updated. An existing account is only updated if it is the account `Get-Secret` resolves for the same `-Name` with the vault's own parameters (the registered `SafeName`, or all safes when none is registered, where the name must be unique). If the matching account in the target safe is outside that scope, for example when `-Metadata` names a different safe than the registered `SafeName`, an error is written and nothing is added or updated. SecretManagement enforces `-NoClobber` by calling `Get-Secret` before the extension, so this keeps `-NoClobber` from being bypassed; a new account can still be added to a `-Metadata` safe while an account with the same name exists in the registered safe. `Set-Secret` writes no output on success.

Platform account properties are not returned by `Get-SecretInfo`: SecretManagement metadata cannot hold a nested hashtable.

### Remove-Secret

REST only. Deletes the single account whose `name` exactly matches `-Name` (case-insensitive). With zero or multiple exact matches it writes an error and deletes nothing; substring matches are ignored.

### Get-SecretInfo

Returns `PSCredential`-typed entries with a fixed metadata allowlist (string, int or DateTime values only; secrets are never included).

| ConnectionType | Wildcards in `-Name` | Metadata |
|---|---|---|
| `REST` | Supported (`-like`, including `[a-z]` classes and `` `* `` escapes); a plain name matches exactly | `id`, `name`, `userName`, `address`, `safeName`, `platformId`, `secretType`, `createdTime` (UTC `DateTime`) |
| `CredentialProvider`, `CentralCredentialProvider` | Not supported: they cannot enumerate, so a wildcard (including the default `*`) returns nothing; give the exact name (for `CredentialProvider` the account `UserName`, for `CentralCredentialProvider` the object name) | `Name`, `UserName`, `Address`, `Safe`, `Folder`, `PolicyID`, `DeviceType` (for `CredentialProvider` the entry name is the `UserName` you looked up, so it can be passed back to `Get-Secret`) |

CyberArk account names are unique per safe only, but SecretManagement needs unique names per vault (and `Get-Secret` rejects a name that matches several accounts). A name that matches more than one account is therefore left out of the results, with one warning listing such names; set the `safeName` vault parameter to scope the vault to one safe.

### Test-SecretVault

Checks the vault per `ConnectionType`, without calling the Credential Provider services:

- `REST` with `BaseURI` or `AuthType = 'ServiceUser'`: validates the authentication parameters, then calls `Get-PASLoggedOnUser` with the vault's session (Windows logs in first if needed). A password-mode vault that is not unlocked returns `$false` with the unlock instruction and does not prompt. This checks authentication and connectivity, not access to particular accounts. `ServiceUser` vaults need psPAS 8.0.0 or later for this check.
- `REST` without either: an active `PASSession` with a populated `BaseURI`.
- `CredentialProvider`: `AppID` is set and `Get-AIMCredential` is available.
- `CentralCredentialProvider`: `AppID` and `URL` are set and `Get-CCPCredential` is available.

A missing requirement (or an unknown `ConnectionType`) writes an error naming it and returns `$false`.

### Errors

Failures are written as normal PowerShell errors with the real message (SecretManagement would otherwise replace a thrown message with a generic "Unable to ..."). Use `-ErrorAction Stop` to make them terminating. REST errors include the CyberArk error message, HTTP status and error code, for example `Failed to add account 'github-svc': Missing Mandatory parameter: [URL]. (HTTP 400, PASWS017E)`. For `Set-Secret`, a message that could expose the secret value is replaced by `(error message withheld)`; the status and code are still shown. The raw message is checked before formatting, also after repeated URL, HTML-entity and JSON decoding and with whitespace ignored, for the secret or any 6-character fragment of it (in any case) and for its base64 forms. Unsupported operations (`Set-Secret`/`Remove-Secret` on Credential Provider types) also write errors.
