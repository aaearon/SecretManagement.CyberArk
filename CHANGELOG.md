# Changelog

All notable changes to this project are documented here. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [3.0.0] - 2026-12-12

### Breaking changes

- Boolean vault parameters (`SkipCertificateCheck`, `UseDefaultCredentials`, `FailRequestOnPasswordChange`, REST `isUse`) are strict: values that were previously treated as true (for example `'yes'`) are now rejected with an error. See Changed.
- REST `Set-Secret` updates the secret of an existing account with the same name instead of adding a duplicate account. See Changed.
- The root module manifest no longer exports the extension functions (`Get-Secret`, `Set-Secret`, `Remove-Secret`, `Get-SecretInfo`, `Test-SecretVault`). Use the `Microsoft.PowerShell.SecretManagement` cmdlets.
- REST error messages have a new format that includes the CyberArk error message, HTTP status and error code. Update anything that parses them.

### Added

- REST authentication inside the vault: new vault parameters `BaseURI`, `AuthType` (`CyberArk` default, `LDAP`, `Windows`), `AuthUserName` and `PVWAAppName`. Password logins use `Unlock-SecretVault -Name <vault> -Password <SecureString>`; the password is not kept, only the resulting psPAS session, per vault and in memory. `Windows` logs in with integrated authentication on first use.
- Each vault with `BaseURI` uses only its own session (never a session created in the caller or by another vault) and restores the previous psPAS session afterwards. A rejected session (HTTP 401) is discarded: password logins ask to run `Unlock-SecretVault` again; `Windows` logs in again once and repeats the command once, but only after a read-only call (lookup, listing, session check). A 401 from password retrieval, add, update or remove is never repeated; the command asks to be run again. `Get-Secret` passes the known account user name to `Get-PASAccountPassword`, so psPAS makes no follow-up request after retrieving the password.
- A vault session belongs to its exact authentication configuration: only the `BaseURI` scheme and host are case-insensitive, and an unlock rejected for invalid configuration also discards the vault's previous session.
- `SkipCertificateCheck = $true` is rejected for vaults with `BaseURI`, because psPAS keeps certificate bypass outside its session (sticky on PowerShell 7, process-wide on Windows PowerShell 5.1) and it would leak into other vaults' requests.
- REST `Test-SecretVault` with `BaseURI` validates the authentication parameters and calls `Get-PASLoggedOnUser` with the vault's session; a locked password-mode vault returns `$false` with the unlock instruction.
- `Unregister-SecretVault` discards the vault's session. Without `BaseURI`, REST vaults behave as before.
- REST Privilege Cloud (Shared Services) login with an Identity service user: `AuthType = 'ServiceUser'` with `AuthUserName` and either `TenantSubdomain` or both `IdentityTenantURL` and `PrivilegeCloudURL` (`https://`), unlocked with `Unlock-SecretVault -Password` like `CyberArk`/`LDAP` (`New-PASSession -ServiceUser`). The tenant settings are part of the session configuration; `BaseURI`, both tenant forms together, or tenant settings with another `AuthType` are rejected. Needs the IdentityCommand module (not a required module; a missing module is reported at unlock). `Test-SecretVault` on such a vault needs psPAS 8.0.0 or later (older `Get-PASLoggedOnUser` is self-hosted only) and otherwise returns `$false` naming that version.
- REST `Set-Secret` sets platform account properties (CyberArk `platformAccountProperties`, for example a `URL` the platform makes mandatory): pass them as a nested hashtable in `-Metadata @{ ...; platformAccountProperties = @{ URL = '...' } }` (string, int or bool values; anything else writes an error and nothing is sent). A new account gets them through `Add-PASAccount -platformAccountProperties`; an existing account is first updated with `Set-PASAccount` JSON-patch operations (`replace` for properties it has, `add` for new ones), then its secret. Previously such platforms failed with `PASWS017E Missing Mandatory parameter`.

### Changed

- REST errors include the CyberArk error message next to the HTTP status and error code, for example `Failed to add account 'x': Missing Mandatory parameter: [URL]. (HTTP 400, PASWS017E)`. The CyberArk message is shown as is (CyberArk does not echo secret values; the module never puts the secret into its own messages).
- Boolean vault parameters (`SkipCertificateCheck`, `UseDefaultCredentials`, `FailRequestOnPasswordChange`, REST `isUse`) accept only `$true`/`$false`, `1`/`0` or the strings `'true'`/`'false'`/`'1'`/`'0'`. Any other value is rejected with an error and nothing is retrieved. For REST, a null `isUse` is treated as not set.
- Credential Provider: `Set-AIMConfiguration` is called only when `ClientPath` differs from the current configuration, instead of on every read.
- The root module manifest exports no commands and declares `CompatiblePSEditions` `Desktop` and `Core`.
- REST `Set-Secret` replaces the stored secret of an existing account (exact `name` match in the target safe) via `Invoke-PASCPMOperation -ChangeTask -NewCredentials` instead of always adding a new account. `PlatformId`, `address` and `userName` are not changed; supplied `platformAccountProperties` are updated before the secret. Several matching accounts write an error and nothing is added or updated. Only the account that `Get-Secret` resolves for the same name with the vault's own parameters is updated; a match in a `-Metadata` safe outside that scope writes an error and nothing is changed, so `-NoClobber` cannot be bypassed.

### Fixed

- Public `Get-SecretInfo` on a REST vault without `safeName` failed with "An item with the same key has already been added" and returned nothing when an account name exists in several safes (for example system safes in Privilege Cloud). Such names are now left out with one warning listing them and suggesting the `safeName` vault parameter; all other names are returned.
- REST name lookups (`Get-Secret`, `Get-SecretInfo`, `Set-Secret`, `Remove-Secret`) missed accounts that CyberArk's word-based `-search` does not return for their exact name (for example `10.150.5.230-root2`). When the search finds no match, the vault now lists the `safeName` safe (or all visible accounts without `safeName`) and matches client-side with the same exact, case-insensitive and safe-scope rules; several matches remain an error. `Get-SecretInfo` filters with wildcards no longer prefilter with `-search` (which could return only some matches); they always match the listing with `-like`.
- Importing `SecretManagement.CyberArk` no longer shadows `Get-Secret`, `Set-Secret`, `Remove-Secret`, `Get-SecretInfo` and `Test-SecretVault` from `Microsoft.PowerShell.SecretManagement`.
- Non-terminating errors from `Get-CCPCredential` and `Get-AIMCredential` (CredentialRetriever 4.x) are now reported instead of silently returning nothing.
- REST `Set-Secret` no longer writes the `Add-PASAccount` result to the pipeline; it emits no output on success.
- README: `Get-Secret` example uses `-Vault`; removed the unsupported "omit `-Name`" instruction; documented the REST session runspace limitation.
- CentralCredentialProvider: a vault parameter named `Keys` no longer hides the other vault parameters, so `AppID` and `URL` are still passed to `Get-CCPCredential`.

### Security

- `AuthType = 'ServiceUser'`: IdentityCommand (which psPAS uses for the login) keeps its last invocation, including the login `PSCredential`, plus results, errors and the token in its module session. The vault clears that state after every service user login (successful or not), on `Unregister-SecretVault` and when a session is rejected, so the password is not recoverable from the extension runspace. psPAS's own session is restored to the pre-login state and the cached copy keeps no `LastCommand`/`LastCommandResults`/`LastError`.
- A non-boolean string such as `'0'` or `'no'` for `SkipCertificateCheck` or `UseDefaultCredentials` no longer enables the switch.

### CI

- Added a Windows PowerShell 5.1 leg; every leg asserts its PowerShell edition. The baseline leg pins SecretManagement 1.1.2 and CredentialRetriever 4.0.0.
- The public-cmdlet integration test runs on Windows PowerShell 5.1 and checks that the SecretManagement registry is isolated before registering any vault.
- Devcontainer moved from Debian 10 to `devcontainers/base:bookworm` with the PowerShell feature.
- CI runs on pull requests, pushes to main and tags only, skips docs-only changes, and cancels superseded runs.
- Windows PowerShell 5.1 legs download dependencies with pwsh (Save-Module) instead of the slow inbox PowerShellGet.
- Publishing stages only the production files (root manifest and `SecretManagement.CyberArk.Extension`); tests and test fixtures are no longer packaged. The staging fails if any `Tests` folder or `*.Tests.ps1` file is staged and validates the staged manifest with `Test-ModuleManifest`. Every CI leg runs the same check (`.github/scripts/New-ModuleStage.ps1`).

## [2.0.0] - 2026-10-23

### Breaking changes

- `Get-Secret` for `CredentialProvider` and `CentralCredentialProvider` now returns a `PSCredential` instead of a `SecureString`. Use `.Password`, or `.GetNetworkCredential().Password` for plaintext.
- `Get-SecretInfo` reports `SecretType` `PSCredential` for the Credential Provider types.
- REST `Get-Secret` and `Get-SecretInfo` match account names exactly instead of by substring. Use wildcards with `Get-SecretInfo` (for example `-Name 'web*'`) if you relied on substring matching.
- REST `Get-Secret` by name with several exact matches now returns nothing and writes an error (it used to return the first). Use a unique name, `safeName`, or set the `safeName` vault parameter.
- `Get-Secret -AdditionalParameters @{...}` per-call options never worked through the public cmdlet and are documented as removed; options come from the registered `VaultParameters`. Re-register the vault with the options you need.
- `CentralCredentialProvider` vault parameters are an allowlist; `Credential`, `Certificate` and any other key are ignored with a warning. Use `CertificateThumbPrint` instead of `Certificate`/`Credential`.
- `Get-SecretInfo` metadata is a fixed allowlist (see README); other properties are no longer included.
- `Get-SecretInfo` with a wildcard (including the default `*`) on the Credential Provider types returns nothing; specify the exact name (the `UserName` for Credential Provider, the object name for Central Credential Provider).
- The extension's `Get-Secret` and `Invoke-GetAIMCredential` `-SafeName` function parameter was removed. This only affects direct callers of the extension functions; use the `SafeName` vault parameter.
- Failures are written with `Write-Error` rather than thrown, and `Test-SecretVault` returns `$false`. Use `-ErrorAction Stop` to get terminating errors.
- Minimum dependency versions: psPAS 7.0.242, CredentialRetriever 4.0.0, Microsoft.PowerShell.SecretManagement 1.1.2.

### Added

- `Set-Secret` (REST) accepts `-Metadata` with `SafeName`, `PlatformId`, `address` and `userName` (case-insensitive keys). Metadata overrides the vault parameters per key, so one vault can write to any safe/platform; other keys are ignored.
- `Test-SecretVault` checks per `ConnectionType`: REST needs an active session; `CredentialProvider` needs `AppID` and `Get-AIMCredential`; `CentralCredentialProvider` needs `AppID`, `URL` and `Get-CCPCredential`.
- `Get-SecretInfo` wildcard filtering for REST, and metadata including `createdTime` (UTC `DateTime`); `UserName` is always requested from the Credential Provider and included.
- New `CentralCredentialProvider` vault parameters: `WebServiceName`, `ConnectionTimeout`, `Method`, `FailRequestOnPasswordChange`.
- Pester integration test driving the public SecretManagement cmdlets in a child process with a temporary registry.
- Pester coverage for vault parameter handling, error surfacing, name matching and metadata.
- Static compatibility audit against psPAS 8.2.0 (no code changes required; not exercised against a live CyberArk).

### Changed

- Contract functions use the `AdditionalParameters` that SecretManagement supplies (the registered `VaultParameters`) instead of re-reading the vault registry.
- `Remove-Secret` deletes only a single exact name match, by account id; zero or multiple matches write an error and delete nothing.
- REST password retrieval failures surface the underlying reason instead of reporting "not found".
- An empty psPAS session (no `New-PASSession`) is treated as no session.
- `ModuleVersion` is 2.0.0 and `CompanyName` is set in the manifests.

### Fixed

- REST `Get-Secret` lookups and `Get-CCPCredential`/`Get-AIMCredential`/`Add-PASAccount` failures no longer escape as terminating errors; they are written with the exception message.
- Provider results without a `UserName` or with an empty password write an error naming the missing field instead of failing in `ToCredential()`.
- `CentralCredentialProvider` switch vault parameters set to false (notably `UseDefaultCredentials`) are no longer passed, which previously enabled OS credentials.
- The `safeName` vault parameter now also scopes `Remove-Secret` and REST `Get-SecretInfo`, and is enforced client-side for `Get-Secret`.
- REST `Get-SecretInfo` and `Remove-Secret` lookup failures (and `Remove-PASAccount` failures) are written as errors instead of escaping; a direct `-PASAccount` to `Get-Secret` is checked against the vault `safeName` before the password is fetched.
- `Set-Secret` accepts a `PSCredential` (as returned by `Get-Secret`) or a string as well as a `SecureString`.
- `CredentialProvider` `Get-SecretInfo` reports the looked-up `UserName` as the entry name so it round-trips into `Get-Secret`.
- REST `Get-SecretInfo` wildcard filters with `[` classes or backtick escapes no longer miss matches; `createdTime` in milliseconds is converted and invalid values are dropped.
- Errors from `Get-Secret`, `Get-SecretInfo`, `Set-Secret`, `Remove-Secret` and `Test-SecretVault` reach the caller with their real message instead of SecretManagement's generic "Unable to ...".
- Unsupported operations, unknown `ConnectionType` and missing `SafeName`/`PlatformId` on `Set-Secret` write errors instead of throwing.
- `CredentialProvider` vaults accept an optional `SafeName` vault parameter, passed to `Get-AIMCredential` as `-Safe`. Previously it could not be supplied through SecretManagement and was never passed on, and the check for it never fired.

### Security

- `Remove-Secret` can no longer delete an account on a substring match.
- `Credential`/`Certificate` objects are no longer accepted as vault parameters (they cannot be persisted; `VaultParameters` are stored as plaintext JSON). The README warns that `SkipCertificateCheck = $true` disables TLS validation.
- Metadata never includes secret values.
- Publishing uses `Publish-Module` without `-Verbose` instead of a third-party action; actions are pinned by commit SHA and workflow permissions are `contents: read`.

### CI

- Pester failures now fail the build (`Run.Exit`); Pester is pinned to 5.2 through 5.99; `windows-2019` is dropped.
- The matrix runs psPAS 7.0.242 and latest on ubuntu and windows; the psPAS version is verified after install.
- `publish.yml` runs the Pester workflow first and publishes only from tags.
