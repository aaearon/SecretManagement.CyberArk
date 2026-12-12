# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

PowerShell (`pwsh`) module; no build step and no PSScriptAnalyzer config. Pester tests live in `SecretManagement.CyberArk/Tests/`.

```powershell
# Dependencies (as in CI; Pester must be 5.2-5.99)
Install-Module psPAS, CredentialRetriever, Microsoft.PowerShell.SecretManagement
Install-Module Pester -MinimumVersion 5.2.0 -MaximumVersion 5.99.99
Import-Module Microsoft.PowerShell.SecretManagement -Force

# All tests (same as CI)
$c = New-PesterConfiguration; $c.Run.Path = './SecretManagement.CyberArk/Tests'; $c.Run.Exit = $true; Invoke-Pester -Configuration $c
# Single file / single test: set $c.Run.Path = './SecretManagement.CyberArk/Tests/Get-Secret.Tests.ps1'; add $c.Filter.FullName = '*REST*'

# Try locally
Import-Module ./SecretManagement.CyberArk -Force
Register-SecretVault -Name CyberArk -ModuleName ./SecretManagement.CyberArk -VaultParameters @{ConnectionType='REST'}
```

CI (`.github/workflows/pester.yml`) tests psPAS 7.0.242 and latest on ubuntu and windows; failures fail the build. `.devcontainer/` has pwsh with SecretManagement, Pester and psPAS (install CredentialRetriever manually).

## SecretManagement conventions (normative)

- Contract functions never `throw`: SecretManagement replaces thrown messages with a generic "Unable to ...". Use `Write-Error` then `return` (`return $false` from `Test-SecretVault`). Exception: `Unlock-SecretVault` throws; SecretManagement 1.1.2 surfaces its message ("Unlocking vault 'X' failed with error: ...").
- `$AdditionalParameters` IS the registered VaultParameters (plus `Verbose`). The public cmdlets have no per-call parameters. Do not re-read `Get-SecretVault`.
- `Get-Secret` returns `$null` for not found; return exactly one of byte[], string, SecureString, PSCredential, Hashtable (we return PSCredential).
- `Get-SecretInfo` metadata values: string, int or DateTime only, copied via allowlists. It must implement wildcard matching itself (`$Filter`, empty means `*`).
- VaultParameters persist as plaintext JSON: primitives only, no PSCredential/SecureString/certificate objects or secrets.
- Never put secret values in messages or verbose output (the module never interpolates a secret). REST errors go through `Write-RestError` -> `Get-RestErrorDetail` (": <CyberArk message> (HTTP <status>, <ErrorCode>)"): the CyberArk error text is shown as is, since CyberArk does not echo secret values. Hashtables with user keys (Metadata, platform properties, VaultParameters) are read via `.psbase.Keys`/`.psbase.Count` (a key named `Keys` or `Count` shadows the member).

## Architecture

- `SecretManagement.CyberArk/SecretManagement.CyberArk.psd1` is the parent manifest: no root module, `NestedModules` points at the `.Extension` manifest; `RequiredModules` are psPAS >= 7.0.242, CredentialRetriever >= 4.0.0, SecretManagement >= 1.1.2.
- `SecretManagement.CyberArk.Extension/*.psm1` is the whole implementation. The manifest exports exactly `Get-Secret`, `Get-SecretInfo`, `Set-Secret`, `Remove-Secret`, `Test-SecretVault`, `Unlock-SecretVault`, `Unregister-SecretVault`; new visible functions need `FunctionsToExport`.
- REST with `BaseURI` (see `docs/plan-rest-session.md`): sessions are cached per vault name + config fingerprint in `$script:VaultSessions` (session snapshots only, never credentials). REST operations run inside `Invoke-VaultRestOperation` (Use-PASSession the vault's session, run, recapture, restore the ambient session; never fall back to another session) and report psPAS failures with `Write-RestError` so a 401 can invalidate the session; calls with side effects (password retrieval, add, update, remove) pass `-SideEffect` so a 401 there is never retried. `SkipCertificateCheck = $true` is rejected with `BaseURI` (psPAS cannot scope it per session). Without `BaseURI` the old ambient `Test-PASSession` path is kept.
- REST `AuthType = 'ServiceUser'` (Privilege Cloud, see `docs/plan-privilege-cloud-login.md`): no `BaseURI`; `TenantSubdomain` xor `IdentityTenantURL`+`PrivilegeCloudURL` (`Get-ServiceUserAuthConfig`), login `New-PASSession -ServiceUser -Credential` plus those parameters, otherwise the same session/expiry path as `CyberArk`/`LDAP`. psPAS (7.0.242 and 8.x) needs the IdentityCommand module for it: checked by `Test-IdentityCommandModule`, never a `RequiredModule`. IdentityCommand's `$script:ISPSSSession` retains the login `PSCredential` (`LastCommand.BoundParameters`), errors and token: `Clear-IdentityCommandState` nulls every field (all loaded instances) after each ServiceUser login, on unregister and on a 401. `IdentityCommandState.Tests.ps1` checks this with the real psPAS + IdentityCommand (HTTP and `Get-IDResponse` mocked; skipped without IdentityCommand; CI installs it). All REST name lookups go through `Find-AccountByName` (`-search`, then a listing fallback). psPAS sets `BaseURI` to `<PrivilegeCloudURL>/PasswordVault`. `Get-PASLoggedOnUser` is self-hosted only before psPAS 8.0.0, so `Test-SecretVault` checks `Test-PASLoggedOnUserCloudSupport` (`UseGen1API` parameter present). Tests mock both helpers.
- Each contract function switches on `$AdditionalParameters.ConnectionType`; unknown types write an error. All types return `PSCredential` from `Get-Secret`.
  - `REST`: psPAS using an existing session. `Test-PASSession` requires `(Get-PASSession).BaseURI`. Name lookups are exact, case-insensitive (`Get-PASAccount -search` then `-eq`) and scoped to the `safeName` vault parameter (also client-side, in Get-Secret/Get-SecretInfo/Remove-Secret); multiple matches are an error. Public `Get-Secret` does not forward piped objects to the extension's `PASAccount` parameter (verified: pipe binds to `-Name`). Only REST supports `Set-Secret` (SafeName/PlatformId/address/userName come from `-Metadata` first, VaultParameters as fallback; keys case-insensitive; SafeName+PlatformId required; platform account properties only via the nested `-Metadata` key `platformAccountProperties` (string/int/bool values, validated by `Get-PlatformAccountProperties` before any call; public SecretManagement 1.1.2 passes nested hashtables through, see `PublicCmdlets.Tests.ps1`), other flat keys ignored with a verbose message; add passes them as `Add-PASAccount -platformAccountProperties`, update patches them with `Set-PASAccount -operations` (replace if present on the account, else add) before `Invoke-PASCPMOperation`; Get-SecretInfo does not return them) and `Remove-Secret` (single exact match only).
  - `CredentialProvider`: `Invoke-GetAIMCredential` wraps `Get-AIMCredential` (`ClientPath` via `Set-AIMConfiguration`; `UserName` always in `RequiredProps`; optional vault parameter `SafeName` is passed as `-Safe`, `Get-AIMCredential` has no `-SafeName`).
  - `CentralCredentialProvider`: `Invoke-GetCCPCredential` passes only the allowlist (AppID, URL, SkipCertificateCheck, UseDefaultCredentials, CertificateThumbPrint, WebServiceName, ConnectionTimeout, Method, FailRequestOnPasswordChange); other keys are dropped with a warning (ConnectionType/Verbose silently); switch parameters are passed only when true (a bound `UseDefaultCredentials` enables OS credentials).
  - `Test-SecretVault` checks per type (REST: `Get-PASLoggedOnUser` under the vault's session with `BaseURI` or `ServiceUser`, else ambient session; CP: AppID + `Get-AIMCredential`; CCP: AppID + URL + `Get-CCPCredential`).
  - `Get-SecretInfo` wildcards: REST `-like`; CP/CCP return nothing for wildcards.
- Tests dot-import the Extension `.psd1` (not the parent), mock psPAS/CredentialRetriever cmdlets (`Get-PASSession` mocked with a `BaseURI`) and pass `-AdditionalParameters` to the extension functions. Unit tests never register a vault (that would touch the real SecretManagement registry); only `PublicCmdlets.Tests.ps1` registers, in its isolated child process. Provider mocks are built with the same `Add-Member` ScriptMethod shape as CredentialRetriever 4.0.0; Assert bound parameters with `$PesterBoundParameters` (Pester >= 5.2.0, available in `-ParameterFilter` and `-MockWith`); `$PSBoundParameters` is not populated correctly in mocks, so filters on it are vacuous. `PublicCmdlets.Tests.ps1` runs the real public SecretManagement cmdlets in a child pwsh with temp HOME/XDG/LOCALAPPDATA (SecretManagement fixes its registry path at load); extensions run in SecretManagement's own runspace, so Pester mocks cannot reach them there; instead the child puts the stand-in `Tests/Fixtures/FakePsPAS` first on `PSModulePath`.

## Release

Bump `ModuleVersion` in both `.psd1` files and add a `CHANGELOG.md` entry. `publish.yml` (on release published or manual dispatch) first runs `pester.yml` via `workflow_call`, then publishes only from tags with `Publish-Module` from a staging folder holding only the production files (`.github/scripts/New-ModuleStage.ps1`: root `.psd1` and the Extension folder; fails on any `Tests` folder or `*.Tests.ps1`; runs `Test-ModuleManifest`; `pester.yml` runs the same check on every leg) (`PS_GALLERY_KEY` secret; no third-party action). Actions are pinned by commit SHA.

## README

Update README.md (CRLF line endings: preserve them) and CHANGELOG.md when changing registration parameters or user-visible behaviour.
