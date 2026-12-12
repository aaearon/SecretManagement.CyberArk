# Plan: Privilege Cloud login with an Identity service user

Status: implemented (see CHANGELOG [Unreleased]). Builds on `plan-rest-session.md`; only the differences are listed.

## psPAS findings (verified against the installed modules)

`New-PASSession` parameter sets, identical for this purpose in psPAS 7.0.242 (CI minimum) and 8.2.0:

- `ISPSS-Subdomain-ServiceUser`: mandatory `Credential`, `TenantSubdomain`, `ServiceUser`; optional `PVWAAppName`,
  `SkipVersionCheck`, `Certificate`, `CertificateThumbprint`, `SkipCertificateCheck`.
- `ISPSS-URL-ServiceUser`: mandatory `Credential`, `IdentityTenantURL`, `PrivilegeCloudURL`, `ServiceUser`; same optional set.
- (8.2.0 also has `ISPSS-*-SAML` and `OAuth`; not used.)

Both versions authenticate through the IdentityCommand module (`New-IDPlatformToken`; 8.x via `Invoke-PASIdentityLogon`)
and only import it at login time, throwing "Failed to import IdentityCommand" when it is missing. psPAS does not declare
it as a required module. `TenantSubdomain` is resolved with `Find-SharedServicesURL` (network discovery). After login
psPAS sets `BaseURI` to `<PrivilegeCloudURL>/<PVWAAppName>` (default `PasswordVault`) and `ApiURI` to the Privilege Cloud
URL; `Use-PASSession` replaces the whole session object, so the existing snapshot/restore and the `BaseURI` session check
work unchanged.

`Get-PASLoggedOnUser` in 7.0.242 (and 7.3.0) asserts `-SelfHosted` (fails when `BaseURI` matches `cyberark.cloud`); psPAS
8.0.0 added the default `Gen2` set (`/api/currentuser`, parameter `UseGen1API` for the old set).

## Design

- Vault parameters: `AuthType = 'ServiceUser'`, `AuthUserName` (required), and either `TenantSubdomain` (a DNS label)
  or both `IdentityTenantURL` and `PrivilegeCloudURL` (absolute `https://`, trailing `/` removed). Optional
  `PVWAAppName`. Rejected: `BaseURI` with `ServiceUser`, both tenant forms, only one URL, tenant parameters with another
  `AuthType` (also without `BaseURI`), `SkipCertificateCheck = true`.
- Login: `New-PASSession -Credential <AuthUserName + unlock password> -ServiceUser` plus `-TenantSubdomain` or
  `-IdentityTenantURL -PrivilegeCloudURL` (and `-PVWAAppName` when set). Before it, `Test-IdentityCommandModule`
  (loaded or `-ListAvailable`); when missing, the unlock fails with "Install-Module IdentityCommand". IdentityCommand is
  not added to `RequiredModules`.
- Fingerprint: `["ServiceUser","Subdomain",<subdomain lower-cased>,AuthUserName,PVWAAppName]` or
  `["ServiceUser","URL",<identity scheme,host,port,path>,<pcloud scheme,host,port,path>,AuthUserName,PVWAAppName]`
  (scheme and host lower-cased). Self-hosted fingerprints start with the scheme, so they never collide.
- Session handling, expiry and the side-effect rule are those of password logins: no automatic login, a 401 discards
  the session and asks for `Unlock-SecretVault`, nothing is retried.
- `Test-SecretVault`: when `Get-PASLoggedOnUser` has no `UseGen1API` parameter (psPAS < 8.0.0) it writes an error naming
  psPAS 8.0.0 and returns `$false` (no login attempt, no module minimum raised); otherwise the usual check.

## Credential retention (review finding)

IdentityCommand 0.3.61 keeps `$script:ISPSSSession` (tenant_url, User, WebSession with the bearer token, LastCommand,
LastCommandResults, LastError, ...). `Invoke-IDRestMethod` stores the caller's `MyInvocation` as `LastCommand`, so
`(Get-IDSession).LastCommand.BoundParameters.Credential` held the service user's password. psPAS copies the WebSession
object into its own session, so `Clear-IdentityCommandState` nulls every `ISPSSSession` field of every loaded
IdentityCommand instance: in `New-VaultRestSession`'s `finally` (success and failure), in `Unregister-SecretVault` and
when a 401 discards a session. psPAS's own state needs no extra scrub: its `LastCommand` is the caller of
`Invoke-PASRestMethod` (`Get-PASServer` etc. after an ISPSS login), the ambient session is restored to the pre-login
snapshot, and the cached snapshot drops `LastCommand`, `LastCommandResults` and `LastError`.
`IdentityCommandState.Tests.ps1` drives the real modules (HTTP and IdentityCommand's response parser mocked) and scans
both modules' state and the cache for a `PSCredential` or the password after unlock, failed unlock and unregister.

## Name lookups (live finding)

CyberArk `-search` is word based and missed exact names such as `10.150.5.230-root2`. For a plain name
`Find-AccountByName` searches first and, without an exact match, lists `Get-PASAccount -safeName <safe>` (Gen2Query set,
available in psPAS 7.0.242 and 8.2.0) or all accounts, then filters client-side. A `Get-SecretInfo` pattern with
wildcards or escapes skips the search (a fragment search can return only some matches, e.g. `root1` but not
`10.150.5.230-root2`) and always filters the listing with `-like`. Set `safeName` on large tenants.

## Tests

Unit (`RestSession.Tests.ps1`): binding for both forms (exact bound-parameter set), case-insensitive `AuthType`,
`PVWAAppName`, all configuration errors without a login, IdentityCommand missing, no IdentityCommand check for self-hosted,
no password in errors or verbose output, Get-Secret under the service user's session, fingerprint changes (subdomain,
either URL, user, form switch; subdomain case kept), 401 handling, no retry of `Add-PASAccount`, Test-SecretVault paths.
Integration (public cmdlets, stand-in psPAS 7.0.242 and IdentityCommand): unlock, following `Get-Secret`, and the
`Test-SecretVault` psPAS 8.0.0 error. Whole suite on Windows PowerShell 5.1 and PowerShell 7, with psPAS 7.0.242 and 8.2.0.

## Unverified

- Real Privilege Cloud: idle expiry status code (assumed 401 like PVWA), `/api/currentuser` for service users, error
  shapes from IdentityCommand. `docs/live-test-privilege-cloud.md` is the manual smoke test.
- IdentityCommand keeps its own module state; psPAS copies the token into its session, which is what is cached.
