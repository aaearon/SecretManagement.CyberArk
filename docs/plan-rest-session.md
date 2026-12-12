# Plan: REST authentication through Unlock-SecretVault

Status: implemented (see CHANGELOG [Unreleased]). The 401 classification was also checked with real psPAS 8.2.0
against a local listener returning 401/403 on Windows PowerShell 5.1 and PowerShell 7 (401 detected, 403 not).

## Context

SecretManagement 1.1.2 runs every extension in one shared, in-process runspace. A caller's `New-PASSession`
lives in the caller's runspace and is invisible to the extension, and a nested public `Get-Secret` from inside an
extension fails ("pipeline is already running"). The approved design ("option 6") is: implement the extension
`Unlock-SecretVault` for password logins, plus vault-side integrated Windows authentication, with sessions kept per
vault inside the extension runspace.

Experiments (isolated child process, temporary registry, SecretManagement 1.1.2, Windows PowerShell 5.1.26100 and
PowerShell 7.7.0), all confirmed on both:

- (a) public `Unlock-SecretVault -Name X -Password` reaches the extension `Unlock-SecretVault` once the extension
  manifest exports it, binding exactly `Password` ([SecureString]), `VaultName`, `AdditionalParameters`.
- (b) module-scope state set during unlock persists into later public `Get-Secret`/`Test-SecretVault` calls
  (same extension runspace id across calls).
- (c) two vaults registered from the same module keep separate state keyed by `VaultName`; a failed unlock of one
  does not affect the other.
- (d) a terminating error in the extension unlock surfaces to the caller as
  `PSInvalidOperationException: Unlocking vault 'X' failed with error: ...` (catchable with `-ErrorAction Stop`,
  recorded in `-ErrorVariable` otherwise). Public `Unregister-SecretVault` also reaches the extension function.

## Vault parameters (REST)

| Parameter | Meaning |
|---|---|
| `BaseURI` | HTTPS PVWA address. When absent the vault behaves as before (uses the ambient psPAS session). |
| `AuthType` | `CyberArk` (default), `LDAP` or `Windows`. Anything else is a configuration error. |
| `AuthUserName` | Login name; required for `CyberArk`/`LDAP`. Separate from the account-creation `userName` default. |
| `PVWAAppName` | Optional, passed to `New-PASSession -PVWAAppName`. |
| `SkipCertificateCheck` | Strict boolean; `true` is a configuration error with `BaseURI`. psPAS keeps the bypass outside the session (sticky module variable on PS7, process-wide `ServicePointManager` policy on 5.1) and `Use-PASSession` does not restore it, so it would leak into other vaults. |

## Flow

- `Unlock-SecretVault` (extension): REST + `BaseURI` only (otherwise throws). Drops the vault's cached session first
  (so a configuration error also leaves it locked), validates config, builds a temporary PSCredential (`AuthUserName` + password) or the integrated parameter set
  (`-UseDefaultCredentials`, no `-type`) for `Windows`, calls `psPAS\New-PASSession`, snapshots `Get-PASSession`,
  restores the previous ambient psPAS session, caches the snapshot under vault name + config fingerprint. Throws
  on failure, no output. Only the session is kept, never the password.
- Every REST operation with `BaseURI` runs through `Invoke-VaultRestOperation`: select the vault's session (exact
  name and fingerprint; a mismatched entry is dropped. The fingerprint is a JSON array of lower-cased scheme and host,
  port, case-preserved path/query, AuthType, AuthUserName and PVWAAppName, compared ordinally), `Use-PASSession` it, run the operation, recapture the
  session (scrubbing `LastCommand`, `LastCommandResults`, `LastError`) and restore the previous ambient session in
  `finally`. There is never a fallback to the ambient session or another vault's session.
- No session: password modes write "vault is locked, run Unlock-SecretVault"; Windows logs in automatically.
- `Unregister-SecretVault` (extension) removes the vault's cached session.

## Expiry

- A confirmed invalid session is an HTTP 401 from psPAS (status code on the exception chain, or a `[401]`
  message). 403, network and server errors are reported as ordinary failures.
- Password modes: on 401 the cached session is invalidated and the error says to run `Unlock-SecretVault` again.
  No retry, the password is not kept.
- Windows: on 401 the session is invalidated. The operation is run once more after one re-login only if the 401
  came from a read-only call (account lookup, listing, `Get-PASLoggedOnUser`); a second 401 is reported. A 401 from
  a call with side effects (password retrieval, `Add-PASAccount`, `Invoke-PASCPMOperation`, `Remove-PASAccount`;
  `Write-RestError -SideEffect`) is not retried, because a command-level 401 does not prove nothing happened (real
  `Get-PASAccountPassword` POSTs the retrieval and then, without `-UserName`, requests the account again); the error
  asks to run the command again. `Get-Secret` passes the known `-UserName` (present in psPAS 7.0.242 and 8.2.0) so
  that follow-up request is not made. Other failures are never retried.

## Test-SecretVault (REST with BaseURI)

Validates config; password mode without a session returns `$false` with the unlock instruction (no prompt);
otherwise runs `Get-PASLoggedOnUser` (exists, parameterless, in psPAS 7.0.242 and 8.2.0) under the vault's session
(Windows logs in if needed) and returns exactly one Boolean. It tests authentication/connectivity, not access to
every account. Without `BaseURI` the old ambient-session check is unchanged.

## Tests

- Unit (Pester 5, `Mock -ModuleName`): unlock success/failure/no output/config validation, per-vault isolation, no
  ambient fallback, ambient restore, Windows auto-login and single re-auth, password-mode 401 error, Test-SecretVault
  paths, Unregister cleanup, Get-Secret/Get-SecretInfo/Set-Secret/Remove-Secret using the selected session,
  no retry after a 401 from a side-effect call, `-UserName` passed to the retrieval, case-sensitive fingerprint
  parts, configuration failure during unlock drops the old session, `SkipCertificateCheck` rejected (alternating
  vault regression).
- Integration (isolated public-cmdlet harness with a fake psPAS module first on `PSModulePath` in the child): public
  `Unlock-SecretVault` reaches the extension, the session persists to a following public `Get-Secret`, a failed
  unlock propagates and locks the vault.
- Whole Tests folder on Windows PowerShell 5.1 and PowerShell 7.

## Out of scope

Caller-to-vault session handoff (AppDomain), fetching login credentials from another vault inside the extension,
RADIUS/PKI/SAML/OAuth/Privilege Cloud identity (interactive) logins (Privilege Cloud service users: see
`plan-privilege-cloud-login.md`), server-side logoff on unregister, persistent credentials.

## Unverified

- Real PVWA behaviour: idle expiry status codes, error shape for revoked sessions, integrated Windows login and
  identity, `Get-PASLoggedOnUser` permissions (7.0.242 uses the self-hosted-only legacy endpoint).
- Whether `New-PASSession` fully resets prior ambient state fields before login.
- SecretManagement recreating its runspace (e.g. host change) drops sessions; users must unlock again.
- PowerShell 7 on Linux/macOS.
