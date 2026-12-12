# Plan: Set-Secret platform account properties and CyberArk error text

## Context
A live Privilege Cloud test showed REST `Set-Secret` cannot create accounts on platforms with mandatory platform
account properties: platform `SwsExample` requires `URL`, and `Add-PASAccount` fails with HTTP 400 `PASWS017E`
"Missing Mandatory parameter: [URL]". `Set-Secret` only resolved `SafeName`, `PlatformId`, `address` and `userName`
and ignored other Metadata keys. The error also showed only `(HTTP 400, ErrorCode PASWS017E)` because the Set-Secret
sanitizer dropped the CyberArk message.

Branch `aaearon/set-secret-platform-properties`, based on `aaearon/privilege-cloud-login` (PR #24).

## Findings
- psPAS 7.0.242 and 8.2.0: `Add-PASAccount` (Gen2) has `[hashtable] $platformAccountProperties`; it is passed to
  `New-PASAccountObject` and sent as the JSON object `platformAccountProperties` (`ConvertTo-Json`, default depth, so
  primitive values only). `Set-PASAccount` has `-operations [hashtable[]]` (Gen2MultiOp, PATCH `api/Accounts/<id>`,
  body `ConvertTo-Json @(operations)`), `op` in `add`/`replace`/`remove`.
- psPAS `Invoke-PASRestMethod` throws an ErrorRecord with message `[<status>] <ErrorMessage>` (Privilege Cloud hosts:
  the message without the status prefix) and error id `<ErrorCode>[,<detail codes>]`; PowerShell appends `,<function>`.
- SecretManagement 1.1.2 (latest on the gallery) passes a nested hashtable in public `Set-Secret -Metadata` to the
  extension unchanged, including int and bool values (proved in `PublicCmdlets.Tests.ps1` via EchoVault).

## Design
- Transport: `-Metadata @{ ...; platformAccountProperties = @{ URL = 'GitHub' } }` (container key case-insensitive,
  property names keep the caller's spelling). It is the only documented form; other flat keys stay ignored (verbose).
- Validation before any REST call (`Get-PlatformAccountProperties`): container must be a hashtable, values string,
  int/long or bool, no names repeated ignoring case. Errors name the key, never the value. Empty container = none.
- Add: `Add-PASAccount -platformAccountProperties <copy>`.
- Update (existing, in-scope account): first `Set-PASAccount -AccountID <id> -operations` with one operation per
  property: `replace` on `/platformAccountProperties/<name as on the account>` when the looked-up account already has
  it (case-insensitive), else `add` (JSON patch `replace` needs an existing target). Then `Invoke-PASCPMOperation`
  for the secret. A property failure stops before the secret ("its secret was not updated"); a secret failure after
  properties were patched says "(its platform account properties were updated)". `address`/`userName` on update are
  unchanged behaviour (not compared, not changed). No properties: `Set-PASAccount` is not called.
- Get-SecretInfo round trip: skipped. SecretManagement metadata values must be string, int or DateTime, so a nested
  `platformAccountProperties` cannot be returned, and flattening it would diverge from the documented input form.
- Errors: `Write-RestError` always uses `Get-RestErrorDetail`, giving
  `<message>: <CyberArk text> (HTTP <status>, <ErrorCode>)` for all REST errors (status prefix stripped, whitespace
  collapsed, capped at 500 characters). With `-Secret` (all Set-Secret calls) the text is replaced by
  `(error message withheld)` when `Test-SecretExposure` finds the secret. It inspects the raw message before any
  formatting, plus forms repeatedly (4 rounds, chained) URL-decoded, HTML-decoded (incl. numeric/hex entities) and
  JSON-unescaped in one left-to-right pass (incl. `\uXXXX`, so a decoded backslash never starts another escape), each also with whitespace removed; it searches every form, ignoring case, for every
  6-character fragment (whole value when shorter) of the secret and of the secret without whitespace, and for the
  whole secret URL/HTML/JSON/base64 (UTF-8, UTF-16) encoded. Any decoding error withholds the message (fail closed).
  Codes keep the existing redaction. `-Sanitize` was removed.
- Hashtables with user-chosen keys (Metadata, platform properties, `Get-CaseInsensitiveValue` tables) are read through
  `.psbase.Keys` / `.psbase.Count`: a key named `Keys` or `Count` would otherwise shadow the member (Codex review P2).

## Tests (TDD)
- `Set-Secret.Tests.ps1`: exact keys/values bound on add; container key case variants; core and flat keys not
  copied; empty/no container -> not bound; invalid values (array, hashtable, DateTime, null, SecureString), non-hashtable
  container, duplicate names -> error, nothing called; update -> Set-PASAccount operations (replace/add) then
  Invoke-PASCPMOperation in that order; property failure -> no secret update; secret failure message; exact error text
  `Failed to add account 'x': Missing Mandatory parameter: [URL]. (HTTP 400, PASWS017E)`; echoed secret (verbatim,
  upper case, partial, URL-encoded, JSON-escaped, base64) withheld; Codex P1 regressions (URL-encoded and double
  URL-encoded fragment, numeric and hex HTML entities, JSON `\u` escapes, repeated and collapsed whitespace) withheld,
  while a benign message with backslashes, `%` and entities is still shown; property names `Count`, `Keys`, `Values`,
  `Item` on add and update, and a Metadata key named `Keys`.
- `Remove-Secret.Tests.ps1`: CyberArk text in a remove error.
- `PublicCmdlets.Tests.ps1`: nested Metadata reaches the extension through public Set-Secret.

## Status
- [x] Tests, implementation, docs (README, CHANGELOG, CLAUDE.md); suite green on pwsh 7 and Windows PowerShell 5.1.
