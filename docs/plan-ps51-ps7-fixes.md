# Plan: PS 5.1 / PS 7 compatibility & correctness fixes (post-v2.0.0)

## Context
A review of v2.0.0 (our agents + an independent Codex review) found the module code is
syntactically compatible with Windows PowerShell 5.1 and PowerShell 7.7 (all unit tests pass
on both), but defects remain: the root manifest shadows SecretManagement's public cmdlets;
vault switch parameters accept garbage as `$true` (can disable TLS validation); provider
errors can bypass `catch`; Credential Provider reads rewrite a global config file on every
call; the public-cmdlet integration test cannot run on 5.1 and checks registry isolation only
after mutating it; CI never runs 5.1; the README has wrong examples and overstates REST
support; the devcontainer is on EOL Debian 10. Goal: fix these test-first on feature branch
`aaearon/mahimahi` (fast-forwarded to v2.0.0 / b6c8c2b).

Plan validated by Codex (read-only); its corrections are incorporated below.

Out of scope (separate design follow-ups):
- REST session created inside the extension runspace (caller's `New-PASSession` is invisible to the vault). WP-D documents the limitation now.
- `Set-Secret` update-existing-account semantics (always `Add-PASAccount` today).
- Fully side-effect-free Credential Provider `ClientPath` (CredentialRetriever 4.0 has no per-call client path; would need an upstream change).

## Work packages (parallel agents, disjoint files)

### WP-A Manifest — `SecretManagement.CyberArk/SecretManagement.CyberArk.psd1`, new `Tests/Manifest.Tests.ps1`
- Test first:
  - `Test-ModuleManifest` on root psd1: no exported commands; `CompatiblePSEditions` = Desktop, Core.
  - After importing SecretManagement then the root psd1, `(Get-Command <fn>).Source -eq 'Microsoft.PowerShell.SecretManagement'` for Get-Secret, Set-Secret, Remove-Secret, Get-SecretInfo, Test-SecretVault. `Remove-Module` in `AfterAll`.
- Fix: `FunctionsToExport/CmdletsToExport/VariablesToExport/AliasesToExport = @()`, `CompatiblePSEditions = @('Desktop','Core')`. Extension psd1 unchanged (keeps exporting the five contract functions).

### WP-B Extension — `SecretManagement.CyberArk.Extension.psm1`, `Tests/Get-Secret.Tests.ps1`
Single agent. Reuse existing patterns: `Mock ... -ModuleName $ExtensionModule.Name`, `$PesterBoundParameters`, `New-ProviderMock`, `Get-CaseInsensitiveValue` (l.360). No README edits (hand behaviour notes to WP-D).

1. **Strict boolean parsing**
   - Private helper `ConvertTo-VaultBoolean -Name [string] -Value [object]`: accepts `[bool]`; integers 0/1; strings `true/false/1/0` (trimmed, case-insensitive). Null, other numbers, other strings, collections/objects -> throw naming the parameter.
   - Call sites wrapped in a validation `try/catch` that `Write-Error`s and returns, so nothing escapes the contract function:
     - CCP switch loop in `Invoke-GetCCPCredential` (l.427-440): `SkipCertificateCheck`, `UseDefaultCredentials`, `FailRequestOnPasswordChange`.
     - REST `isUse` (l.75): validate **before** session check / account lookup.
   - Tests (red before fix): `'0'`, `'no'`, `'yes'`, `'banana'`, `2`, `@(1)` for all three CCP switches -> error, `Get-CCPCredential` invoked 0 times (or not bound for false-y valid values). Valid: `$true/$false`, `1`, `'1'`, `' TRUE '`. `isUse` invalid -> error, `Get-PASAccount` and `Get-PASAccountPassword` invoked 0 times. Existing numeric `0`/`'false'` cases kept as regression controls.
2. **Provider errors reach `catch`**: `-ErrorAction Stop` on `Get-CCPCredential` (l.452) and `Get-AIMCredential` (l.480). Tests: mocks emitting non-terminating `Write-Error` -> "Failed to retrieve ..." error, no output.
3. **Reduce redundant AIM configuration writes**
   - Move `Set-AIMConfiguration` into its own `try` with `-ErrorAction Stop` and distinct message; call it only when `(Get-AIMConfiguration).ClientPath -ne $AdditionalParameters.ClientPath`.
   - Known residual: SecretManagement uses one shared extension runspace, so vaults with different `ClientPath`s still change shared state and `$HOME\AIMConfiguration.xml` when alternating. WP-D documents this.
   - Tests: mock Get/Set-AIMConfiguration. Same path -> Set 0 times; different or absent config -> 1 time; repeated reads same path -> 0 after first; Set throws, and Set emits non-terminating error -> distinct error, `Get-AIMCredential` 0 times.

### WP-C Integration test + CI — `Tests/PublicCmdlets.Tests.ps1`, `Tests/Fixtures/Invoke-PublicCmdlets.ps1`, `.github/workflows/pester.yml`
1. **5.1-compatible child process**: `UseShellExecute = $false`; `ArgumentList` when non-null, else quoted `Arguments`; env via `EnvironmentVariables`. Validate exit code and that the last stdout line is JSON (malformed -> fail, not skip). Delete `$TempHome` in `finally`.
2. **Isolation checked before mutation**:
   - Pre-create `$TempHome\AppData\Local` and `\Roaming` (verified: overridden `USERPROFILE` resolves to pre-existing AppData on 5.1 and 7.7).
   - Fixture preflight before any `Register-SecretVault`: Windows -> `[Environment]::GetFolderPath('LocalApplicationData')` non-empty and under `PUBLICTEST_HOME`; non-Windows -> `$env:HOME` equals it. Normalise with `[IO.Path]::GetFullPath` and a directory-boundary-aware prefix check. On failure emit `{Isolated=$false; Reason=...}` and exit.
   - Test file: each `It` guards with `Set-ItResult -Skipped -Because $Reason` when not isolated. In CI (`$env:CI`), not-isolated fails instead of skipping.
   - New test: fixture run with a deliberately non-matching `PUBLICTEST_HOME` reports `Isolated=$false` and never creates a registry file (assert no `vaultinfo*` anywhere under the temp home, echo log absent).
3. **CI**:
   - Matrix entries each carry `shell`: ubuntu/pwsh, windows/pwsh, windows/powershell (5.1). Job `defaults.run.shell: ${{ matrix.shell }}`; remove per-step `shell: pwsh`.
   - First step prints `$PSVersionTable.PSEdition/PSVersion`; 5.1 leg asserts `Desktop`.
   - Keep Pester `-MinimumVersion 5.2.0 -MaximumVersion 5.99.99 -SkipPublisherCheck`.
   - Baseline leg (pspas `7.0.242`) installs exact `-RequiredVersion` SecretManagement 1.1.2 and CredentialRetriever 4.0.0; `latest` legs install latest.

### WP-D Docs & devcontainer — `README.md` (preserve CRLF), `.devcontainer/*`
- README: l.93 `-VaultName` -> `-Vault`; l.118 remove "Omit `-Name`..."; document accepted boolean values (l.53); document ClientPath behaviour and the shared-runspace/global-file residual (l.31/39); replace the "existing PASSession will be used" REST statement with a clear known-limitation note.
- Dockerfile: `FROM mcr.microsoft.com/devcontainers/base:bookworm`, no `RUN pwsh` (pwsh not present until features install); drop `library-scripts/common-debian.sh`.
- devcontainer.json: `build.dockerfile`; feature `ghcr.io/devcontainers/features/powershell:2`; `postCreateCommand` installs SecretManagement 1.1.2+, psPAS 7.0.242+, CredentialRetriever 4.0.0+, Pester 5.x (no prerelease); `customizations.vscode.extensions: ["ms-vscode.powershell"]`; remove deprecated `settings`/`terminal.integrated.shell.linux`.

### Orchestrator (after WPs)
- `CHANGELOG.md`: add `## [Unreleased]` (Fixed / Security / Changed / CI). No version bump.
- Save this plan to `docs/plan-ps51-ps7-fixes.md` (user's global CLAUDE.md rule).
- One commit per WP on `aaearon/mahimahi`; no push/PR until asked.

## Verification
- Each WP: failing test first (red), implement, green.
- Full suite in both shells from this worktree (psPAS >=7.0.242 on module path):
  `$c=New-PesterConfiguration; $c.Run.Path='./SecretManagement.CyberArk/Tests'; $c.Run.Exit=$true; Invoke-Pester -Configuration $c` via `powershell.exe -NoProfile` and `pwsh -NoProfile`.
  Expect all green; PublicCmdlets runs (not skipped) on both. Snapshot `%LOCALAPPDATA%\Microsoft\PowerShell\secretmanagement` before/after: unchanged.
- PSScriptAnalyzer compat rules (5.1 + 7.x profiles) on module: 0 findings.
- Manual: import root module, `Get-Command Get-Secret` -> SecretManagement.
- Devcontainer: `devcontainer build` if the CLI/Docker are available; otherwise report unverified.
- CI: after user approves push, confirm all matrix legs incl. Desktop 5.1 run green.
