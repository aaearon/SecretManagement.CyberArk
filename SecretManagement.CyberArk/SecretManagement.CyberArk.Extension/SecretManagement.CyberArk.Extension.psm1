function Get-Secret {
    [CmdletBinding()]
    param (
        [string] $Name,
        [string] $VaultName,
        [hashtable] $AdditionalParameters,
        [Parameter(ValueFromPipeline = $true)]
        [object] $PASAccount
    )

    switch ($AdditionalParameters.ConnectionType) {
        'CredentialProvider' {
            $Credential = Invoke-GetAIMCredential -Name $Name -AdditionalParameters $AdditionalParameters
            if ($null -ne $Credential) {
                $Credential = ConvertTo-ProviderCredential -Result $Credential -SecretProperty 'Password' -Name $Name
                if ($null -eq $Credential) { return }
            }
        }
        'CentralCredentialProvider' {
            $Credential = Invoke-GetCCPCredential -Name $Name -AdditionalParameters $AdditionalParameters
            if ($null -ne $Credential) {
                $Credential = ConvertTo-ProviderCredential -Result $Credential -SecretProperty 'Content' -Name $Name
                if ($null -eq $Credential) { return }
            }
        }

        'REST' {
            $IsUse = $false
            if ($null -ne $AdditionalParameters.isUse) {
                try {
                    $IsUse = ConvertTo-VaultBoolean -Name 'isUse' -Value $AdditionalParameters.isUse
                } catch {
                    Write-Error $_.Exception.Message
                    return
                }
            }

            $Credential = Invoke-VaultRestOperation -VaultName $VaultName -AdditionalParameters $AdditionalParameters -Operation {
                if ($PASAccount) {
                    $VaultSafe = Get-CaseInsensitiveValue -Table $AdditionalParameters -Key 'safeName'
                    try {
                        $Account = Get-PASAccount -id $PASAccount.Id
                    } catch {
                        Write-RestError $_ "Failed to look up account '$Name'"
                        return
                    }
                    if ($VaultSafe -and -not ($Account.safeName -ieq $VaultSafe)) {
                        Write-Error "Account '$Name' is not in the vault's safe '$VaultSafe'. Not retrieving the password."
                        return
                    }
                } else {
                    $VaultSafe = Get-CaseInsensitiveValue -Table $AdditionalParameters -Key 'safeName'

                    try {
                        $results = @(Find-AccountByName -Name $Name -SafeName $VaultSafe)
                    } catch {
                        Write-RestError $_ "Failed to look up account '$Name'"
                        return
                    }

                    if ($results.Count -eq 0) {
                        return $null
                    }
                    if ($results.Count -gt 1) {
                        $message = "Found $($results.Count) accounts named '$Name'. Use a unique name or the PASAccount parameter."
                        Write-Error $message
                        return
                    }
                    $Account = $results[0]
                }

                # Passing the known user name stops psPAS from requesting the account again after the retrieval
                $GetPASAccountPasswordParameters = @{
                    AccountId = $Account.Id
                    UserName  = "$($Account.userName)"
                }
                if ($AdditionalParameters.Reason) { $GetPASAccountPasswordParameters.Add('Reason', $AdditionalParameters.Reason) }
                if ($AdditionalParameters.TicketingSystem) { $GetPASAccountPasswordParameters.Add('TicketingSystem', $AdditionalParameters.TicketingSystem) }
                if ($AdditionalParameters.TicketId) { $GetPASAccountPasswordParameters.Add('TicketId', $AdditionalParameters.TicketId) }
                if ($AdditionalParameters.Version) { $GetPASAccountPasswordParameters.Add('Version', $AdditionalParameters.Version) }
                if ($AdditionalParameters.ActionType) { $GetPASAccountPasswordParameters.Add('ActionType', $AdditionalParameters.ActionType) }
                if ($IsUse) { $GetPASAccountPasswordParameters.Add('isUse', $true) }
                if ($AdditionalParameters.Machine) { $GetPASAccountPasswordParameters.Add('Machine', $AdditionalParameters.Machine) }

                try {
                    $AccountSecret = Get-PASAccountPassword @GetPASAccountPasswordParameters
                    New-Object -TypeName System.Management.Automation.PSCredential -ArgumentList $Account.userName, $AccountSecret.ToSecureString()
                } catch {
                    Write-RestError $_ "Failed to retrieve the password for account '$Name'" -SideEffect
                    return
                }
            }
            if ($null -eq $Credential) { return }
        }

        default {
            Write-Error "ConnectionType $($AdditionalParameters.ConnectionType) is not supported"
            return
        }
    }

    return $Credential
}

function ConvertTo-ProviderCredential {
    # Validates a Get-AIMCredential/Get-CCPCredential result and converts it. Never reports secret values.
    param ($Result, [string] $SecretProperty, [string] $Name)

    if ([string]::IsNullOrEmpty("$($Result.UserName)")) {
        Write-Error "The provider returned no UserName for '$Name'; cannot build a credential."
        return
    }
    if ([string]::IsNullOrEmpty("$($Result.$SecretProperty)")) {
        Write-Error "The provider returned an empty $SecretProperty for '$Name'; cannot build a credential."
        return
    }
    try {
        return $Result.ToCredential()
    } catch {
        Write-Error "Failed to build a credential for '$Name': $($_.Exception.Message)"
        return
    }
}

function Get-SecretInfo {
    [CmdletBinding()]
    param (
        [string] $Filter,
        [string] $VaultName,
        [hashtable] $AdditionalParameters
    )

    if ([string]::IsNullOrEmpty($Filter)) { $Filter = '*' }
    $VerboseOn = [bool]$AdditionalParameters.Verbose

    # Non-secret, useful fields only. Anything else (secrets, nested objects) is never copied into metadata.
    $ProviderKeys = @('Name', 'UserName', 'Address', 'Safe', 'Folder', 'PolicyID', 'DeviceType')
    $RestKeys = @('id', 'name', 'userName', 'address', 'safeName', 'platformId', 'secretType', 'createdTime')
    $SecretDataType = [Microsoft.PowerShell.SecretManagement.SecretType]::PSCredential

    switch ($AdditionalParameters.ConnectionType) {
        { $_ -in 'CredentialProvider', 'CentralCredentialProvider' } {
            if ([WildcardPattern]::ContainsWildcardCharacters($Filter)) {
                Write-Verbose "$($AdditionalParameters.ConnectionType) cannot enumerate secrets, so wildcard filter '$Filter' returns nothing. Specify the exact object name." -Verbose:$VerboseOn
                return
            }
            $Keys = $ProviderKeys
            if ($_ -eq 'CredentialProvider') {
                # Get-Secret looks up by UserName, so report that name (not the object Name) to keep it round-trippable
                $ReportLookupName = $true
                $results = Invoke-GetAIMCredential -Name $Filter -AdditionalParameters $AdditionalParameters
            } else {
                $results = Invoke-GetCCPCredential -Name $Filter -AdditionalParameters $AdditionalParameters
            }
        }
        'REST' {
            $Keys = $RestKeys
            $results = @(Invoke-VaultRestOperation -VaultName $VaultName -AdditionalParameters $AdditionalParameters -Operation {
                # Same lookup as Get-Secret, with the real wildcard match applied locally
                $VaultSafe = Get-CaseInsensitiveValue -Table $AdditionalParameters -Key 'safeName'
                try {
                    $Found = @(Find-AccountByName -Name $Filter -SafeName $VaultSafe -Wildcard)
                } catch {
                    Write-RestError $_ "Failed to look up accounts matching '$Filter'"
                    return
                }
                $Found
            })
        }
        Default {
            Write-Error "ConnectionType $($AdditionalParameters.ConnectionType) is not supported"
            return
        }
    }

    $Secrets = New-Object System.Collections.Generic.List[System.Object]

    foreach ($Account in $results) {
        $Metadata = [Ordered]@{}
        foreach ($Key in $Keys) {
            $Property = $Account.psobject.Properties[$Key]
            if ($null -eq $Property) { continue }
            $Value = ConvertTo-SecretMetadataValue -Key $Key -Value $Property.Value
            if ($null -ne $Value) { $Metadata[$Key] = $Value }
        }

        $SecretName = if ($ReportLookupName -or -not $Account.name) { $Filter } else { "$($Account.name)" }
        $SecretInfo = [Microsoft.PowerShell.SecretManagement.SecretInformation]::new(
            $SecretName, # Name of secret
            $SecretDataType, # Secret data type [Microsoft.PowerShell.SecretManagement.SecretType]
            $VaultName, # Name of vault
            $Metadata)  # Optional Metadata parameter)

        $Secrets.Add($SecretInfo)
    }

    # SecretManagement needs unique names per vault, and Get-Secret rejects a name that matches several accounts
    # (CyberArk names are unique per safe only), so such names are left out with one warning.
    $Groups = @($Secrets | Group-Object -Property Name)
    $Duplicates = @($Groups | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name })
    if ($Duplicates.Count -gt 0) {
        Write-Warning "Vault '$VaultName': left out names that match more than one account: $($Duplicates -join ', '). Set the 'safeName' vault parameter to scope the vault to one safe."
    }
    return @($Groups | Where-Object { $_.Count -eq 1 } | ForEach-Object { $_.Group[0] })
}

function ConvertTo-SecretMetadataValue {
    # SecretManagement metadata supports string, int and DateTime only.
    param ([string] $Key, $Value)

    if ($null -eq $Value) { return $null }
    if ($Key -eq 'createdTime' -and $Value -isnot [datetime]) {
        # psPAS leaves REST times as Unix epoch seconds (milliseconds above 1e11); anything else is dropped, never thrown on
        if ($Value -isnot [int] -and $Value -isnot [long] -and $Value -isnot [double] -and $Value -isnot [decimal]) { return $null }
        try {
            if ([math]::Abs([double]$Value) -gt 1e11) {
                return [DateTimeOffset]::FromUnixTimeMilliseconds([long]$Value).UtcDateTime
            }
            return [DateTimeOffset]::FromUnixTimeSeconds([long]$Value).UtcDateTime
        } catch {
            return $null
        }
    }
    if ($Value -is [string] -or $Value -is [datetime]) { return $Value }
    if ($Value -is [int]) { return $Value }
    if ($Value -is [long] -or $Value -is [int16] -or $Value -is [byte]) {
        if ($Value -ge [int]::MinValue -and $Value -le [int]::MaxValue) { return [int]$Value }
        return "$Value"
    }
    return $null
}

function Remove-Secret {
    [CmdletBinding()]
    param (
        [string] $Name,
        [string] $VaultName,
        [hashtable] $AdditionalParameters
    )

    switch ($AdditionalParameters.ConnectionType) {
        'CredentialProvider' {
            Write-Error 'Remove-Secret is not supported for Credential Provider'
            return
        }
        'CentralCredentialProvider' {
            Write-Error 'Remove-Secret is not supported for Central Credential Provider'
            return
        }
        'REST' {
            Invoke-VaultRestOperation -VaultName $VaultName -AdditionalParameters $AdditionalParameters -Operation {
                $VaultSafe = Get-CaseInsensitiveValue -Table $AdditionalParameters -Key 'safeName'
                try {
                    $results = @(Find-AccountByName -Name $Name -SafeName $VaultSafe)
                } catch {
                    Write-RestError $_ "Failed to look up account '$Name'"
                    return
                }

                if ($results.Count -eq 0) {
                    Write-Error "No account found with name $Name. Not deleting anything."
                    return
                } elseif ($results.Count -gt 1) {
                    Write-Error "Multiple accounts found with name $Name. Not deleting anything."
                    return
                }

                try {
                    Remove-PASAccount -id $results[0].Id
                } catch {
                    Write-RestError $_ "Failed to remove account '$Name'" -SideEffect
                    return
                }
            }
        }
        Default {
            Write-Error "ConnectionType $($AdditionalParameters.ConnectionType) is not supported"
            return
        }
    }
}

function Set-Secret {
    [CmdletBinding()]
    param (
        [string] $Name,
        [object] $Secret,
        [string] $VaultName,
        [hashtable] $AdditionalParameters,
        [hashtable] $Metadata
    )

    switch ($AdditionalParameters.ConnectionType) {
        'CredentialProvider' {
            Write-Error 'Set-Secret is not supported for Credential Provider'
            return
        }
        'CentralCredentialProvider' {
            Write-Error 'Set-Secret is not supported for Central Credential Provider'
            return
        }
        'REST' {
            $Known = 'SafeName', 'PlatformId', 'address', 'userName'
            $Resolved = @{}
            foreach ($Key in $Known) {
                $Value = Get-CaseInsensitiveValue -Table $Metadata -Key $Key
                if ($null -eq $Value) { $Value = Get-CaseInsensitiveValue -Table $AdditionalParameters -Key $Key }
                if ($null -ne $Value) { $Resolved[$Key] = $Value }
            }

            $PropertiesKey = 'platformAccountProperties'
            $PlatformProperties = $null
            foreach ($K in @($Metadata.psbase.Keys)) {
                if ($K -ieq $PropertiesKey) {
                    $PlatformProperties = Get-PlatformAccountProperties -Value $Metadata[$K]
                    if ($null -eq $PlatformProperties) { return }
                }
            }

            $Unknown = @($Metadata.psbase.Keys | Where-Object { $_ -notin $Known -and $_ -ine $PropertiesKey })
            if ($Unknown) {
                Write-Verbose "Ignoring unsupported Metadata keys: $($Unknown -join ', ')" -Verbose:($AdditionalParameters.Verbose -eq $true -or $VerbosePreference -eq 'Continue')
            }

            $Missing = @('SafeName', 'PlatformId' | Where-Object { -not $Resolved.ContainsKey($_) })
            if ($Missing) {
                Write-Error "SafeName and PlatformId are required (via -Metadata or VaultParameters); missing: $($Missing -join ', ')"
                return
            }

            # psPAS -secret takes a SecureString; accept what SecretManagement hands over (PSCredential from Get-Secret, string)
            $SecretValue = $Secret
            if ($Secret -is [pscredential]) {
                $SecretValue = $Secret.Password
                if (-not $Resolved.ContainsKey('userName') -and -not [string]::IsNullOrEmpty($Secret.UserName)) { $Resolved['userName'] = $Secret.UserName }
            } elseif ($Secret -is [string]) {
                $SecretValue = ConvertTo-SecureString -String $Secret -AsPlainText -Force
            } elseif ($null -ne $Secret -and $Secret -isnot [securestring]) {
                Write-Error "Set-Secret: unsupported secret type $($Secret.GetType().FullName) for REST; use a SecureString, string or PSCredential"
                return
            }

            Invoke-VaultRestOperation -VaultName $VaultName -AdditionalParameters $AdditionalParameters -Operation {
                # Set-Secret replaces an existing secret: look the name up exactly within the target safe
                if ($Name) {
                    $VaultSafe = Get-CaseInsensitiveValue -Table $AdditionalParameters -Key 'safeName'
                    try {
                        $results = @(Find-AccountByName -Name $Name -SafeName $Resolved.SafeName)
                        # SecretManagement checks -NoClobber with Get-Secret (vault safe scope, no Metadata), so only update
                        # the account Get-Secret resolves for this name; anything else would bypass that check
                        $InScope = $results.Count -eq 1 -and $VaultSafe -and ($VaultSafe -ieq $Resolved.SafeName)
                        if ($results.Count -eq 1 -and -not $InScope) {
                            $VaultResults = @(Find-AccountByName -Name $Name -SafeName $VaultSafe)
                            $InScope = $VaultResults.Count -eq 1 -and "$($VaultResults[0].id)" -eq "$($results[0].id)"
                        }
                    } catch {
                        Write-RestError $_ "Failed to look up account '$Name'" -Secret $SecretValue
                        return
                    }
                    if ($results.Count -gt 1) {
                        Write-Error "Found $($results.Count) accounts named '$Name' in safe '$($Resolved.SafeName)'. Not adding or updating anything."
                        return
                    }
                    if ($results.Count -eq 1) {
                        if (-not $InScope) {
                            Write-Error "An account named '$Name' already exists in safe '$($Resolved.SafeName)' outside this vault's lookup scope. Not adding or updating anything."
                            return
                        }
                        # Supplied platform account properties are updated first, so a rejected property leaves the secret
                        # unchanged. Then only the stored secret is updated (in the Vault, no CPM); other account properties
                        # (address, userName, ...) are left unchanged.
                        if ($null -ne $PlatformProperties -and $PlatformProperties.psbase.Count -gt 0) {
                            $Operations = @(Get-PlatformPropertyOperations -Properties $PlatformProperties -Account $results[0])
                            try {
                                $null = Set-PASAccount -AccountID $results[0].id -operations $Operations
                            } catch {
                                Write-RestError $_ "Failed to update the platform account properties of account '$Name'; its secret was not updated" -Secret $SecretValue -SideEffect
                                return
                            }
                        }
                        $UpdateMessage = "Failed to update the secret of account '$Name'"
                        if ($null -ne $PlatformProperties -and $PlatformProperties.psbase.Count -gt 0) { $UpdateMessage += ' (its platform account properties were updated)' }
                        try {
                            $null = Invoke-PASCPMOperation -AccountID $results[0].id -ChangeTask -NewCredentials $SecretValue
                        } catch {
                            Write-RestError $_ $UpdateMessage -Secret $SecretValue -SideEffect
                        }
                        return
                    }
                }

                $AddPASAccountParameters = @{
                    SafeName   = $Resolved.SafeName
                    PlatformId = $Resolved.PlatformId
                }
                if ($Name) { $AddPASAccountParameters.Add('name', $Name) }
                if ($Resolved.ContainsKey('userName')) { $AddPASAccountParameters.Add('userName', $Resolved.userName) }
                if ($Resolved.ContainsKey('address')) { $AddPASAccountParameters.Add('address', $Resolved.address) }
                if ($SecretValue) { $AddPASAccountParameters.Add('secret', $SecretValue) }
                if ($null -ne $PlatformProperties -and $PlatformProperties.psbase.Count -gt 0) { $AddPASAccountParameters.Add('platformAccountProperties', $PlatformProperties) }

                try {
                    $null = Add-PASAccount @AddPASAccountParameters
                } catch {
                    Write-RestError $_ "Failed to add account '$Name'" -Secret $SecretValue -SideEffect
                    return
                }
            }
        }
        Default {
            Write-Error "ConnectionType $($AdditionalParameters.ConnectionType) is not supported"
            return
        }
    }
}

function Find-AccountByName {
    # Name lookup within an optional safe scope, used by every REST name lookup. Exact (case-insensitive -eq) by default,
    # -Wildcard matches with -like (a plain name is still matched exactly). Throws on lookup failure.
    # CyberArk -search is word/field based and can miss an exact name (e.g. '10.150.5.230-root2'), so when the search
    # yields no match the safe (or, without a safe, every account) is listed and matched client-side.
    param ([string] $Name, [string] $SafeName, [switch] $Wildcard)
    # A pattern with wildcard characters or escapes is always matched against the listing: a search for one of its
    # fragments can return only some of the matching accounts. A plain name is searched first.
    $Wildcard = $Wildcard -and $Name -match '[*?\[\]`]'
    $Match = if ($Wildcard) { { $_.name -like $Name } } else { { $_.name -eq $Name } }
    $ListParameters = @{}
    if ($SafeName) { $ListParameters.safeName = $SafeName }
    if (-not $Wildcard) {
        $Found = @(Get-PASAccount @ListParameters -search $Name | Where-Object $Match | Select-AccountInVaultSafe -SafeName $SafeName)
        if ($Found.Count -gt 0) { return $Found }
    }
    Get-PASAccount @ListParameters | Where-Object $Match | Select-AccountInVaultSafe -SafeName $SafeName
}

function Get-PlatformAccountProperties {
    # Validates the Set-Secret Metadata 'platformAccountProperties' container: a hashtable of property name to string,
    # int or bool. Returns a copy (caller's key spelling kept), or writes an error naming the key (never the value) and
    # returns $null.
    param ($Value)
    if ($Value -isnot [System.Collections.IDictionary]) {
        Write-Error "Set-Secret: Metadata 'platformAccountProperties' must be a hashtable of platform account property names to values."
        return $null
    }
    $Properties = @{}
    foreach ($Key in @($Value.psbase.Keys)) {
        $Item = $Value[$Key]
        if ($Item -isnot [string] -and $Item -isnot [int] -and $Item -isnot [long] -and $Item -isnot [bool]) {
            Write-Error "Set-Secret: platform account property '$Key' must be a string, int or bool value."
            return $null
        }
        if ($Properties.ContainsKey("$Key")) {
            Write-Error "Set-Secret: platform account property '$Key' is given more than once."
            return $null
        }
        $Properties["$Key"] = $Item
    }
    return $Properties
}

function Get-PlatformPropertyOperations {
    # JSON-patch operations for Set-PASAccount: 'replace' for a property the account already has (its own spelling, as
    # replace requires an existing target), 'add' for a new one.
    param ([hashtable] $Properties, $Account)
    $Existing = @()
    if ($null -ne $Account.platformAccountProperties) {
        $Existing = @($Account.platformAccountProperties.psobject.Properties | ForEach-Object Name)
        if ($Account.platformAccountProperties -is [System.Collections.IDictionary]) { $Existing = @($Account.platformAccountProperties.psbase.Keys) }
    }
    foreach ($Key in @($Properties.psbase.Keys)) {
        $Match = @($Existing | Where-Object { $_ -ieq $Key })
        if ($Match) {
            @{ op = 'replace'; path = "/platformAccountProperties/$($Match[0])"; value = $Properties[$Key] }
        } else {
            @{ op = 'add'; path = "/platformAccountProperties/$Key"; value = $Properties[$Key] }
        }
    }
}

function ConvertFrom-JsonEscape {
    # Decodes JSON string escapes (\uXXXX, \" \\ \/ \b \f \n \r \t) in one left-to-right pass, so a decoded character
    # (for example a backslash from \) is never re-interpreted as part of another escape. Anything else is kept.
    param ([string] $Text)
    [regex]::Replace($Text, '\\(?:u([0-9a-fA-F]{4})|(["\\/bfnrt]))', {
            param($M)
            if ($M.Groups[1].Success) { return [string][char][Convert]::ToInt32($M.Groups[1].Value, 16) }
            switch -CaseSensitive ($M.Groups[2].Value) { 'b' { "`b" } 'f' { "`f" } 'n' { "`n" } 'r' { "`r" } 't' { "`t" } default { $_ } }
        })
}

function Test-SecretExposure {
    # True when the raw $Text could expose $Plain. $Text is inspected before any formatting, as is and in canonical
    # forms: repeatedly (up to 4 rounds, chained) URL-decoded, HTML-decoded (named, numeric and hex entities) and
    # JSON-unescaped, each also with all whitespace removed. Every form is searched, ignoring case, for every fragment
    # of at least 6 characters (the whole value when shorter) of $Plain and of $Plain without whitespace, and for the
    # whole value URL-, HTML-, JSON- or base64-encoded (UTF-8, UTF-16). Fails closed: any error means exposed.
    param ([string] $Text, [string] $Plain)
    if ([string]::IsNullOrEmpty($Text) -or [string]::IsNullOrEmpty($Plain)) { return $false }
    try {
        $Forms = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $null = $Forms.Add($Text)
        $Pending = @($Text)
        for ($Round = 0; $Round -lt 4 -and $Pending.Count -gt 0; $Round++) {
            $Next = @()
            foreach ($Form in $Pending) {
                $Decoded = @(
                    [uri]::UnescapeDataString($Form)
                    [System.Net.WebUtility]::UrlDecode($Form)
                    [System.Net.WebUtility]::HtmlDecode($Form)
                    (ConvertFrom-JsonEscape -Text $Form)
                )
                foreach ($D in $Decoded) { if ($Forms.Add("$D")) { $Next += "$D" } }
            }
            $Pending = $Next
        }
        $Haystacks = @($Forms) + @($Forms | ForEach-Object { $_ -replace '\s+', '' })

        $Whole = @(
            [uri]::EscapeDataString($Plain)
            [System.Net.WebUtility]::UrlEncode($Plain)
            [System.Net.WebUtility]::HtmlEncode($Plain)
            (ConvertTo-Json $Plain -Compress).Trim('"')
            [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Plain))
            [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Plain))
        )
        $Fragments = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($Needle in @($Plain, ($Plain -replace '\s+', ''))) {
            if ([string]::IsNullOrEmpty($Needle)) { continue }
            $Window = [math]::Min($Needle.Length, 6)
            for ($i = 0; $i -le $Needle.Length - $Window; $i++) { $null = $Fragments.Add($Needle.Substring($i, $Window)) }
        }
        foreach ($Haystack in $Haystacks) {
            foreach ($Needle in @($Whole) + @($Fragments)) {
                if ($Haystack.IndexOf($Needle, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
            }
        }
    } catch {
        return $true
    }
    return $false
}

function Get-RestErrorDetail {
    # Formats a psPAS error as ": <CyberArk message> (HTTP <status>, <ErrorCode>)". psPAS throws the CyberArk
    # ErrorMessage as "[status] message" and sets the error id to "<ErrorCode(s)>,<function>". When $Secret is given and
    # the message exposes it (see Test-SecretExposure), the message is withheld; status and codes are kept, with the
    # plaintext of $Secret redacted from them as defence in depth.
    param ($ErrorRecord, [securestring] $Secret)
    $Plain = $null
    if ($null -ne $Secret -and $Secret.Length -gt 0) { $Plain = [System.Net.NetworkCredential]::new('', $Secret).Password }
    # The raw message is inspected before any formatting, so normalisation cannot hide the secret
    $Raw = "$($ErrorRecord.Exception.Message)"
    $Text = ($Raw -replace '^\s*\[\d{3}\]\s*', '' -replace '\s+', ' ').Trim()
    if ($Plain -and (Test-SecretExposure -Text $Raw -Plain $Plain)) {
        $Text = '(error message withheld)'
    } elseif ($Text.Length -gt 500) {
        $Text = $Text.Substring(0, 500) + '...'
    }
    $Text = $Text.TrimEnd('.')
    $Parts = @()
    $Status = $null
    foreach ($Ex in @($ErrorRecord.Exception, $ErrorRecord.TargetObject.Exception)) {
        $Code = $null
        try { $Code = $Ex.Response.StatusCode.value__ } catch { $Code = $null }
        if ($Code) { $Status = [int]$Code; break }
    }
    if (-not $Status -and "$($ErrorRecord.Exception.Message)" -match '^\[(\d{3})\]') { $Status = [int]$Matches[1] }
    if ($Status) { $Parts += "HTTP $Status" }
    # psPAS sets the id to "<CyberArk ErrorCode(s)>,<function>"; a plain throw uses its message as the id, so skip that
    $Codes = @()
    $Id = "$($ErrorRecord.FullyQualifiedErrorId)"
    if ($Id -ne "$($ErrorRecord.Exception.Message)") {
        $Codes = @($Id -split ',' | Where-Object { $_ -cmatch '^[A-Z]{2,10}\d{2,6}[A-Z]$' } | Select-Object -Unique)
    }
    if ($Codes) { $Parts += $Codes -join ',' }
    $Detail = ''
    if ($Parts) { $Detail = " ($($Parts -join ', '))" }
    if ($Plain) { $Detail = $Detail.Replace($Plain, '[REDACTED]') }
    if ($Text) { $Detail = ": $Text.$Detail" } else { $Detail = "$Detail." }
    return $Detail
}

function Select-AccountInVaultSafe {
    # Enforces the vault's SafeName scope client-side too, so it holds even if the server-side filter does not.
    param ([Parameter(ValueFromPipeline)] $Account, [string] $SafeName)
    process {
        if ([string]::IsNullOrEmpty($SafeName) -or $Account.safeName -ieq $SafeName) { $Account }
    }
}

function ConvertTo-VaultBoolean {
    # Strictly parses a vault boolean: [bool], integer 0/1, or string true/false/1/0 (trimmed, case-insensitive).
    # Anything else throws, naming the parameter but not the value.
    param ([string] $Name, [object] $Value)

    if ($Value -is [bool]) { return $Value }
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [int16] -or $Value -is [byte]) {
        if ($Value -eq 1) { return $true }
        if ($Value -eq 0) { return $false }
    } elseif ($Value -is [string]) {
        switch ($Value.Trim()) {
            { $_ -in 'true', '1' } { return $true }
            { $_ -in 'false', '0' } { return $false }
        }
    }
    throw "Vault parameter '$Name' must be a boolean: true, false, 1 or 0."
}

function Get-CaseInsensitiveValue {
    # Returns the first non-empty value whose key equals $Key ignoring case, else $null.
    param ([hashtable] $Table, [string] $Key)
    foreach ($K in @($Table.psbase.Keys)) {
        if ($K -ieq $Key -and -not [string]::IsNullOrEmpty("$($Table[$K])")) { return $Table[$K] }
    }
    return $null
}

function Test-SecretVault {
    [CmdletBinding()]
    param (
        [Parameter(ValueFromPipelineByPropertyName)]
        [string] $VaultName,
        [Parameter(ValueFromPipelineByPropertyName)]
        [hashtable] $AdditionalParameters
    )

    switch ($AdditionalParameters.ConnectionType) {
        'CredentialProvider' {
            if (-not $AdditionalParameters.AppID) { Write-Error 'CredentialProvider vault parameter AppID is missing'; return $false }
            if (-not (Get-Command -Name Get-AIMCredential -ErrorAction SilentlyContinue)) { Write-Error 'Get-AIMCredential command not found'; return $false }
            return $true
        }
        'CentralCredentialProvider' {
            if (-not $AdditionalParameters.AppID) { Write-Error 'CentralCredentialProvider vault parameter AppID is missing'; return $false }
            if (-not $AdditionalParameters.URL) { Write-Error 'CentralCredentialProvider vault parameter URL is missing'; return $false }
            if (-not (Get-Command -Name Get-CCPCredential -ErrorAction SilentlyContinue)) { Write-Error 'Get-CCPCredential command not found'; return $false }
            return $true
        }
        'REST' {
            try {
                $Config = Get-RestAuthConfig -AdditionalParameters $AdditionalParameters
            } catch {
                Write-Error $_.Exception.Message
                return $false
            }
            if ($null -eq $Config) { return (Test-PASSession) }
            if ($Config.AuthType -eq 'ServiceUser' -and -not (Test-PASLoggedOnUserCloudSupport)) {
                Write-Error "Test-SecretVault for AuthType ServiceUser needs psPAS 8.0.0 or later: Get-PASLoggedOnUser in older psPAS supports only self-hosted PVWA. Get-Secret and the other operations do not need it."
                return $false
            }
            # A small authenticated read-only call under the vault's own session (Windows logs in if needed)
            $Result = @(Invoke-VaultRestOperation -VaultName $VaultName -AdditionalParameters $AdditionalParameters -Operation {
                try {
                    $null = Get-PASLoggedOnUser -ErrorAction Stop
                } catch {
                    Write-RestError $_ "Failed to verify the CyberArk session of vault '$VaultName'"
                    return
                }
                $true
            })
            return ($Result.Count -eq 1 -and $Result[0] -eq $true)
        }
        Default {
            Write-Error "ConnectionType $($AdditionalParameters.ConnectionType) is not supported"
            return $false
        }
    }
}

# REST sessions owned by this extension, per registered vault name: @{ Fingerprint; Session }. Only psPAS session
# snapshots are kept, never login credentials. Never output or log these.
$script:VaultSessions = @{}
$script:ManagedSession = $false
$script:SessionInvalidRaised = $false
$script:SessionInvalidSideEffect = $false

function Unlock-SecretVault {
    [CmdletBinding()]
    param (
        [SecureString] $Password,
        [string] $VaultName,
        [hashtable] $AdditionalParameters
    )

    # A failed unlock, including one rejected for invalid configuration, must not leave an earlier session usable
    $script:VaultSessions.Remove($VaultName)
    if ($AdditionalParameters.ConnectionType -ne 'REST') { throw 'Unlock-SecretVault is only supported for ConnectionType REST.' }
    $Config = Get-RestAuthConfig -AdditionalParameters $AdditionalParameters
    if ($null -eq $Config) { throw "Unlock-SecretVault requires the vault parameter 'BaseURI', or AuthType ServiceUser for Privilege Cloud." }

    try {
        $Session = New-VaultRestSession -Config $Config -Password $Password
    } catch {
        throw "Failed to unlock vault '$VaultName': $($_.Exception.Message)"
    }
    Set-VaultSession -VaultName $VaultName -Config $Config -Session $Session
}

function Unregister-SecretVault {
    [CmdletBinding()]
    param (
        [string] $VaultName,
        [hashtable] $AdditionalParameters
    )

    $script:VaultSessions.Remove($VaultName)
    Clear-IdentityCommandState
}

function Get-RestAuthConfig {
    # Validated REST authentication settings, or $null without BaseURI and without AuthType ServiceUser (the ambient
    # psPAS session is used then). Throws on invalid configuration, naming the parameter but not secret values.
    param ([hashtable] $AdditionalParameters)

    $AuthType = Get-CaseInsensitiveValue -Table $AdditionalParameters -Key 'AuthType'
    $CloudKeys = 'TenantSubdomain', 'IdentityTenantURL', 'PrivilegeCloudURL'
    $Cloud = @{}
    foreach ($Key in $CloudKeys) { $Cloud[$Key] = Get-CaseInsensitiveValue -Table $AdditionalParameters -Key $Key }
    $BaseURI = Get-CaseInsensitiveValue -Table $AdditionalParameters -Key 'BaseURI'
    if ("$AuthType" -ieq 'ServiceUser') {
        return (Get-ServiceUserAuthConfig -AdditionalParameters $AdditionalParameters -Cloud $Cloud -BaseURI $BaseURI)
    }
    if (@($CloudKeys | Where-Object { $null -ne $Cloud[$_] }).Count -gt 0) {
        throw "Vault parameters 'TenantSubdomain', 'IdentityTenantURL' and 'PrivilegeCloudURL' are only used with AuthType ServiceUser."
    }

    if ($null -eq $BaseURI) { return $null }
    $Uri = $null
    if (-not [Uri]::TryCreate("$BaseURI", [UriKind]::Absolute, [ref] $Uri) -or $Uri.Scheme -ne 'https') {
        throw "Vault parameter 'BaseURI' must be an absolute https:// address."
    }

    if ($null -eq $AuthType) { $AuthType = 'CyberArk' }
    $AuthType = 'CyberArk', 'LDAP', 'Windows' | Where-Object { $_ -ieq "$AuthType" }
    if (-not $AuthType) { throw "Vault parameter 'AuthType' must be CyberArk, LDAP, Windows or ServiceUser." }

    $AuthUserName = Get-CaseInsensitiveValue -Table $AdditionalParameters -Key 'AuthUserName'
    if ($AuthType -ne 'Windows' -and $null -eq $AuthUserName) { throw "Vault parameter 'AuthUserName' is required for AuthType $AuthType." }

    Assert-NoCertificateBypass -AdditionalParameters $AdditionalParameters -Mode "'BaseURI'"

    $Config = [PSCustomObject]@{
        BaseURI      = "$BaseURI".TrimEnd('/')
        AuthType     = $AuthType
        AuthUserName = if ($AuthType -eq 'Windows') { $null } else { "$AuthUserName" }
        PVWAAppName  = Get-CaseInsensitiveValue -Table $AdditionalParameters -Key 'PVWAAppName'
        Fingerprint  = $null
    }
    # A session belongs to this exact configuration; any change makes the vault locked again. Only scheme and host are
    # case-insensitive; path, PVWAAppName and AuthUserName keep their case. JSON keeps the parts unambiguous.
    $Config.Fingerprint = ConvertTo-Json -Compress -InputObject @(
        (Get-UriFingerprintPart -Uri $Uri) + @($Config.AuthType, $Config.AuthUserName, "$($Config.PVWAAppName)")
    )
    $Config
}

function Get-ServiceUserAuthConfig {
    # Privilege Cloud (Shared Services) login with an Identity service user: TenantSubdomain, or IdentityTenantURL and
    # PrivilegeCloudURL. BaseURI is not used; psPAS derives the Privilege Cloud address itself.
    param ([hashtable] $AdditionalParameters, [hashtable] $Cloud, $BaseURI)

    $Usage = "Set 'TenantSubdomain', or both 'IdentityTenantURL' and 'PrivilegeCloudURL'."
    if ($null -ne $BaseURI) { throw "Vault parameter 'BaseURI' is not used with AuthType ServiceUser. $Usage" }
    $HasUrl = $null -ne $Cloud.IdentityTenantURL -or $null -ne $Cloud.PrivilegeCloudURL
    if ($null -ne $Cloud.TenantSubdomain -and $HasUrl) { throw "AuthType ServiceUser takes either 'TenantSubdomain' or 'IdentityTenantURL' and 'PrivilegeCloudURL', not both." }
    if ($null -eq $Cloud.TenantSubdomain -and -not $HasUrl) { throw "AuthType ServiceUser needs the Privilege Cloud tenant. $Usage" }

    $AuthUserName = Get-CaseInsensitiveValue -Table $AdditionalParameters -Key 'AuthUserName'
    if ($null -eq $AuthUserName) { throw "Vault parameter 'AuthUserName' is required for AuthType ServiceUser." }
    Assert-NoCertificateBypass -AdditionalParameters $AdditionalParameters -Mode 'AuthType ServiceUser'

    $Config = [PSCustomObject]@{
        BaseURI           = $null
        AuthType          = 'ServiceUser'
        AuthUserName      = "$AuthUserName"
        PVWAAppName       = Get-CaseInsensitiveValue -Table $AdditionalParameters -Key 'PVWAAppName'
        TenantSubdomain   = $null
        IdentityTenantURL = $null
        PrivilegeCloudURL = $null
        Fingerprint       = $null
    }
    if ($null -ne $Cloud.TenantSubdomain) {
        if ("$($Cloud.TenantSubdomain)" -notmatch '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$') {
            throw "Vault parameter 'TenantSubdomain' must be the tenant subdomain only (the first label of <subdomain>.cyberark.cloud), not a URL."
        }
        $Config.TenantSubdomain = "$($Cloud.TenantSubdomain)"
        # DNS names are case-insensitive
        $Parts = @('Subdomain', $Config.TenantSubdomain.ToLowerInvariant())
    } else {
        $Parts = @('URL')
        foreach ($Key in 'IdentityTenantURL', 'PrivilegeCloudURL') {
            $Uri = $null
            if ($null -eq $Cloud[$Key] -or -not [Uri]::TryCreate("$($Cloud[$Key])", [UriKind]::Absolute, [ref] $Uri) -or $Uri.Scheme -ne 'https') {
                throw "Vault parameter '$Key' must be an absolute https:// address (AuthType ServiceUser needs both 'IdentityTenantURL' and 'PrivilegeCloudURL')."
            }
            $Config.$Key = "$($Cloud[$Key])".TrimEnd('/')
            $Parts += Get-UriFingerprintPart -Uri $Uri
        }
    }
    $Config.Fingerprint = ConvertTo-Json -Compress -InputObject @(
        @('ServiceUser') + $Parts + @($Config.AuthUserName, "$($Config.PVWAAppName)")
    )
    $Config
}

function Get-UriFingerprintPart {
    # Scheme and host lower-cased, port, path and query with their case kept
    param ([Uri] $Uri)
    @($Uri.Scheme.ToLowerInvariant(), $Uri.Host.ToLowerInvariant(), $Uri.Port, $Uri.PathAndQuery.TrimEnd('/'))
}

function Assert-NoCertificateBypass {
    # psPAS keeps certificate bypass outside its session (module state on PowerShell 7, process-wide policy on 5.1)
    # and Use-PASSession does not restore it, so it would leak into other vaults' requests
    param ([hashtable] $AdditionalParameters, [string] $Mode)
    $SkipValue = Get-CaseInsensitiveValue -Table $AdditionalParameters -Key 'SkipCertificateCheck'
    if ($null -ne $SkipValue -and (ConvertTo-VaultBoolean -Name 'SkipCertificateCheck' -Value $SkipValue)) {
        throw "Vault parameter 'SkipCertificateCheck' is not supported with ${Mode}: psPAS cannot scope certificate bypass to one vault. Trust the server certificate instead."
    }
}

function Clear-IdentityCommandState {
    # IdentityCommand keeps its last invocation (including the login PSCredential), results, errors and the token
    # WebSession in its module session. psPAS has already copied the WebSession it needs into its own session, so all
    # of IdentityCommand's session fields are cleared (every loaded instance, also one imported inside psPAS).
    foreach ($Module in @(Get-Module -Name IdentityCommand -All)) {
        & $Module {
            $Session = Get-Variable -Name ISPSSSession -Scope Script -ValueOnly -ErrorAction SilentlyContinue
            if ($Session -is [System.Collections.IDictionary]) {
                foreach ($Key in @($Session.Keys)) { $Session[$Key] = $null }
            }
        }
    }
}

function Test-IdentityCommandModule {
    # psPAS logs Privilege Cloud service users in through the IdentityCommand module (not a dependency of this module)
    [bool](Get-Module -Name IdentityCommand) -or [bool](Get-Module -ListAvailable -Name IdentityCommand)
}

function Test-PASLoggedOnUserCloudSupport {
    # psPAS 8.0.0 added the Gen2 Get-PASLoggedOnUser (/api/currentuser); before that it is self-hosted only
    $Command = Get-Command -Name Get-PASLoggedOnUser -ErrorAction SilentlyContinue
    $null -ne $Command -and $Command.Parameters.ContainsKey('UseGen1API')
}

function New-VaultRestSession {
    # Logs in with psPAS for one vault and returns a snapshot of the new session; the previous ambient psPAS session is
    # restored afterwards. Throws on failure.
    param ($Config, [SecureString] $Password)

    $Parameters = @{}
    if ($Config.AuthType -eq 'Windows') {
        # psPAS 'integrated' parameter set: logs on as the current identity; -type is not part of that set
        $Parameters.BaseURI = $Config.BaseURI
        $Parameters.UseDefaultCredentials = $true
    } else {
        if ($Config.AuthType -eq 'ServiceUser' -and -not (Test-IdentityCommandModule)) {
            throw 'AuthType ServiceUser needs the IdentityCommand module, which psPAS uses for Privilege Cloud logins. Install it with: Install-Module IdentityCommand'
        }
        if ($null -eq $Password) { throw 'A password is required.' }
        $Parameters.Credential = New-Object -TypeName System.Management.Automation.PSCredential -ArgumentList $Config.AuthUserName, $Password
        if ($Config.AuthType -eq 'ServiceUser') {
            # psPAS 'ISPSS-Subdomain-ServiceUser' / 'ISPSS-URL-ServiceUser' parameter sets
            $Parameters.ServiceUser = $true
            if ($Config.TenantSubdomain) {
                $Parameters.TenantSubdomain = $Config.TenantSubdomain
            } else {
                $Parameters.IdentityTenantURL = $Config.IdentityTenantURL
                $Parameters.PrivilegeCloudURL = $Config.PrivilegeCloudURL
            }
        } else {
            $Parameters.BaseURI = $Config.BaseURI
            $Parameters.type = $Config.AuthType
        }
    }
    if ($Config.PVWAAppName) { $Parameters.PVWAAppName = $Config.PVWAAppName }

    $Previous = Get-AmbientPASSession
    try {
        $null = New-PASSession @Parameters -ErrorAction Stop
        $Session = Get-PASSession -ErrorAction Stop
    } finally {
        $Parameters.Clear()
        if ($null -ne $Previous) { Use-PASSession -Session $Previous }
        if ($Config.AuthType -eq 'ServiceUser') { Clear-IdentityCommandState }
    }
    if ($null -eq $Session -or -not $Session.BaseURI) { throw 'psPAS returned no session after logging in.' }
    Remove-SessionResponseData -Session $Session
    $Session
}

function Get-AmbientPASSession {
    try { Get-PASSession -ErrorAction Stop } catch { $null }
}

function Remove-SessionResponseData {
    # psPAS keeps the last command, its results (possibly a retrieved password) and the last error in session state;
    # none of that is needed to reuse the session.
    param ($Session)
    foreach ($Key in 'LastCommand', 'LastCommandResults', 'LastError') {
        if ($Session -is [System.Collections.IDictionary]) {
            if ($Session.Contains($Key)) { $Session[$Key] = $null }
        } elseif ($null -ne $Session.PSObject.Properties[$Key]) {
            $Session.$Key = $null
        }
    }
}

function Set-VaultSession {
    param ([string] $VaultName, $Config, $Session)
    $script:VaultSessions[$VaultName] = @{ Fingerprint = $Config.Fingerprint; Session = $Session }
}

function Get-VaultSession {
    # The vault's own session for exactly this configuration, else $null. A session from another configuration is dropped.
    param ([string] $VaultName, $Config)
    $Entry = $script:VaultSessions[$VaultName]
    if ($null -eq $Entry) { return $null }
    if (-not [string]::Equals($Entry.Fingerprint, $Config.Fingerprint, [StringComparison]::Ordinal)) {
        $script:VaultSessions.Remove($VaultName)
        return $null
    }
    $Entry.Session
}

function Invoke-VaultRestOperation {
    # Runs a REST operation. Without BaseURI it uses the ambient psPAS session as before. With BaseURI it runs under
    # this vault's own session only (never the ambient or another vault's), recaptures that session afterwards and
    # restores the previous ambient session. Windows logs in when needed and re-authenticates once after a 401 from a
    # read-only call (lookup, listing, session check); a 401 from a call with side effects (password retrieval, add,
    # update, remove; Write-RestError -SideEffect) only invalidates the session. Password modes report a 401 as
    # "unlock again". The operation reports psPAS failures through Write-RestError.
    param ([string] $VaultName, [hashtable] $AdditionalParameters, [scriptblock] $Operation)

    # Local names are prefixed: $Operation runs in a child scope and reads the calling function's variables.
    try {
        $SmcaConfig = Get-RestAuthConfig -AdditionalParameters $AdditionalParameters
    } catch {
        Write-Error $_.Exception.Message
        return
    }
    if ($null -eq $SmcaConfig) {
        if (-not (Test-PASSession)) { return }
        & $Operation
        return
    }

    $SmcaUnlockHint = "Run Unlock-SecretVault -Name '$VaultName' to log in."
    for ($SmcaAttempt = 1; $SmcaAttempt -le 2; $SmcaAttempt++) {
        $SmcaSession = Get-VaultSession -VaultName $VaultName -Config $SmcaConfig
        if ($null -eq $SmcaSession) {
            if ($SmcaConfig.AuthType -ne 'Windows') {
                Write-Error "Vault '$VaultName' is locked. $SmcaUnlockHint"
                return
            }
            try {
                $SmcaSession = New-VaultRestSession -Config $SmcaConfig
            } catch {
                Write-Error "Failed to log in to CyberArk for vault '$VaultName': $($_.Exception.Message)"
                return
            }
            Set-VaultSession -VaultName $VaultName -Config $SmcaConfig -Session $SmcaSession
        }

        $SmcaPrevious = Get-AmbientPASSession
        $SmcaInvalid = $false
        $script:SessionInvalidRaised = $false
        $script:SessionInvalidSideEffect = $false
        $script:ManagedSession = $true
        try {
            Use-PASSession -Session $SmcaSession
            & $Operation
        } catch {
            if (-not $script:SessionInvalidRaised) { throw }
            $SmcaInvalid = $true
        } finally {
            $script:ManagedSession = $false
            if (-not $SmcaInvalid -and $script:VaultSessions.ContainsKey($VaultName)) {
                $SmcaUpdated = Get-AmbientPASSession
                if ($null -ne $SmcaUpdated -and $SmcaUpdated.BaseURI) {
                    Remove-SessionResponseData -Session $SmcaUpdated
                    $script:VaultSessions[$VaultName].Session = $SmcaUpdated
                }
            }
            if ($null -ne $SmcaPrevious) { Use-PASSession -Session $SmcaPrevious }
        }
        if (-not $SmcaInvalid) { return }

        $script:VaultSessions.Remove($VaultName)
        Clear-IdentityCommandState
        if ($SmcaConfig.AuthType -ne 'Windows') {
            Write-Error "The CyberArk session of vault '$VaultName' is no longer valid (it may have expired). Run Unlock-SecretVault -Name '$VaultName' again."
            return
        }
        if ($script:SessionInvalidSideEffect) {
            # Retrieving a password, adding, updating or removing is never repeated automatically
            Write-Error "CyberArk rejected the session of vault '$VaultName' (it may have expired) during an operation that is not repeated automatically. Run the command again to log in and retry."
            return
        }
    }
    Write-Error "CyberArk rejected the session of vault '$VaultName' again after logging in."
}

function Write-RestError {
    # Reports a failed psPAS call. Under a vault's own session a confirmed invalid session (HTTP 401) is raised to
    # Invoke-VaultRestOperation instead, which invalidates the session. The message carries the CyberArk error text,
    # HTTP status and error code (Get-RestErrorDetail); with -Secret a text exposing the secret is withheld.
    # -SideEffect marks a call that must not be retried after a 401.
    param ($ErrorRecord, [string] $Message, [securestring] $Secret, [switch] $SideEffect)
    if ($script:ManagedSession -and (Test-InvalidSessionError -ErrorRecord $ErrorRecord)) {
        $script:SessionInvalidRaised = $true
        $script:SessionInvalidSideEffect = [bool]$SideEffect
        throw 'The CyberArk session is no longer valid.'
    }
    Write-Error "$Message$(Get-RestErrorDetail -ErrorRecord $ErrorRecord -Secret $Secret)"
}

function Test-InvalidSessionError {
    # True only for HTTP 401: a status code on the web exception (psPAS keeps the original error as TargetObject) or
    # psPAS's "[401] ..." message. 403, network and server errors are not treated as an invalid session.
    param ($ErrorRecord)
    $Records = @($ErrorRecord)
    if ($ErrorRecord.TargetObject -is [System.Management.Automation.ErrorRecord]) { $Records += $ErrorRecord.TargetObject }
    foreach ($Record in $Records) {
        $Exception = $Record.Exception
        while ($null -ne $Exception) {
            $Response = $Exception.PSObject.Properties['Response']
            if ($null -ne $Response -and $null -ne $Response.Value) {
                try { if ([int] $Response.Value.StatusCode -eq 401) { return $true } } catch { $null = $_ }
            }
            $Exception = $Exception.InnerException
        }
        if ("$($Record.Exception.Message)" -match '^\s*\[401\]') { return $true }
    }
    return $false
}

function Test-PASSession {
    try {
        if (-not (Get-PASSession).BaseURI) { throw 'No active session' }
    } catch {
        Write-Error 'Failed to get PASSession. Run New-PASSession again.'
        return $false
    }
    return $true
}

function Invoke-GetCCPCredential {
    [CmdletBinding()]
    param (
        [string] $Name,
        [hashtable] $AdditionalParameters
    )

    # Vault-level, JSON-persistable Get-CCPCredential connection settings (CredentialRetriever 4.0.0).
    # Credential/Certificate cannot survive VaultParameters persistence; Safe/Folder/UserName/Address/Database/
    # PolicyID/Query/QueryFormat/Reason identify a secret; AsCredential/AsSecureString would change the return type.
    $AllowedKeys = @(
        'AppID', 'URL', 'SkipCertificateCheck', 'UseDefaultCredentials', 'CertificateThumbPrint',
        'WebServiceName', 'ConnectionTimeout', 'Method', 'FailRequestOnPasswordChange'
    )
    $SilentKeys = @('ConnectionType', 'Verbose')
    # Get-CCPCredential acts on a switch being bound, even as $false (UseDefaultCredentials would send OS credentials),
    # so switches are passed only when truthy.
    $SwitchKeys = @('SkipCertificateCheck', 'UseDefaultCredentials', 'FailRequestOnPasswordChange')

    $GetCCPCredentialParameters = @{}
    $IgnoredKeys = @()
    foreach ($Key in $AdditionalParameters.Keys) {
        if ($Key -in $AllowedKeys) {
            $CanonicalKey = $AllowedKeys | Where-Object { $_ -eq $Key }
            $Value = $AdditionalParameters[$Key]
            if ($CanonicalKey -in $SwitchKeys) {
                try {
                    $Value = ConvertTo-VaultBoolean -Name $CanonicalKey -Value $Value
                } catch {
                    Write-Error $_.Exception.Message
                    return
                }
                if (-not $Value) { continue }
            }
            $GetCCPCredentialParameters[$CanonicalKey] = $Value
        } elseif ($Key -notin $SilentKeys) {
            $IgnoredKeys += $Key
        }
    }
    if ($IgnoredKeys) {
        Write-Warning "Ignoring unsupported vault parameter(s) for CentralCredentialProvider: $($IgnoredKeys -join ', ')"
    }
    $GetCCPCredentialParameters.Add('Object', $Name)

    try {
        $Credential = Get-CCPCredential @GetCCPCredentialParameters -ErrorAction Stop
    } catch {
        Write-Error "Failed to retrieve '$Name' from the Central Credential Provider: $($_.Exception.Message)"
        return
    }
    return $Credential
}

function Invoke-GetAIMCredential {
    [CmdletBinding()]
    param (
        [string] $Name,
        [hashtable] $AdditionalParameters
    )

    if ($AdditionalParameters.ClientPath) {
        # Set-AIMConfiguration writes module state and $HOME\AIMConfiguration.xml, so only call it when the path changes
        try {
            if ((Get-AIMConfiguration -ErrorAction Stop).ClientPath -ne $AdditionalParameters.ClientPath) {
                Set-AIMConfiguration -ClientPath $AdditionalParameters.ClientPath -ErrorAction Stop
            }
        } catch {
            Write-Error "Failed to configure the Credential Provider ClientPath: $($_.Exception.Message)"
            return
        }
    }

    try {
        $GetAIMCredentialParameters = @{
            AppID    = $AdditionalParameters.AppID
            UserName = $Name
        }
        # Optional vault-level scope; Get-AIMCredential's parameter is named Safe
        if ($AdditionalParameters.SafeName) { $GetAIMCredentialParameters.Add('Safe', $AdditionalParameters.SafeName) }
        # UserName is always requested so a PSCredential can be built
        $RequiredProps = @($AdditionalParameters.RequiredProps) + 'UserName' | Where-Object { $_ } | Select-Object -Unique
        $GetAIMCredentialParameters.Add('RequiredProps', $RequiredProps)

        $Credential = Get-AIMCredential @GetAIMCredentialParameters -ErrorAction Stop
    } catch {
        Write-Error "Failed to retrieve '$Name' from the Credential Provider: $($_.Exception.Message)"
        return
    }
    return $Credential
}