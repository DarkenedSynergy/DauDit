# Detector: passwords written in plain text (scripts, config files).
# The regexes come from the config (detectors.password.patterns), so they can be tuned per environment.
#
# A password has no checksum (unlike IBAN or RRN), so this detector is always a guess:
#  1. the regexes in the config find candidate text ("key = value" shapes),
#  2. Get-DauDitPasswordValue cuts out only the value part,
#  3. Test throws away values that are clearly not a real password (placeholders, variables, true/false).

function Get-DauDitPasswordValue {
    <#
    .SYNOPSIS
        Returns the password value inside a matched text, as a regex Group (Value, Index, Length).
    .DESCRIPTION
        The matched text can have several shapes. The shapes are tried from most to least specific;
        the first one that fits wins. The value is always captured in the group named 'v'.
        Test uses .Value; Mask uses .Index and .Length to replace only that part.
    .EXAMPLE
        (Get-DauDitPasswordValue -Match '"password": "Secret123"').Value   # Secret123
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Match)

    $shapes = @(
        '^<[^>]+>(?<v>.+)$'                                    # XML element:   <password>Secret123
        'value\s*=\s*(?<q>["''])(?<v>.*)\k<q>$'                # XML key/value: key="password" value="Secret123"
        '^ConvertTo-SecureString\s+(?<q>["''])(?<v>.*?)\k<q>'  # PowerShell:    ConvertTo-SecureString 'Secret123' -AsPlainText
        '^[^:=]*[:=]\s*(?<q>["''])(?<v>.*)\k<q>$'              # quoted value:  "password": "Secret123"  or  password = 'my phrase'
        '^[^:=]*[:=]\s*(?<v>.*)$'                              # plain value:   password=Secret123
    )
    foreach ($shape in $shapes) {
        $found = [regex]::Match($Match, $shape, 'IgnoreCase')
        if ($found.Success) { return $found.Groups['v'] }
    }
    $null
}

[pscustomobject]@{
    PSTypeName = 'DauDit.Detector'
    Name       = 'Password'
    RuleId     = 'CONTENT-PASSWORD'
    Severity   = 'High'
    Pattern    = $null   # taken from config
    ConfigKey  = 'patterns'
    Test       = {
        param([string]$Match)
        $group = Get-DauDitPasswordValue -Match $Match
        if (-not $group) { return $false }
        $value = $group.Value.Trim()
        if ($value.Length -lt 4) { return $false }

        # Values that are clearly not a real password:
        $notAPassword = @(
            '^[\$(]'                  # PowerShell variable or expression: $env:PW, ${DB_PASS}, $(...), (Read-Host)
            '^%\w+%$'                 # Windows variable: %DBPASS%
            '^\{\{.*\}\}$'            # template placeholder: {{ db_password }}
            '^[A-Za-z]+-[A-Za-z]+$'   # Verb-Noun command: Get-Location, Read-Host
            '^(\*+|x+|<.*>|changeme|password|null|none|true|false|yes|no|required|optional|incorrect|invalid)$'
        )
        foreach ($rule in $notAPassword) {
            if ($value -match $rule) { return $false }   # -match ignores case by default
        }
        $true
    }
    Mask       = {
        param([string]$Match)
        # Keep everything around the value ("password = ", quotes) and only the first and last character of the value.
        $group = Get-DauDitPasswordValue -Match $Match
        if (-not $group -or $group.Length -eq 0) { return ConvertTo-DauDitMaskedString -Value $Match -KeepStart 1 -KeepEnd 1 }
        $Match.Substring(0, $group.Index) +
        (ConvertTo-DauDitMaskedString -Value $group.Value -KeepStart 1 -KeepEnd 1) +
        $Match.Substring($group.Index + $group.Length)
    }
}
