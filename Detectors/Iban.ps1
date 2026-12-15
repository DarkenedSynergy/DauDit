# Detector: IBAN bank account numbers, validated with the ISO 13616 mod-97 check.

function Test-DauDitIban {
    <#
    .SYNOPSIS
        Returns $true when the value is a valid IBAN (mod-97 = 1). Spaces are ignored.
    .EXAMPLE
        Test-DauDitIban 'BE68 5390 0754 7034'   # True
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Value)

    $iban = ($Value -replace '\s', '').ToUpperInvariant()
    if ($iban -notmatch '^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$') { return $false }

    # Move country code + check digits to the end, then turn letters into numbers (A=10 ... Z=35).
    $rearranged = $iban.Substring(4) + $iban.Substring(0, 4)
    $remainder = 0
    foreach ($char in $rearranged.ToCharArray()) {
        $digits = if ([char]::IsLetter($char)) { [string]([int]$char - 55) } else { [string]$char }
        # Process digit by digit: the full number is too large for [long].
        foreach ($digit in $digits.ToCharArray()) {
            $remainder = ($remainder * 10 + [int][string]$digit) % 97
        }
    }
    $remainder -eq 1
}

[pscustomobject]@{
    PSTypeName = 'DauDit.Detector'
    Name       = 'Iban'
    RuleId     = 'CONTENT-IBAN'
    Severity   = 'Medium'
    # Country code, 2 check digits, then groups of 4 (optionally space-separated).
    Pattern    = '\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b'
    Test       = { param([string]$Match) Test-DauDitIban -Value $Match }
    Mask       = {
        param([string]$Match)
        $iban = $Match -replace '\s', ''
        '{0} **** {1}' -f $iban.Substring(0, 4), $iban.Substring($iban.Length - 4)
    }
}
