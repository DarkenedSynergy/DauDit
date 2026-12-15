# Detector: Belgian national register number (rijksregisternummer), YY.MM.DD-XXX.CC.

function Test-DauDitRrn {
    <#
    .SYNOPSIS
        Returns $true when the value is a valid Belgian rijksregisternummer.
    .DESCRIPTION
        Check digits CC = 97 - (first 9 digits mod 97).
        For people born in 2000 or later, a 2 is put in front of the 9 digits first.
        The birth year is unknown from the number alone, so both variants are accepted.
        Month may be 0-12 (normal), or +20 / +40 for bis numbers; day 0-31.
    .EXAMPLE
        Test-DauDitRrn '85.07.30-033.28'   # True
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Value)

    $digits = $Value -replace '[^\d]', ''
    if ($digits.Length -ne 11) { return $false }

    $month = [int]$digits.Substring(2, 2)
    $day = [int]$digits.Substring(4, 2)
    $validMonth = ($month -le 12) -or ($month -ge 20 -and $month -le 32) -or ($month -ge 40 -and $month -le 52)
    if (-not $validMonth -or $day -gt 31) { return $false }

    $base = [long]$digits.Substring(0, 9)
    $check = [int]$digits.Substring(9, 2)
    ($check -eq (97 - ($base % 97))) -or ($check -eq (97 - ((2000000000 + $base) % 97)))
}

[pscustomobject]@{
    PSTypeName = 'DauDit.Detector'
    Name       = 'Rrn'
    RuleId     = 'CONTENT-RRN'
    Severity   = 'High'
    # 11 digits, optionally written as YY.MM.DD-XXX.CC (dots, dashes or spaces).
    Pattern    = '(?<!\d)\d{2}[.\- ]?\d{2}[.\- ]?\d{2}[.\- ]?\d{3}[.\- ]?\d{2}(?!\d)'
    Test       = { param([string]$Match) Test-DauDitRrn -Value $Match }
    Mask       = {
        param([string]$Match)
        $digits = $Match -replace '[^\d]', ''
        '**.**.**-***.' + $digits.Substring(9, 2)
    }
}
