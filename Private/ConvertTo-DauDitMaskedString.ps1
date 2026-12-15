function ConvertTo-DauDitMaskedString {
    <#
    .SYNOPSIS
        Masks a value, keeping only a few characters at the start and end.
    .EXAMPLE
        ConvertTo-DauDitMaskedString -Value 'Secret123' -KeepStart 1 -KeepEnd 1   # S*******3
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Value,
        [ValidateRange(0, 10)][int]$KeepStart = 1,
        [ValidateRange(0, 10)][int]$KeepEnd = 1,
        [char]$MaskChar = '*'
    )

    # Short values are fully masked: showing start and end would reveal (almost) everything.
    if ($Value.Length -le ($KeepStart + $KeepEnd + 2)) {
        return [string]::new($MaskChar, [Math]::Max($Value.Length, 1))
    }
    $start = $Value.Substring(0, $KeepStart)
    $end = $Value.Substring($Value.Length - $KeepEnd)
    $start + [string]::new($MaskChar, $Value.Length - $KeepStart - $KeepEnd) + $end
}
