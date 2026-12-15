function Get-DauDitSetting {
    <#
    .SYNOPSIS
        Reads an optional config value, or returns a default when the key is missing.
    .DESCRIPTION
        The module runs with Set-StrictMode -Version Latest. Under strict mode, reading a property that
        does not exist ($config.scanners.throttleLimit) throws an error. Optional keys are therefore read
        through PSObject.Properties[...], which simply returns $null when the key is missing.
    .EXAMPLE
        Get-DauDitSetting -Object $config.scanners -Name 'throttleLimit' -Default 8
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]$Object,
        [Parameter(Mandatory)][string]$Name,
        [AllowNull()]$Default
    )
    if ($null -ne $Object -and $Object.PSObject.Properties[$Name]) { return $Object.$Name }
    $Default
}
