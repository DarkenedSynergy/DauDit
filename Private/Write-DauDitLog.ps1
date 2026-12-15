function Write-DauDitLog {
    <#
    .SYNOPSIS
        Writes a line to the DauDit log file and to the verbose stream. Main thread only.
    .DESCRIPTION
        Never log raw sensitive values or credentials: pass masked values only.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('Info', 'Warning', 'Error')][string]$Level = 'Info',
        [string]$LogPath = $script:DauDitLogPath
    )
    # logging.level in the config: Info logs everything, Warning skips Info lines, Error only logs errors.
    # The minimum level is set once by Invoke-DauDitScan ($script:DauDitLogLevel); warnings are always shown on screen.
    $rank = @{ Info = 0; Warning = 1; Error = 2 }
    $minimum = if ($script:DauDitLogLevel) { $script:DauDitLogLevel } else { 'Info' }
    if ($rank[$Level] -lt $rank[$minimum]) { $LogPath = $null }   # still verbose, but not in the file

    $line = '{0:yyyy-MM-dd HH:mm:ss} [{1}] {2}' -f (Get-Date), $Level.ToUpper(), $Message
    Write-Verbose $line
    if ($Level -eq 'Warning') { Write-Warning $Message }
    if ($LogPath) { Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8 }
}
