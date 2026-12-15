function Export-DauDitReport {
    <#
    .SYNOPSIS
        Writes the report files chosen in the config (report.formats: Html and/or Csv) and limits their rights.
    .DESCRIPTION
        - Folder: report.outputPath. A relative path is relative to the current PowerShell location, like any
          other PowerShell path. The folder is created when it doesn't exist.
        - File names: daudit-report-<date>-<time>.html / .csv. Every run gets new files, so older reports stay and
          can be compared ("een rapport dat je regelmatig opnieuw draait, toont of het beter of slechter wordt").
        - Every file goes through Protect-DauDitReportFile (only the scanning account can read it).
        Returns the files that were written (System.IO.FileInfo), so the caller can log where they are.
    .EXAMPLE
        Export-DauDitReport -Finding $findings -Config $config -Summary @{ Hosts = 3; Shares = 7 }
    #>
    [CmdletBinding()]
    [OutputType([System.IO.FileInfo])]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Finding,
        [Parameter(Mandatory)]$Config,
        [hashtable]$Summary = @{},
        [datetime]$Timestamp = (Get-Date)
    )

    $formats = @(Get-DauDitSetting -Object $Config.report -Name 'formats' -Default @() | Where-Object { $_ })
    if ($formats.Count -eq 0) { return }

    # Resolve a relative path the PowerShell way (current location), not the .NET way (process folder).
    $folder = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath([string]$Config.report.outputPath)
    if (-not (Test-Path -LiteralPath $folder)) { [void](New-Item -ItemType Directory -Path $folder -Force) }

    $baseName = 'daudit-report-{0:yyyyMMdd-HHmmss}' -f $Timestamp
    foreach ($format in $formats) {
        switch ($format) {
            'Html' {
                $file = Join-Path -Path $folder -ChildPath "$baseName.html"
                Export-DauDitHtmlReport -Finding $Finding -Path $file -Summary $Summary
            }
            'Csv' {
                $file = Join-Path -Path $folder -ChildPath "$baseName.csv"
                Export-DauDitCsvReport -Finding $Finding -Path $file
            }
        }
        Protect-DauDitReportFile -Path $file
        Get-Item -LiteralPath $file
    }
}
