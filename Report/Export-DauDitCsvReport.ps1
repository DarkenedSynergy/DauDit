function Export-DauDitCsvReport {
    <#
    .SYNOPSIS
        Writes all findings to one CSV file, most severe first.
    .DESCRIPTION
        Every finding is a row, also errors, discovered hosts and accepted exceptions (column Exception),
        so the CSV is the complete raw result that can be filtered in Excel.
        - -UseCulture: the separator of the PC's language. On a Belgian (nl-BE) Windows that is ';',
          which is what Excel there expects. On en-US it is ','.
        - Sorted with Get-DauDitSeverityRank: Critical first, Info last.
        - UTF-8 with BOM: Excel needs the BOM to show accented letters correctly. Windows PowerShell 5.1 calls this
          'UTF8'; PowerShell 7 writes 'UTF8' without BOM and calls the BOM version 'utf8BOM'.
    .EXAMPLE
        Export-DauDitCsvReport -Finding $findings -Path .\reports\daudit.csv
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Finding,
        [Parameter(Mandatory)][string]$Path
    )

    $encoding = if ($PSVersionTable.PSVersion.Major -ge 6) { 'utf8BOM' } else { 'UTF8' }
    # Convert first, then sort: a row always has every column, a raw object might not (strict mode).
    $rows = @($Finding | ConvertTo-DauDitReportRow -ForCsv | Sort-Object { Get-DauDitSeverityRank $_.Severity }, ComputerName, Share, Path)

    if ($rows.Count -eq 0) {
        # Export-Csv writes nothing for an empty input. Write the header line anyway, so the file is a valid (empty) table.
        $empty = [pscustomobject]@{ Severity = $null } | ConvertTo-DauDitReportRow
        $header = ($empty.PSObject.Properties.Name | ForEach-Object { '"{0}"' -f $_ }) -join (Get-Culture).TextInfo.ListSeparator
        Set-Content -LiteralPath $Path -Value $header -Encoding $encoding
        return
    }
    # 5.1 writes a '#TYPE ...' first line unless -NoTypeInformation is given. PowerShell 7 never writes it and
    # 7.4+ warns that the switch is obsolete, so it is only passed on 5.1 (splatting a hashtable of parameters).
    $csvParams = @{ LiteralPath = $Path; UseCulture = $true; Encoding = $encoding }
    if ($PSVersionTable.PSVersion.Major -lt 6) { $csvParams['NoTypeInformation'] = $true }
    $rows | Export-Csv @csvParams
}
