function ConvertTo-DauDitReportRow {
    <#
    .SYNOPSIS
        Flattens a finding into one report row with fixed columns (for the CSV and HTML report).
    .DESCRIPTION
        A finding can hold an array (ExpandedUsers) and a DateTime. A CSV cell is just text, so:
          - ExpandedUsers becomes one string: "asmith; jdoe".
          - Timestamp becomes ISO 8601 (2026-12-13T10:15:00), the same on every PC language.
        With -ForCsv, text that starts with = + - @ (or a tab / carriage return) gets a ' in front.
        Excel reads such a cell as a formula ("CSV injection", see OWASP). A file name or a line in a
        scanned file is chosen by whoever made that file, so DauDit never trusts it.
        Fields that are missing on the input object become empty instead of failing (Get-DauDitSetting),
        so an older or hand-made object still gives a full row.
    .EXAMPLE
        $findings | ConvertTo-DauDitReportRow -ForCsv | Export-Csv report.csv -NoTypeInformation
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]$Finding,
        [switch]$ForCsv
    )

    begin {
        # The column order of the report. Severity first: the HTML report colours rows by the first cell.
        $columns = 'Severity', 'RuleId', 'Category', 'ComputerName', 'Protocol', 'Share', 'Path', 'Principal', 'Rights',
        'Source', 'ExpandedUsers', 'Detector', 'MaskedValue', 'LineNumber', 'Message', 'Recommendation', 'Exception', 'Timestamp'
    }

    process {
        $row = [ordered]@{}
        foreach ($column in $columns) {
            $value = Get-DauDitSetting -Object $Finding -Name $column
            if ($column -eq 'ExpandedUsers' -and $null -ne $value) { $value = @($value) -join '; ' }
            if ($value -is [datetime]) { $value = $value.ToString('s') }   # 's' = sortable ISO 8601
            if ($ForCsv -and $value -is [string] -and $value -match '^[=+\-@\t\r]') { $value = "'" + $value }
            $row[$column] = $value
        }
        [pscustomobject]$row
    }
}
