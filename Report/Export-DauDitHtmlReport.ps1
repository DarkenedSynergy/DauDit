function Export-DauDitHtmlReport {
    <#
    .SYNOPSIS
        Writes the findings as one HTML page with a summary per severity and one section per kind of finding.
    .DESCRIPTION
        Built with the built-in ConvertTo-Html (proposal tool table: PSWriteHTML is an extra).
        ConvertTo-Html -Fragment turns objects into a <table>; this function puts several tables on one page.

        Sections, in this order:
          1. Summary          number of risks per severity (Critical ... Low), hosts, shares, errors
          2. Risks            Critical, High, Medium and Low findings (permissions and content), most severe first
          3. Who can access   the access list (Info permission findings), with the real AD users per group
          4. Errors           hosts or shares that could not be scanned (not risks, but the scan is incomplete there):
                              first a count per error type, then the full list
          5. Accepted         findings that match a config exception, with the reason
          6. Hosts found      the result of the port scan
        A finding that matches an exception is only shown in section 5, so it doesn't count as a risk.

        Safety: ConvertTo-Html HTML-encodes every value (< becomes &lt;), so text from a scanned file or a share name
        can't inject HTML or script into the report. Values were already masked by the detectors.
        Severity colours: ConvertTo-Html has no option for a CSS class per row. Severity is always the first column,
        so a row that starts with <tr><td>High</td> is given class="sev-high" with a plain text replace.
    .EXAMPLE
        Export-DauDitHtmlReport -Finding $findings -Path .\reports\daudit.html -Summary @{ Hosts = 3; Shares = 7 }
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Finding,
        [Parameter(Mandatory)][string]$Path,
        [hashtable]$Summary = @{}
    )

    # Convert first, then sort: a row always has every column, a raw object might not (strict mode).
    $rows = @($Finding | ConvertTo-DauDitReportRow | Sort-Object { Get-DauDitSeverityRank $_.Severity }, ComputerName, Share, Path)
    $isRisk = { $_.Severity -in 'Critical', 'High', 'Medium', 'Low' -and $_.Category -in 'Permission', 'Content' }

    $accepted = @($rows | Where-Object { $_.Exception })
    $open = @($rows | Where-Object { -not $_.Exception })
    $risks = @($open | Where-Object $isRisk)
    $access = @($open | Where-Object { $_.Category -eq 'Permission' -and $_.Severity -eq 'Info' })
    $errors = @($open | Where-Object { $_.Category -eq 'Error' })
    # Only the port scan results. CONTENT-SKIPPED (also category Discovery) is a count of skipped files: CSV only.
    $discovered = @($open | Where-Object { $_.RuleId -eq 'DISC-HOST' })

    # One section = a heading + a table (or "None." when there is nothing to show).
    # $Extra = optional HTML shown between the intro and the table (used for the error count per type).
    $section = {
        param([string]$Title, [string]$Intro, [object[]]$Items, [string[]]$Property, [string]$Extra)
        $html = "<h2>$Title ($($Items.Count))</h2><p class=""intro"">$Intro</p>$Extra"
        if ($Items.Count -eq 0) { return $html + '<p class="none">None.</p>' }
        $table = ($Items | ConvertTo-Html -Fragment -Property $Property) -join "`n"
        $html + $table
    }

    # Summary table: one row per severity, always all four, so 0 is visible too.
    $counts = foreach ($severity in 'Critical', 'High', 'Medium', 'Low') {
        [pscustomobject]@{ Severity = $severity; Risks = @($risks | Where-Object Severity -eq $severity).Count }
    }
    $facts = [ordered]@{
        'Scan started'   = $Summary['Started']
        'Scan finished'  = $Summary['Finished']
        'Config file'    = $Summary['ConfigPath']
        'Hosts found'    = $Summary['Hosts']
        'Shares found'   = $Summary['Shares']
        'Risks'          = $risks.Count
        'Errors'         = $errors.Count
        'Accepted (exceptions)' = $accepted.Count
        'PowerShell'     = "$($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))"
    }
    # On a network with many PCs the same error can appear 50 times (e.g. no WinRM on user PCs).
    # A count per error type and protocol, shown above the full list, makes the pattern visible at once.
    # Group-Object on two properties gives .Values[0] (RuleId) and .Values[1] (Protocol) per group.
    $errorTypes = ''
    if ($errors.Count -gt 0) {
        $errorTypes = ($errors | Group-Object -Property RuleId, Protocol | Sort-Object Count -Descending |
                Select-Object @{ Name = 'Error'; Expression = { $_.Values[0] } }, @{ Name = 'Protocol'; Expression = { $_.Values[1] } }, Count |
                ConvertTo-Html -Fragment) -join "`n"
        $errorTypes = '<p><b>Count per type</b></p>' + $errorTypes + '<p><b>All errors</b></p>'
    }

    $factRows = foreach ($key in $facts.Keys) {
        $value = $facts[$key]
        if ($value -is [datetime]) { $value = $value.ToString('yyyy-MM-dd HH:mm:ss') }
        [pscustomobject]@{ Item = $key; Value = $value }
    }

    $body = @(
        '<h1>DauDit report</h1>'
        '<p class="intro">Who can access which file share, and what sensitive data is in it. Found values are masked. Read-only audit.</p>'
        '<h2>Summary</h2>'
        '<div class="summary">'
        ($factRows | ConvertTo-Html -Fragment -Property Item, Value) -join "`n"
        ($counts | ConvertTo-Html -Fragment -Property Severity, Risks) -join "`n"
        '</div>'
        & $section 'Risks' 'Weak rights and sensitive data, most severe first.' $risks `
            @('Severity', 'RuleId', 'ComputerName', 'Protocol', 'Share', 'Path', 'Principal', 'Rights', 'Source', 'Detector', 'MaskedValue', 'LineNumber', 'Message', 'Recommendation')
        & $section 'Who can access what' 'Every right on every share. For AD groups, ExpandedUsers lists the real users (nested groups included).' $access `
            @('ComputerName', 'Protocol', 'Share', 'Path', 'Source', 'Principal', 'Rights', 'ExpandedUsers', 'Message')
        & $section 'Errors' 'Hosts or shares that could not be (fully) scanned. The result for these is incomplete.' $errors `
            @('Severity', 'RuleId', 'ComputerName', 'Protocol', 'Share', 'Message') $errorTypes
        & $section 'Accepted exceptions' 'Findings that match an entry in the config "exceptions", with the reason. Not counted as risks.' $accepted `
            @('Severity', 'RuleId', 'ComputerName', 'Protocol', 'Share', 'Path', 'Principal', 'Message', 'Exception')
        & $section 'Hosts found' 'Result of the port scan (SMB 445, NFS 2049, SSH 22).' $discovered `
            @('ComputerName', 'Message')
    ) -join "`n"

    # Colour rows by severity (first cell). The regex only matches the exact five values.
    $body = [regex]::Replace($body, '<tr><td>(Critical|High|Medium|Low|Info)</td>', {
            param($m) '<tr class="sev-{0}"><td>{1}</td>' -f $m.Groups[1].Value.ToLower(), $m.Groups[1].Value
        })

    $head = @'
<meta charset="utf-8">
<title>DauDit report</title>
<style>
body { font-family: Segoe UI, Arial, sans-serif; margin: 2em; color: #222; }
h1 { margin-bottom: 0; } h2 { margin-top: 2em; border-bottom: 1px solid #ccc; }
p.intro { color: #555; margin-top: 0.3em; } p.none { font-style: italic; color: #777; }
table { border-collapse: collapse; margin: 0.5em 1em 0.5em 0; font-size: 0.9em; }
th, td { border: 1px solid #ccc; padding: 4px 8px; text-align: left; vertical-align: top; }
th { background: #f0f0f0; }
div.summary table { display: inline-table; }
tr.sev-critical td:first-child { background: #7b1fa2; color: #fff; font-weight: bold; }
tr.sev-high td:first-child { background: #c62828; color: #fff; font-weight: bold; }
tr.sev-medium td:first-child { background: #ef6c00; color: #fff; }
tr.sev-low td:first-child { background: #f9a825; }
tr.sev-info td:first-child { background: #e0e0e0; }
</style>
'@

    $html = ConvertTo-Html -Head $head -Body $body
    # ConvertTo-Html adds its own <title>HTML TABLE</title> when -Title is not given; we set our own title in -Head.
    # Without -InputObject it also adds one empty <table></table> after the body; both are removed.
    $html = ($html -join "`n") -replace '<title>HTML TABLE</title>', '' -replace '<table>\s*</table>', ''
    Set-Content -LiteralPath $Path -Value $html -Encoding UTF8
}
