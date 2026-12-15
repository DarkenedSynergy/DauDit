function Find-DauDitException {
    <#
    .SYNOPSIS
        Returns the first config exception that matches a finding, or nothing.
    .DESCRIPTION
        An exception (config "exceptions") says: this finding is known and accepted, with a reason.
        Example: the Public share is meant to be readable by Everyone.

        Matching rules:
          - ruleId is required. computerName, share, path and principal are optional.
          - Every field that is filled in must match. A field that is left out matches everything.
          - Matching uses -like, so wildcards work ("ERR-*", "FS0?") and case is ignored.
        The finding is NOT removed: Invoke-DauDitScan sets its Exception property to the reason.
        The report then shows it in a separate "Accepted exceptions" section, so an auditor can still
        see what was accepted and why. Hiding findings completely would make the report lie.
    .EXAMPLE
        Find-DauDitException -Finding $finding -Exception $config.exceptions
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Finding,
        [AllowNull()][AllowEmptyCollection()][object[]]$Exception
    )

    # The finding field each exception key is compared with.
    $fields = @{ ruleId = 'RuleId'; computerName = 'ComputerName'; share = 'Share'; path = 'Path'; principal = 'Principal' }

    foreach ($entry in @($Exception | Where-Object { $_ })) {
        $isMatch = $true
        foreach ($key in $fields.Keys) {
            $wanted = Get-DauDitSetting -Object $entry -Name $key
            if (-not $wanted) { continue }                       # key left out = matches everything
            $actual = Get-DauDitSetting -Object $Finding -Name $fields[$key]
            if ("$actual" -notlike $wanted) { $isMatch = $false; break }
        }
        if ($isMatch) { return $entry }
    }
}
