function Get-DauDitSeverityRank {
    <#
    .SYNOPSIS
        Turns a severity into a number for sorting: Critical = 0 (first) ... Info = 4 (last).
    .DESCRIPTION
        Sort-Object on the text would sort alphabetically (Critical, High, Info, Low, Medium), which is wrong.
        An unknown value gets 5, so it ends up last instead of breaking the report.
    .EXAMPLE
        $findings | Sort-Object { Get-DauDitSeverityRank $_.Severity }
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param([Parameter(Mandatory, Position = 0)][AllowEmptyString()][AllowNull()][string]$Severity)

    $order = @('Critical', 'High', 'Medium', 'Low', 'Info')
    $rank = [array]::IndexOf($order, $Severity)   # -1 when not found (case-sensitive; ValidateSet keeps the case right)
    if ($rank -lt 0) { return $order.Count }
    $rank
}
