function New-DauDitErrorFinding {
    <#
    .SYNOPSIS
        Turns a caught error into an Error finding, so a failing host or share never stops the scan.
    .DESCRIPTION
        The rule id is chosen from the error message, so the report can group errors:
          ERR-ACCESS-DENIED   wrong account, missing rights, SSH key refused
          ERR-TIMEOUT         the host or command did not answer in time
          ERR-UNREACHABLE     connection refused, no route, name not found, WinRM not listening
          ERR-SCANNER-FAILED  anything else (the message says what)
        Severity is always Info: errors are shown in their own report section and never count as risks.
    .EXAMPLE
        try { ... } catch { New-DauDitErrorFinding -ComputerName FS01 -Protocol SMB -ErrorRecord $_ }
    #>
    [CmdletBinding()]
    [OutputType('DauDit.Finding')]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)][ValidateSet('SMB', 'Samba', 'NFS', 'Discovery', 'Content')][string]$Protocol,
        [Parameter(Mandatory)][System.Management.Automation.ErrorRecord]$ErrorRecord,
        [string]$Share
    )

    $message = $ErrorRecord.Exception.Message
    $ruleId = switch -Regex ($message) {
        'denied|unauthori[sz]ed|0x80070005|not allowed' { 'ERR-ACCESS-DENIED'; break }
        'timed? ?out|timeout' { 'ERR-TIMEOUT'; break }
        'refused|unreachable|no route|could not resolve|not resolve|cannot connect|cannot complete the operation|network path' { 'ERR-UNREACHABLE'; break }
        default { 'ERR-SCANNER-FAILED' }
    }
    New-DauDitFinding -ComputerName $ComputerName -Protocol $Protocol -Category Error -RuleId $ruleId `
        -Severity Info -Share $Share -Message "$Protocol scan failed: $message"
}
