function Protect-DauDitReportFile {
    <#
    .SYNOPSIS
        Limits who can read a report file: only the account that ran the scan (plus SYSTEM and Administrators on Windows).
    .DESCRIPTION
        The proposal (Veiligheid van de tool zelf): "Rapporten krijgen beperkte bestandsrechten".
        The report shows where the weak spots are, so it is sensitive itself, even with masked values.

        Windows: a new ACL with inheritance turned off (SetAccessRuleProtection($true, $false)), so the rights of the
        folder above (often "Users: Read") no longer apply. Then FullControl for the current user, SYSTEM (S-1-5-18)
        and BUILTIN\Administrators (S-1-5-32-544). SIDs are used, not names, because names depend on the
        Windows language (Administrators / Administrateurs).

        Linux/macOS (PowerShell 7): file mode 600 = only the owner can read and write (like chmod 600).

        If setting the rights fails, a warning is given and the report stays: a report with default rights is
        better than no report. The caller logs the warning.
    .EXAMPLE
        Protect-DauDitReportFile -Path .\reports\daudit-report.html
    #>
    # SetUnixFileMode only exists on .NET 7+ (PowerShell 7.3+). It is only called on Linux/macOS, never on Windows.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseCompatibleTypes', '', Justification = 'Only called on non-Windows PowerShell 7.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    $onWindows = Test-DauDitIsWindows

    try {
        if ($onWindows) {
            $acl = [System.Security.AccessControl.FileSecurity]::new()
            $acl.SetAccessRuleProtection($true, $false)   # $true = block inheritance, $false = don't copy inherited rules
            $sids = @(
                [System.Security.Principal.WindowsIdentity]::GetCurrent().User
                [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')        # SYSTEM
                [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')    # BUILTIN\Administrators
            )
            foreach ($sid in $sids) {
                $rule = [System.Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'Allow')
                $acl.AddAccessRule($rule)
            }
            Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
        }
        else {
            $mode = [System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite
            [System.IO.File]::SetUnixFileMode($Path, $mode)
        }
    }
    catch {
        Write-Warning "Could not limit the rights on '$Path': $($_.Exception.Message)"
    }
}
