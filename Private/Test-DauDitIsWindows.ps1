function Test-DauDitIsWindows {
    <#
    .SYNOPSIS
        $true when DauDit itself runs on Windows.
    .DESCRIPTION
        $IsWindows only exists in PowerShell 6+, and strict mode fails on a variable that doesn't exist,
        so .NET is asked instead: this works on 5.1 and 7.
        A separate function so Pester can Mock it (the end-to-end test runs the Windows scanner on Linux).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT
}
