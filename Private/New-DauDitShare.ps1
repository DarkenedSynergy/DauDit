function New-DauDitShare {
    <#
    .SYNOPSIS
        Creates one share record. Scanners return these next to their findings.
    .DESCRIPTION
        Invoke-DauDitScan uses share records for the content scan: every share with ContentScan = $true
        is searched through its UNC path. NFS exports get ContentScan = $false (NFS content scan is extra #3).
    #>
    [CmdletBinding()]
    [OutputType('DauDit.Share')]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)][ValidateSet('SMB', 'Samba', 'NFS')][string]$Protocol,
        [Parameter(Mandatory)][string]$Name,
        [string]$LocalPath,
        [bool]$ContentScan = $true
    )
    [pscustomobject]@{
        PSTypeName   = 'DauDit.Share'
        ComputerName = $ComputerName
        Protocol     = $Protocol
        Name         = $Name
        LocalPath    = if ($LocalPath) { $LocalPath } else { $null }
        UncPath      = if ($Protocol -eq 'NFS') { $null } else { "\\$ComputerName\$Name" }
        ContentScan  = $ContentScan
    }
}
