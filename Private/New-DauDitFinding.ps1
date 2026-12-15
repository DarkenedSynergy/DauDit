function New-DauDitFinding {
    <#
    .SYNOPSIS
        Creates one DauDit finding: the single record type every scanner, detector and error produces.
    .DESCRIPTION
        All fields are always present (unused ones are $null) so the CSV report keeps fixed columns.
        Never pass a raw sensitive value: only MaskedValue is stored.
    .EXAMPLE
        New-DauDitFinding -ComputerName FS01 -Protocol SMB -Category Permission -RuleId PERM-EVERYONE-WRITE -Severity High -Message 'Everyone can write'
    #>
    [CmdletBinding()]
    [OutputType('DauDit.Finding')]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$ComputerName,
        [Parameter(Mandatory)][ValidateSet('SMB', 'Samba', 'NFS', 'Discovery', 'Content')][string]$Protocol,
        [Parameter(Mandatory)][ValidateSet('Permission', 'Content', 'Error', 'Discovery')][string]$Category,
        [Parameter(Mandatory)][ValidatePattern('^[A-Z0-9-]+$')][string]$RuleId,
        [Parameter(Mandatory)][ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')][string]$Severity,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Message,
        [string]$Share,
        [string]$Path,
        [string]$Principal,
        [string]$Rights,
        [ValidateSet('Share', 'NTFS', 'smb.conf', 'exports', '')][string]$Source,
        [string[]]$ExpandedUsers,
        [string]$Detector,
        [string]$MaskedValue,
        [int]$LineNumber,
        [string]$Recommendation
    )

    [pscustomobject]@{
        PSTypeName     = 'DauDit.Finding'
        Timestamp      = Get-Date
        ComputerName   = $ComputerName
        Protocol       = $Protocol
        Share          = if ($Share) { $Share } else { $null }
        Path           = if ($Path) { $Path } else { $null }
        Category       = $Category
        RuleId         = $RuleId
        Severity       = $Severity
        Principal      = if ($Principal) { $Principal } else { $null }
        Rights         = if ($Rights) { $Rights } else { $null }
        Source         = if ($Source) { $Source } else { $null }
        ExpandedUsers  = if ($ExpandedUsers) { $ExpandedUsers } else { $null }
        Detector       = if ($Detector) { $Detector } else { $null }
        MaskedValue    = if ($MaskedValue) { $MaskedValue } else { $null }
        LineNumber     = if ($PSBoundParameters.ContainsKey('LineNumber')) { $LineNumber } else { $null }
        Message        = $Message
        Recommendation = if ($Recommendation) { $Recommendation } else { $null }
        # Filled in later by Invoke-DauDitScan when a config exception matches (the reason). See Find-DauDitException.
        Exception      = $null
    }
}
