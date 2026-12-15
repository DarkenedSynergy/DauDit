# Scanner: Windows. Reads share rights (Get-SmbShareAccess over CIM/WinRM) and NTFS rights (Get-Acl on the UNC path).

# Principals that mean "(almost) everybody". Matched on the name after the backslash.
# Windows translates these names into the server's language, so the Dutch names are listed too.
$script:DauDitBroadPrincipals = @(
    'Everyone', 'Iedereen'
    'Authenticated Users', 'Geverifieerde gebruikers'
    'Users', 'Gebruikers', 'Domain Users', 'Domeingebruikers'
    'Guest', 'Guests', 'Gast', 'Gasten', 'Domain Guests', 'Domeingasten'
    'ANONYMOUS LOGON'
)

function Test-DauDitBroadPrincipal {
    <#
    .SYNOPSIS
        $true when a principal means '(almost) everybody' (Everyone, Users, Iedereen, ...).
    .DESCRIPTION
        Compares only the part after the backslash with $script:DauDitBroadPrincipals: 'BUILTIN\Users' -> 'Users' -> in the list.
    .EXAMPLE
        Test-DauDitBroadPrincipal -Principal 'BUILTIN\Users'   # True
    #>
    param([Parameter(Mandatory)][string]$Principal)
    $script:DauDitBroadPrincipals -contains ($Principal -split '\\')[-1]
}

function Test-DauDitWriteRight {
    <#
    .SYNOPSIS
        Returns $true when a share right or NTFS right allows changing data.
    .DESCRIPTION
        Share rights are Full, Change or Read. NTFS rights are a list such as 'Modify, Synchronize'.
        Some inherited ACEs show a number instead of names: those are generic rights.
        GENERIC_ALL = 0x10000000 and GENERIC_WRITE = 0x40000000 both allow writing.
        Source: https://learn.microsoft.com/en-us/windows/win32/secauthz/generic-access-rights
    #>
    [OutputType([bool])]
    param([Parameter(Mandatory)][string]$Rights)
    if ($Rights -match '^-?\d+$') {
        return (([long]$Rights -band 0x10000000) -ne 0) -or (([long]$Rights -band 0x40000000) -ne 0)
    }
    $Rights -match '\b(Full|FullControl|Change|Modify|Write\w*|Delete\w*|ChangePermissions|TakeOwnership|AppendData|CreateFiles|CreateDirectories)\b'
}

function Get-DauDitAccessFinding {
    <#
    .SYNOPSIS
        Applies the Windows permission rules to one access entry (share or NTFS). Pure function, easy to test.
    .DESCRIPTION
          PERM-ACCESS          Info    always: who has which right, for the per-share access list
          PERM-EVERYONE-WRITE  High    a broad principal (Everyone, Authenticated Users, ...) can write
          PERM-EVERYONE-READ   Medium  a broad principal can read
          PERM-ORPHANED-SID    Medium  the entry is a bare domain SID: the account or group was deleted
        A Deny entry only gives PERM-ACCESS: denying access is never a risk.
    #>
    [CmdletBinding()]
    [OutputType('DauDit.Finding')]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)][string]$Share,
        [Parameter(Mandatory)][string]$Principal,
        [Parameter(Mandatory)][string]$Rights,
        [Parameter(Mandatory)][ValidateSet('Share', 'NTFS')][string]$Source,
        [bool]$IsAllow = $true,
        [string]$Path
    )

    $common = @{
        ComputerName = $ComputerName; Protocol = 'SMB'; Category = 'Permission'; Share = $Share; Path = $Path
        Principal = $Principal; Source = $Source
    }
    $kind = if ($IsAllow) { 'Allow' } else { 'Deny' }
    New-DauDitFinding @common -Rights "$kind $Rights" -RuleId 'PERM-ACCESS' -Severity Info -Message "$Source right: $kind $Rights for $Principal."
    if (-not $IsAllow) { return }

    # Get-Acl shows a SID string when it can't translate it to a name. For a domain SID (S-1-5-21-...)
    # that means the account no longer exists. Well-known SIDs (S-1-5-32-...) always translate.
    if ($Principal -match '^S-1-5-21-\d+-\d+-\d+-\d+$') {
        New-DauDitFinding @common -Rights $Rights -RuleId 'PERM-ORPHANED-SID' -Severity Medium `
            -Message "$Source right for a deleted account or group ($Principal)." -Recommendation 'Remove the orphaned entry.'
    }

    if (Test-DauDitBroadPrincipal -Principal $Principal) {
        if (Test-DauDitWriteRight -Rights $Rights) {
            New-DauDitFinding @common -Rights $Rights -RuleId 'PERM-EVERYONE-WRITE' -Severity High `
                -Message "$Principal can write ($Source right: $Rights)." -Recommendation "Remove $Principal, grant a named group."
        }
        else {
            New-DauDitFinding @common -Rights $Rights -RuleId 'PERM-EVERYONE-READ' -Severity Medium `
                -Message "$Principal can read ($Source right: $Rights)." -Recommendation "Remove $Principal, grant a named group."
        }
    }
}

# --- Thin wrappers around Windows-only commands, so Pester can mock them on any OS. ---

function New-DauDitCimSession {
    <#
    .SYNOPSIS
        Opens a CIM (WinRM) session to a Windows host. Wrapper so Pester can mock it.
    .DESCRIPTION
        OperationTimeoutSec = 30: a hanging server can't block the host job for long.
        -Credential is only passed when one was given; otherwise the current account is used.
    .EXAMPLE
        New-DauDitCimSession -ComputerName fs01
    #>
    param([Parameter(Mandatory)][string]$ComputerName, [System.Management.Automation.PSCredential]$Credential)
    $options = @{ ComputerName = $ComputerName; OperationTimeoutSec = 30; ErrorAction = 'Stop' }
    if ($Credential -and $Credential -ne [System.Management.Automation.PSCredential]::Empty) { $options.Credential = $Credential }
    New-CimSession @options
}

function Remove-DauDitCimSession {
    <#
    .SYNOPSIS
        Closes a CIM session. Wrapper so Pester can mock it.
    .DESCRIPTION
        Errors are ignored: closing a session that is already gone is not a problem for the audit.
    .EXAMPLE
        Remove-DauDitCimSession -CimSession $session
    #>
    param([Parameter(Mandatory)]$CimSession)
    Remove-CimSession -CimSession $CimSession -ErrorAction SilentlyContinue
}

function Get-DauDitSmbShare {
    <#
    .SYNOPSIS
        Lists the file shares of a Windows host over CIM, without the admin shares. Wrapper so Pester can mock it.
    .DESCRIPTION
        Special = $true for admin shares (C$, ADMIN$, IPC$): those exist on every server and are not file shares for users.
        Get-SmbShare only exists on Windows, so it gives a clear error elsewhere.
    .EXAMPLE
        Get-DauDitSmbShare -CimSession $session
    #>
    param([Parameter(Mandatory)]$CimSession)
    if (-not (Get-Command -Name Get-SmbShare -ErrorAction SilentlyContinue)) {
        throw 'The Windows scanner needs the SmbShare module: run DauDit on Windows.'
    }
    Get-SmbShare -CimSession $CimSession -ErrorAction Stop | Where-Object { -not $_.Special }
}

function Get-DauDitSmbShareAccess {
    <#
    .SYNOPSIS
        Reads the share rights of one share over CIM. Wrapper around Get-SmbShareAccess so Pester can mock it.
    .DESCRIPTION
        Returns one entry per principal: AccountName, AccessRight (Full/Change/Read), AccessControlType (Allow/Deny).
    .EXAMPLE
        Get-DauDitSmbShareAccess -CimSession $session -Name Finance
    #>
    param([Parameter(Mandatory)]$CimSession, [Parameter(Mandatory)][string]$Name)
    Get-SmbShareAccess -CimSession $CimSession -Name $Name -ErrorAction Stop
}

function Get-DauDitNtfsAcl {
    <#
    .SYNOPSIS
        Reads the NTFS rights of a UNC path. Wrapper around Get-Acl so Pester can mock it.
    .DESCRIPTION
        Runs with the account that runs PowerShell (not -Credential), over SMB.
    .EXAMPLE
        Get-DauDitNtfsAcl -Path '\\fs01\Finance'
    #>
    param([Parameter(Mandatory)][string]$Path)
    Get-Acl -LiteralPath $Path -ErrorAction Stop
}

function Get-DauDitWindowsShare {
    <#
    .SYNOPSIS
        Windows scanner: share rights and NTFS rights of every share on one host.
    .DESCRIPTION
        - Share rights: Get-SmbShareAccess through a CIM session. CIM uses WinRM (port 5985), so WinRM must be
          enabled on the server. If it isn't, the host gets one ERR-UNREACHABLE finding and the scan goes on.
        - NTFS rights: Get-Acl on \\server\share (SMB, port 445), with the account that runs DauDit.
          -Credential is used for the CIM session only, so run PowerShell as the read-only audit account.
        Share rights and NTFS rights are reported separately (Source = Share / NTFS).
        Sources: https://learn.microsoft.com/en-us/powershell/module/smbshare/get-smbshareaccess
                 https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-acl
    .EXAMPLE
        Get-DauDitWindowsShare -ComputerName FS01 -Config $config
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)]$Config,
        [System.Management.Automation.PSCredential]$Credential
    )

    # on a company network every Windows PC has port 445 open, so DauDit also tries user PCs.
    # Those usually have no WinRM. The error says what to do, so 50 such errors in the report are easy to act on.
    # The original message stays in it, so New-DauDitErrorFinding still picks the right rule id (unreachable / access denied).
    try {
        $session = New-DauDitCimSession -ComputerName $ComputerName -Credential $Credential
    }
    catch {
        throw ("Could not open a WinRM (CIM) session to {0}: {1} Port 445 is open, but DauDit reads share rights over WinRM. " +
            'A user PC? Add it to targets.excludeHosts. A file server? Enable WinRM.') -f $ComputerName, $_.Exception.Message
    }
    try {
        foreach ($share in @(Get-DauDitSmbShare -CimSession $session)) {
            New-DauDitShare -ComputerName $ComputerName -Protocol SMB -Name $share.Name -LocalPath $share.Path

            # One share failing (e.g. access denied) must not hide the other shares: separate try per share.
            try {
                foreach ($entry in @(Get-DauDitSmbShareAccess -CimSession $session -Name $share.Name)) {
                    Get-DauDitAccessFinding -ComputerName $ComputerName -Share $share.Name -Principal $entry.AccountName `
                        -Rights "$($entry.AccessRight)" -Source Share -IsAllow ("$($entry.AccessControlType)" -eq 'Allow')
                }
            }
            catch { New-DauDitErrorFinding -ComputerName $ComputerName -Protocol SMB -Share $share.Name -ErrorRecord $_ }

            $uncPath = "\\$ComputerName\$($share.Name)"
            try {
                $acl = Get-DauDitNtfsAcl -Path $uncPath
                foreach ($ace in @($acl.Access)) {
                    Get-DauDitAccessFinding -ComputerName $ComputerName -Share $share.Name -Path $uncPath `
                        -Principal "$($ace.IdentityReference)" -Rights "$($ace.FileSystemRights)" -Source NTFS `
                        -IsAllow ("$($ace.AccessControlType)" -eq 'Allow')
                }
            }
            catch { New-DauDitErrorFinding -ComputerName $ComputerName -Protocol SMB -Share $share.Name -ErrorRecord $_ }
        }
    }
    finally {
        if ($session) { Remove-DauDitCimSession -CimSession $session }
    }
}

[pscustomobject]@{
    PSTypeName = 'DauDit.Scanner'
    Name       = 'Windows'
    Protocol   = 'SMB'
    ConfigKey  = 'windows'
    Order      = 30
    Applies    = {
        param($HostInfo, $Config, $Done)
        # SMB is open and the Samba scanner did not already claim this host.
        ($HostInfo.OpenPorts -contains 'SMB') -and ($Done -notcontains 'Samba')
    }
    Scan       = {
        param($HostInfo, $Config, [System.Management.Automation.PSCredential]$Credential)
        # a clear error instead of "New-CimSession is not recognized" when DauDit runs on Linux/macOS.
        # The proposal: "Enkel de Windows-scanner vraagt een Windows-host." The host becomes an error finding, the scan goes on.
        if (-not (Test-DauDitIsWindows)) {
            throw 'The Windows scanner needs DauDit to run on Windows (CIM/WinRM and Get-Acl over SMB). Run the scan from a Windows machine.'
        }
        Get-DauDitWindowsShare -ComputerName $HostInfo.ComputerName -Config $Config -Credential $Credential
    }
}
