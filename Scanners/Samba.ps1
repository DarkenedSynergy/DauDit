# Scanner: Samba. Reads the effective Samba config over SSH with 'testparm -s' and flags weak shares.
# Like a detector file, this file defines its functions and then outputs one scanner object (bottom).

function ConvertFrom-DauDitSambaConfig {
    <#
    .SYNOPSIS
        Parses 'testparm -s' output (smb.conf INI format) into one object per [section].
    .DESCRIPTION
        testparm -s prints the config Samba really uses: includes resolved, synonyms normalised
        ('writable = yes' becomes 'read only = No') and default values left out.
        Lines starting with # or ; are comments. Keys are stored lowercase without extra spaces.
    .EXAMPLE
        ConvertFrom-DauDitSambaConfig -Line (Get-Content .\testparm.txt)
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Line)

    $current = $null
    foreach ($raw in $Line) {
        $text = $raw.Trim()
        if (-not $text -or $text.StartsWith('#') -or $text.StartsWith(';')) { continue }

        if ($text -match '^\[(?<name>[^\]]+)\]$') {
            if ($current) { $current }
            $current = [pscustomobject]@{ Name = $Matches.name; Settings = @{} }   # @{} is case-insensitive
            continue
        }
        if ($current -and $text -match '^(?<key>[^=]+?)\s*=\s*(?<value>.*)$') {
            $key = ($Matches.key -replace '\s+', ' ').ToLowerInvariant()
            $current.Settings[$key] = $Matches.value.Trim()
        }
    }
    if ($current) { $current }
}

function Test-DauDitSambaYes {
    <#
    .SYNOPSIS
        $true when a Samba setting value means yes.
    .DESCRIPTION
        Samba accepts yes, true and 1 (any case) as a true boolean (smb.conf man page).
    .EXAMPLE
        Test-DauDitSambaYes -Value 'Yes'   # True
    #>
    param([AllowNull()][string]$Value)
    $Value -match '^(yes|true|1)$'
}

function Get-DauDitSambaFinding {
    <#
    .SYNOPSIS
        Applies the Samba rules to one share section. Pure function: no SSH, easy to test.
    .DESCRIPTION
        Rules (severity table in the design doc):
          SAMBA-GUEST-WRITE     High    guest access and writable
          SAMBA-GUEST-READ      Medium  guest access, read-only
          SAMBA-EVERYONE-WRITE  High    writable and no 'valid users' list: every account that can log in may write
          SAMBA-SHARE           Info    always: who has access, for the per-share access list
        Samba defaults when a key is missing: read only = yes, guest ok = no, valid users = everyone.
    #>
    [CmdletBinding()]
    [OutputType('DauDit.Finding')]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)]$Section
    )

    $s = $Section.Settings
    $isGuest = (Test-DauDitSambaYes $s['guest ok']) -or (Test-DauDitSambaYes $s['public']) -or (Test-DauDitSambaYes $s['guest only'])
    # 'read only = no' is what testparm prints; the synonyms are checked too in case raw smb.conf is parsed.
    $isWritable = ($s['read only'] -match '^(no|false|0)$') -or (Test-DauDitSambaYes $s['writable']) -or
        (Test-DauDitSambaYes $s['writeable']) -or (Test-DauDitSambaYes $s['write ok'])
    $validUsers = $s['valid users']

    $principal = if ($isGuest) { 'guest (anyone)' } elseif ($validUsers) { $validUsers } else { 'all Samba users' }
    $rights = if ($isWritable) { 'read, write' } else { 'read' }
    $common = @{
        ComputerName = $ComputerName; Protocol = 'Samba'; Category = 'Permission'; Share = $Section.Name
        Path = $s['path']; Principal = $principal; Rights = $rights; Source = 'smb.conf'
    }

    New-DauDitFinding @common -RuleId 'SAMBA-SHARE' -Severity Info -Message "Samba share '$($Section.Name)': $principal can $rights."

    if ($isGuest -and $isWritable) {
        New-DauDitFinding @common -RuleId 'SAMBA-GUEST-WRITE' -Severity High `
            -Message 'Guests (no password) can write to this share.' -Recommendation "Set 'guest ok = no' or 'read only = yes'."
    }
    elseif ($isGuest) {
        New-DauDitFinding @common -RuleId 'SAMBA-GUEST-READ' -Severity Medium `
            -Message 'Guests (no password) can read this share.' -Recommendation "Set 'guest ok = no' and use 'valid users'."
    }
    elseif ($isWritable -and -not $validUsers) {
        New-DauDitFinding @common -RuleId 'SAMBA-EVERYONE-WRITE' -Severity High `
            -Message 'Writable for every account that can log in (no valid users list).' -Recommendation "Add 'valid users = @group'."
    }
}

function Test-DauDitSambaHost {
    <#
    .SYNOPSIS
        Returns $true when the host has testparm, i.e. it is a Samba server (not a Windows server with SSH).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][string]$ComputerName, [Parameter(Mandatory)]$Config)
    $settings = $Config.scanners.samba
    $result = Invoke-DauDitSsh -ComputerName $ComputerName -User $settings.sshUser -KeyPath $settings.sshKeyPath -Command 'command -v testparm'
    $result.ExitCode -eq 0
}

function Get-DauDitSambaShare {
    <#
    .SYNOPSIS
        Samba scanner: reads 'testparm -s' over SSH and returns findings and share records for one host.
    .EXAMPLE
        Get-DauDitSambaShare -ComputerName 10.0.0.20 -Config $config
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)]$Config,
        [System.Management.Automation.PSCredential]$Credential   # unused: Samba uses the SSH key from the config
    )

    $settings = $Config.scanners.samba
    $result = Invoke-DauDitSsh -ComputerName $ComputerName -User $settings.sshUser -KeyPath $settings.sshKeyPath -Command 'testparm -s'
    if ($result.ExitCode -ne 0) { throw "testparm -s failed (exit code $($result.ExitCode)): $($result.Error)" }

    # [global] holds server settings; [printers] and [print$] are printer shares, not file shares.
    $skip = 'global', 'printers', 'print$'
    foreach ($section in ConvertFrom-DauDitSambaConfig -Line $result.Output) {
        if ($skip -contains $section.Name.ToLowerInvariant()) { continue }
        Get-DauDitSambaFinding -ComputerName $ComputerName -Section $section
        # [homes] maps to each user's own home folder, so there is no single share to scan.
        New-DauDitShare -ComputerName $ComputerName -Protocol Samba -Name $section.Name -LocalPath $section.Settings['path'] `
            -ContentScan ($section.Name -ne 'homes')
    }
}

# The scanner object. Invoke-DauDitHostScan runs scanners in Order and only when Applies returns $true.
[pscustomobject]@{
    PSTypeName = 'DauDit.Scanner'
    Name       = 'Samba'
    Protocol   = 'Samba'
    ConfigKey  = 'samba'
    Order      = 10    # before Windows: a host that runs Samba must not be scanned as a Windows server
    Applies    = {
        param($HostInfo, $Config, $Done)
        ($HostInfo.OpenPorts -contains 'SMB') -and ($HostInfo.OpenPorts -contains 'SSH') -and
        (Test-DauDitSambaHost -ComputerName $HostInfo.ComputerName -Config $Config)
    }
    Scan       = {
        param($HostInfo, $Config, [System.Management.Automation.PSCredential]$Credential)
        Get-DauDitSambaShare -ComputerName $HostInfo.ComputerName -Config $Config
    }
}
