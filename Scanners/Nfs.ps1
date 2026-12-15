# Scanner: NFS. Reads the exports over SSH ('exportfs -v', or /etc/exports as fallback) and flags open exports.

function ConvertFrom-DauDitNfsExport {
    <#
    .SYNOPSIS
        Parses 'exportfs -v' output or an /etc/exports file into one object per (export path, client).
    .DESCRIPTION
        Both formats are: a path, then one or more clients, each with options in brackets.
            /srv/public   *(rw,no_root_squash) 10.0.0.0/24(ro)       <- /etc/exports
            /srv/public   <world>(sync,wdelay,rw,root_squash,...)    <- exportfs -v
        Differences handled here:
          - exportfs -v puts the client on the next (indented) line when the path is long
          - /etc/exports allows '\' line continuation, '#' comments, quoted paths with spaces,
            a client without brackets (= default options) and '-opts' defaults for the whole line
          - '<world>' (exportfs) and '*' (exports) both mean: every client
        Sources: exports(5) man page, https://man7.org/linux/man-pages/man5/exports.5.html
    .EXAMPLE
        ConvertFrom-DauDitNfsExport -Line (Get-Content .\exportfs-v.txt)
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Line)

    # Glue continuation lines ("...\" + newline) back together first.
    $text = ($Line -join "`n") -replace '\\\r?\n', ' '

    $path = $null
    $defaults = @()
    foreach ($raw in $text -split "`n") {
        $lineText = ($raw -replace '#.*$', '').Trim()
        if (-not $lineText) { continue }

        # A line that starts with a path (optionally in quotes) starts a new export.
        # A line without a path continues the previous export (wrapped exportfs -v output).
        if ($lineText -match '^(?:"(?<path>[^"]+)"|(?<path>/\S*))\s*(?<rest>.*)$') {
            $path = $Matches.path
            $defaults = @()
            $lineText = $Matches.rest
        }
        if (-not $path) { continue }

        foreach ($token in ($lineText -split '\s+' | Where-Object { $_ })) {
            if ($token.StartsWith('-')) { $defaults = $token.Substring(1) -split ','; continue }

            if ($token -match '^(?<client>[^(]*)\((?<options>[^)]*)\)$') {
                $client = $Matches.client
                $options = @($Matches.options -split ',' | Where-Object { $_ })
            }
            else {
                $client = $token
                $options = $defaults
            }
            # An empty client ("/srv (rw)") and '<world>' both mean every client.
            if (-not $client -or $client -eq '<world>') { $client = '*' }

            [pscustomobject]@{
                Path    = $path
                Client  = $client
                Options = @($options)
            }
        }
    }
}

function Get-DauDitNfsFinding {
    <#
    .SYNOPSIS
        Applies the NFS rules to one (export, client) pair. Pure function: no SSH, easy to test.
    .DESCRIPTION
        NFS defaults when an option is missing: ro and root_squash (exports(5)).
          NFS-WORLD-RW-NO-ROOT-SQUASH  Critical  every client, rw and no_root_squash (root on any machine = root here)
          NFS-NO-ROOT-SQUASH           High      no_root_squash for a specific client
          NFS-WORLD-WRITE              High      rw for every client
          NFS-WORLD-READ               Medium    ro for every client
          NFS-EXPORT                   Info      always: who has access, for the per-share access list
    #>
    [CmdletBinding()]
    [OutputType('DauDit.Finding')]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)]$Export,
        [ValidateSet('exportfs -v', '/etc/exports')][string]$ReadFrom = 'exportfs -v'
    )

    $isWorld = $Export.Client -eq '*'
    $isWritable = $Export.Options -contains 'rw'
    $noRootSquash = $Export.Options -contains 'no_root_squash'

    $common = @{
        ComputerName = $ComputerName; Protocol = 'NFS'; Category = 'Permission'; Share = $Export.Path
        Path = $Export.Path; Principal = $Export.Client; Rights = ($Export.Options -join ','); Source = 'exports'
    }
    $who = if ($isWorld) { 'every client' } else { "client $($Export.Client)" }

    New-DauDitFinding @common -RuleId 'NFS-EXPORT' -Severity Info -Message "NFS export for $who (read from $ReadFrom)."

    if ($isWorld -and $isWritable -and $noRootSquash) {
        New-DauDitFinding @common -RuleId 'NFS-WORLD-RW-NO-ROOT-SQUASH' -Severity Critical `
            -Message 'Every client can write, and root on any client is root on this export.' `
            -Recommendation 'Limit the export to known clients and remove no_root_squash.'
        return
    }
    if ($noRootSquash) {
        New-DauDitFinding @common -RuleId 'NFS-NO-ROOT-SQUASH' -Severity High `
            -Message "no_root_squash: root on $who is root on this export." -Recommendation 'Remove no_root_squash (root_squash is the default).'
    }
    if ($isWorld -and $isWritable) {
        New-DauDitFinding @common -RuleId 'NFS-WORLD-WRITE' -Severity High `
            -Message 'Every client can write to this export.' -Recommendation 'Replace * with the subnet or hosts that need access.'
    }
    elseif ($isWorld) {
        New-DauDitFinding @common -RuleId 'NFS-WORLD-READ' -Severity Medium `
            -Message 'Every client can read this export.' -Recommendation 'Replace * with the subnet or hosts that need access.'
    }
}

function Get-DauDitNfsExport {
    <#
    .SYNOPSIS
        NFS scanner: reads the exports of one host over SSH and returns findings and share records.
    .DESCRIPTION
        'exportfs -v' shows the exports the NFS server really uses, but usually needs root.
        DauDit tries 'sudo -n' (-n = never ask a password; needs one sudoers line, see README).
        If that fails, it reads /etc/exports and /etc/exports.d/*.exports instead, which every user can read.
    .EXAMPLE
        Get-DauDitNfsExport -ComputerName 10.0.0.20 -Config $config
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)]$Config,
        [System.Management.Automation.PSCredential]$Credential   # unused: NFS uses the SSH key from the config
    )

    $settings = $Config.scanners.nfs
    $ssh = @{ ComputerName = $ComputerName; User = $settings.sshUser; KeyPath = $settings.sshKeyPath }

    $readFrom = 'exportfs -v'
    $result = Invoke-DauDitSsh @ssh -Command 'sudo -n /usr/sbin/exportfs -v'
    if ($result.ExitCode -ne 0) {
        Write-Verbose "[$ComputerName] exportfs -v not allowed ($($result.Error)); reading /etc/exports."
        $readFrom = '/etc/exports'
        $result = Invoke-DauDitSsh @ssh -Command 'cat /etc/exports /etc/exports.d/*.exports 2>/dev/null'
    }

    $exports = @(ConvertFrom-DauDitNfsExport -Line $result.Output)
    if ($exports.Count -eq 0) {
        New-DauDitFinding -ComputerName $ComputerName -Protocol NFS -Category Discovery -RuleId 'NFS-NO-EXPORTS' -Severity Info `
            -Message "NFS port is open but no exports were found (read from $readFrom)."
        return
    }

    foreach ($export in $exports) { Get-DauDitNfsFinding -ComputerName $ComputerName -Export $export -ReadFrom $readFrom }
    # One share record per export path (not per client). ContentScan is off: NFS content scan is extra #3.
    foreach ($exportPath in @($exports.Path | Select-Object -Unique)) {
        New-DauDitShare -ComputerName $ComputerName -Protocol NFS -Name $exportPath -LocalPath $exportPath -ContentScan $false
    }
}

[pscustomobject]@{
    PSTypeName = 'DauDit.Scanner'
    Name       = 'NFS'
    Protocol   = 'NFS'
    ConfigKey  = 'nfs'
    Order      = 20
    Applies    = {
        param($HostInfo, $Config, $Done)
        if ($HostInfo.OpenPorts -notcontains 'NFS') { return $false }
        # The exports can only be read over SSH; say so instead of silently skipping the host.
        if ($HostInfo.OpenPorts -notcontains 'SSH') { throw 'NFS port is open, but SSH is closed: cannot read the exports.' }
        $true
    }
    Scan       = {
        param($HostInfo, $Config, [System.Management.Automation.PSCredential]$Credential)
        Get-DauDitNfsExport -ComputerName $HostInfo.ComputerName -Config $Config
    }
}
