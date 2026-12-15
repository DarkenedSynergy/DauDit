function Invoke-DauDitScan {
    <#
    .SYNOPSIS
        Runs a DauDit audit: finds file share hosts, checks who can access what, and scans for sensitive data.
    .DESCRIPTION
        Reads all settings from a JSON config file (see Examples\daudit.config.json).
        The audit is read-only: DauDit never changes rights or files.

        The scan runs in four rounds. Every round runs in parallel on a RunspacePool (Invoke-DauDitParallel):
          1. Discovery      one job per IP address: TCP port scan (SMB 445, NFS 2049, SSH 22)
          2. Host scans     one job per host found: the Windows, Samba and NFS scanners that apply
          3. AD expansion   one job per AD group or user found in the Windows rights: nested groups -> real users
          4. Content scan   one job per part of an SMB/Samba share (root files, each top-level folder):
                            the detectors (IBAN, RRN, password, personal email). A big share uses several threads.
        After the rounds, the main thread:
          - marks findings that match a config exception (property Exception = the reason; they stay in the output),
          - writes the HTML and/or CSV report to report.outputPath (only the scanning account can read them),
          - returns every finding to the pipeline.
        A host or share that fails (unreachable, time-out, access denied) becomes an Error finding.
        It never stops the scan, also not in other threads.
    .PARAMETER ConfigPath
        Path to the DauDit JSON config file.
    .PARAMETER ThrottleLimit
        Number of parallel threads for the IP-range scan. Overrides discovery.throttleLimit in the config.
        Host scans and the content scan use scanners.throttleLimit (default 8): they are heavier per job.
    .PARAMETER Credential
        Account for the CIM (WinRM) connection to Windows hosts. Without it, the current account is used.
        NTFS rights and the content scan always use the account that runs PowerShell.
    .EXAMPLE
        Import-Module .\DauDit\DauDit.psd1
        Invoke-DauDitScan -ConfigPath .\daudit.config.json -Verbose
    .EXAMPLE
        Invoke-DauDitScan -ConfigPath .\daudit.config.json | Where-Object Severity -in 'Critical', 'High'
    .EXAMPLE
        $findings = Invoke-DauDitScan -ConfigPath .\daudit.config.json -InformationAction SilentlyContinue
        Same scan without the "report written" lines on screen.
    .OUTPUTS
        DauDit.Finding
    #>
    [CmdletBinding()]
    [OutputType('DauDit.Finding')]
    param(
        [Parameter(Mandatory)]
        [ValidateScript({
                if (-not (Test-Path -LiteralPath $_ -PathType Leaf)) { throw "Config file '$_' not found." }
                if ([System.IO.Path]::GetExtension($_) -ne '.json') { throw "Config file '$_' must be a .json file." }
                $true
            })]
        [string]$ConfigPath,

        [ValidateRange(1, 512)]
        [int]$ThrottleLimit,

        [System.Management.Automation.PSCredential]
        [System.Management.Automation.Credential()]
        $Credential = [System.Management.Automation.PSCredential]::Empty
    )

    # The "report written" lines use the information stream. Show them unless the user chose otherwise.
    if (-not $PSBoundParameters.ContainsKey('InformationAction')) { $InformationPreference = 'Continue' }
    $started = Get-Date

    $config = Import-DauDitConfig -Path $ConfigPath

    $script:DauDitLogLevel = Get-DauDitSetting -Object $config.logging -Name 'level' -Default 'Info'
    $script:DauDitLogPath = $null   # no log file from an earlier scan
    if ($config.logging.path) {
        if (-not (Test-Path -LiteralPath $config.logging.path)) { [void](New-Item -ItemType Directory -Path $config.logging.path) }
        $script:DauDitLogPath = Join-Path -Path $config.logging.path -ChildPath ('daudit-{0:yyyyMMdd-HHmmss}.log' -f (Get-Date))
    }
    Write-DauDitLog "Scan started with config '$ConfigPath'."

    # ---- Round 1: discovery (parallel per IP address) ----
    $throttle = if ($PSBoundParameters.ContainsKey('ThrottleLimit')) { $ThrottleLimit } else { [int]$config.discovery.throttleLimit }
    $exclude = @(Get-DauDitSetting -Object $config.targets -Name 'excludeHosts' -Default @())
    $addresses = @(Expand-DauDitIpRange -Range @($config.targets.ipRanges) -Exclude $exclude)
    Write-DauDitLog "Round 1: scanning $($addresses.Count) address(es) with $throttle thread(s)."

    $ports = @{
        SMB = [int]$config.discovery.ports.smb
        NFS = [int]$config.discovery.ports.nfs
        SSH = [int]$config.discovery.ports.ssh
    }
    $hosts = [System.Collections.Generic.List[object]]::new()
    $findings = [System.Collections.Generic.List[object]]::new()   # every finding of every round, for the report
    foreach ($result in @(Find-DauDitHost -IpAddress $addresses -Port $ports -TimeoutMs ([int]$config.discovery.timeoutMs) -ThrottleLimit $throttle)) {
        if ($result.PSObject.TypeNames -contains 'DauDit.Finding') { $findings.Add($result); continue }   # error from a job
        $hosts.Add($result)
        Write-DauDitLog "Host $($result.IPAddress): open $($result.OpenPorts -join ', ')."
        $findings.Add((New-DauDitFinding -ComputerName $result.IPAddress -Protocol Discovery -Category Discovery -RuleId 'DISC-HOST' `
            -Severity Info -Message "Open: $($result.OpenPorts -join ', ')."))
    }

    # ---- Round 2: scanners (parallel per host) ----
    $scanThrottle = [int](Get-DauDitSetting -Object $config.scanners -Name 'throttleLimit' -Default 8)
    $hostTimeout = [int](Get-DauDitSetting -Object $config.scanners -Name 'hostTimeoutSeconds' -Default 300)
    Write-DauDitLog "Round 2: scanning shares on $($hosts.Count) host(s) with $scanThrottle thread(s)."

    $shares = [System.Collections.Generic.List[object]]::new()
    $hostJob = {
        param($hostInfo, $cfg, [System.Management.Automation.PSCredential]$cred)
        Invoke-DauDitHostScan -HostInfo $hostInfo -Config $cfg -Credential $cred
    }
    foreach ($item in @(Invoke-DauDitParallel -InputObject $hosts.ToArray() -ScriptBlock $hostJob -ArgumentList $config, $Credential `
                -ThrottleLimit $scanThrottle -TimeoutSeconds $hostTimeout -NameProperty 'IPAddress' -Activity 'DauDit: scanning shares')) {
        if ($item.PSObject.TypeNames -contains 'DauDit.Share') { $shares.Add($item) } else { $findings.Add($item) }
    }
    Write-DauDitLog "Round 2: $($shares.Count) share(s) found."

    # ---- Round 3: AD group expansion (parallel per unique principal) ----
    $windows = $config.scanners.windows
    if ((Get-DauDitSetting -Object $windows -Name 'enabled' -Default $false) -and (Get-DauDitSetting -Object $windows -Name 'expandGroups' -Default $false)) {
        $principals = @($findings | Where-Object { $_.Protocol -eq 'SMB' -and $_.RuleId -eq 'PERM-ACCESS' -and $_.Principal } |
                ForEach-Object { $_.Principal } | Where-Object { Test-DauDitAdPrincipal -Principal $_ } | Sort-Object -Unique)
        Write-DauDitLog "Round 3: expanding $($principals.Count) AD principal(s)."

        $maxDepth = [int](Get-DauDitSetting -Object $windows -Name 'maxGroupDepth' -Default 10)
        $expandJob = { param($principal, $depth) Resolve-DauDitGroupMember -Principal $principal -MaxDepth $depth }
        $expanded = @{}
        foreach ($item in @(Invoke-DauDitParallel -InputObject $principals -ScriptBlock $expandJob -ArgumentList $maxDepth `
                    -ThrottleLimit $scanThrottle -TimeoutSeconds $hostTimeout -ErrorProtocol SMB -Activity 'DauDit: expanding AD groups')) {
            if ($item.PSObject.TypeNames -contains 'DauDit.Finding') { $findings.Add($item); continue }
            $expanded[$item.Principal] = $item.Users
            foreach ($note in $item.Notes) { Write-DauDitLog "AD: $note" -Level Warning }
        }
        # Every rights finding for that principal gets the list of real users (all rule ids, not only PERM-ACCESS).
        foreach ($finding in $findings) {
            if ($finding.Principal -and $expanded.ContainsKey($finding.Principal)) { $finding.ExpandedUsers = $expanded[$finding.Principal] }
        }
    }

    # ---- Round 4: content scan (parallel per part of a share) ----
    # 4a: split every share into parts (root files + one part per top-level folder), one job per share, so that
    #     4b can spread one big share over several threads. Listing a share is a network call that can hang on an
    #     offline server, which is why 4a runs in parallel too.
    # 4b: one job per part: the detectors on the files.
    if (Get-DauDitSetting -Object $config.content -Name 'enabled' -Default $false) {
        $toScan = @($shares | Where-Object { $_.ContentScan -and $_.UncPath })
        $shareTimeout = [int](Get-DauDitSetting -Object $config.content -Name 'shareTimeoutSeconds' -Default 1800)
        $maxDepth = [int]$config.content.maxDepth

        $units = [System.Collections.Generic.List[object]]::new()
        $splitJob = { param($share, $depth) Get-DauDitContentScanUnit -Share $share -MaxDepth $depth }
        foreach ($item in @(Invoke-DauDitParallel -InputObject $toScan -ScriptBlock $splitJob -ArgumentList $maxDepth `
                    -ThrottleLimit $scanThrottle -TimeoutSeconds $hostTimeout -NameProperty 'UncPath' -ErrorProtocol Content `
                    -Activity 'DauDit: listing share folders')) {
            if ($item.PSObject.TypeNames -contains 'DauDit.ScanUnit') { $units.Add($item) } else { $findings.Add($item) }
        }
        Write-DauDitLog "Round 4: content scan of $($toScan.Count) share(s), split into $($units.Count) part(s)."

        $contentJob = {
            param($unit, $cfg)
            Search-DauDitContent -Path $unit.Path -Config $cfg -ComputerName $unit.ComputerName -Share $unit.Share `
                -Depth $unit.Depth -NoRecurse:(-not $unit.Recurse)
        }
        foreach ($item in @(Invoke-DauDitParallel -InputObject $units.ToArray() -ScriptBlock $contentJob -ArgumentList $config `
                    -ThrottleLimit $scanThrottle -TimeoutSeconds $shareTimeout -NameProperty 'Path' -ErrorProtocol Content `
                    -Activity 'DauDit: scanning file contents')) {
            $findings.Add($item)
        }
    }

    # ---- Exceptions (main thread) ----
    # A matching finding keeps all its data and gets the reason in Exception. The report lists it separately.
    $exceptions = @(Get-DauDitSetting -Object $config -Name 'exceptions' -Default @() | Where-Object { $_ })
    $used = [System.Collections.Generic.HashSet[object]]::new()
    foreach ($finding in $findings) {
        if (-not $finding.PSObject.Properties['Exception']) { continue }   # not a DauDit.Finding
        $match = Find-DauDitException -Finding $finding -Exception $exceptions
        if ($match) { $finding.Exception = [string]$match.reason; [void]$used.Add($match) }
    }
    foreach ($exception in $exceptions) {
        # An exception that matches nothing is probably outdated (share renamed, server gone) or has a typo.
        if (-not $used.Contains($exception)) { Write-DauDitLog "Exception for rule '$($exception.ruleId)' matched no finding." -Level Warning }
    }
    if ($exceptions.Count -gt 0) { Write-DauDitLog "Exceptions: $(@($findings | Where-Object { $_.PSObject.Properties['Exception'] -and $_.Exception }).Count) finding(s) accepted." }

    # ---- Report (main thread) ----
    $summary = @{ Started = $started; Finished = Get-Date; ConfigPath = $ConfigPath; Hosts = $hosts.Count; Shares = $shares.Count }
    try {
        foreach ($file in @(Export-DauDitReport -Finding $findings.ToArray() -Config $config -Summary $summary -Timestamp $started)) {
            Write-DauDitLog "Report written: $($file.FullName)"
            Write-Information "DauDit report: $($file.FullName)" -Tags 'DauDit'
        }
    }
    catch {
        # The findings are still returned below, so a full disk or a bad folder never loses the scan result.
        Write-DauDitLog "Writing the report failed: $($_.Exception.Message)" -Level Error
        Write-Error -Message "DauDit: writing the report failed: $($_.Exception.Message)" -ErrorAction Continue
    }

    # One finding at a time to the pipeline (not the List object itself), matching [OutputType('DauDit.Finding')].
    foreach ($finding in $findings) { $finding }
    Write-DauDitLog "Scan finished: $($hosts.Count) host(s), $($shares.Count) share(s), $($findings.Count) finding(s)."
}
