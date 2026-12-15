function Import-DauDitConfig {
    <#
    .SYNOPSIS
        Loads the DauDit JSON config and validates it before any scanning starts.
    .DESCRIPTION
        Throws one error that lists every problem found, so the user can fix the file in one go.
        The config never contains passwords: Windows uses the current account or -Credential,
        Linux hosts use an SSH key path.
    .EXAMPLE
        $config = Import-DauDitConfig -Path .\daudit.config.json
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
        [string]$Path
    )

    try {
        $config = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        throw "Config '$Path' is not valid JSON: $($_.Exception.Message)"
    }

    $problems = [System.Collections.Generic.List[string]]::new()

    foreach ($key in 'schemaVersion', 'targets', 'discovery', 'scanners', 'content', 'detectors', 'report', 'logging') {
        if (-not ($config.PSObject.Properties.Name -contains $key)) { $problems.Add("Missing section '$key'.") }
    }
    if ($problems.Count -gt 0) { throw ("Invalid config '{0}':`n - {1}" -f $Path, ($problems -join "`n - ")) }

    if ($config.schemaVersion -ne 1) { $problems.Add("schemaVersion must be 1 (found '$($config.schemaVersion)').") }

    if (-not $config.targets.ipRanges -or @($config.targets.ipRanges).Count -eq 0) {
        $problems.Add('targets.ipRanges needs at least one range.')
    }
    else {
        foreach ($range in $config.targets.ipRanges) {
            if (-not (Test-DauDitIpRange -Range $range)) {
                $problems.Add("targets.ipRanges: '$range' is not a valid IP, CIDR (10.0.0.0/24) or range (10.0.0.1-10.0.0.50).")
            }
        }
    }

    $d = $config.discovery
    if (-not ($d.timeoutMs -is [ValueType]) -or $d.timeoutMs -lt 50 -or $d.timeoutMs -gt 10000) {
        $problems.Add('discovery.timeoutMs must be a number between 50 and 10000.')
    }
    if (-not ($d.throttleLimit -is [ValueType]) -or $d.throttleLimit -lt 1 -or $d.throttleLimit -gt 512) {
        $problems.Add('discovery.throttleLimit must be a number between 1 and 512.')
    }
    foreach ($port in 'smb', 'nfs', 'ssh') {
        $value = $d.ports.$port
        if (-not ($value -is [ValueType]) -or $value -lt 1 -or $value -gt 65535) {
            $problems.Add("discovery.ports.$port must be a port number (1-65535).")
        }
    }

    # Scanners: optional thread count and time-out, SSH settings for the Linux scanners.
    $sc = $config.scanners
    $scanThrottle = Get-DauDitSetting -Object $sc -Name 'throttleLimit' -Default 8
    if (-not ($scanThrottle -is [ValueType]) -or $scanThrottle -lt 1 -or $scanThrottle -gt 512) {
        $problems.Add('scanners.throttleLimit must be a number between 1 and 512.')
    }
    $hostTimeout = Get-DauDitSetting -Object $sc -Name 'hostTimeoutSeconds' -Default 300
    if (-not ($hostTimeout -is [ValueType]) -or $hostTimeout -lt 1 -or $hostTimeout -gt 86400) {
        $problems.Add('scanners.hostTimeoutSeconds must be a number between 1 and 86400.')
    }
    foreach ($name in 'samba', 'nfs') {
        $settings = Get-DauDitSetting -Object $sc -Name $name
        if (-not (Get-DauDitSetting -Object $settings -Name 'enabled' -Default $false)) { continue }
        foreach ($key in 'sshUser', 'sshKeyPath') {
            if (-not (Get-DauDitSetting -Object $settings -Name $key)) { $problems.Add("scanners.$name.$key is required when the $name scanner is enabled.") }
        }
    }
    $depth = Get-DauDitSetting -Object (Get-DauDitSetting -Object $sc -Name 'windows') -Name 'maxGroupDepth' -Default 10
    if (-not ($depth -is [ValueType]) -or $depth -lt 1 -or $depth -gt 100) {
        $problems.Add('scanners.windows.maxGroupDepth must be a number between 1 and 100.')
    }

    $c = $config.content
    if (-not ($c.maxFileSizeMB -is [ValueType]) -or $c.maxFileSizeMB -le 0) { $problems.Add('content.maxFileSizeMB must be greater than 0.') }
    if (-not ($c.maxDepth -is [ValueType]) -or $c.maxDepth -lt 0) { $problems.Add('content.maxDepth must be 0 or more.') }
    $shareTimeout = Get-DauDitSetting -Object $c -Name 'shareTimeoutSeconds' -Default 1800
    if (-not ($shareTimeout -is [ValueType]) -or $shareTimeout -lt 1 -or $shareTimeout -gt 86400) {
        $problems.Add('content.shareTimeoutSeconds must be a number between 1 and 86400.')
    }
    foreach ($ext in @($c.includeExtensions)) {
        if ($ext -notmatch '^\.[A-Za-z0-9]+$') { $problems.Add("content.includeExtensions: '$ext' must look like '.txt'.") }
    }

    foreach ($pattern in @($config.detectors.password.patterns)) {
        try { [void][regex]::new($pattern) }
        catch { $problems.Add("detectors.password.patterns: '$pattern' is not a valid regex.") }
    }
    foreach ($domain in @($config.detectors.personalEmail.domains)) {
        if ($domain -notmatch '^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$') { $problems.Add("detectors.personalEmail.domains: '$domain' is not a domain.") }
    }

    # Exceptions (optional section): accepted findings. See Find-DauDitException for how they match.
    # Unknown keys are refused: a typo like "computername" vs "computerName" is fine (JSON keys are read
    # case-insensitively), but "server" instead of "computerName" would silently match every host.
    $allowedKeys = 'ruleId', 'computerName', 'share', 'path', 'principal', 'reason'
    foreach ($exception in @((Get-DauDitSetting -Object $config -Name 'exceptions' -Default @()) | Where-Object { $_ })) {
        $ruleId = Get-DauDitSetting -Object $exception -Name 'ruleId'
        $reason = Get-DauDitSetting -Object $exception -Name 'reason'
        if (-not $ruleId -or -not $reason) { $problems.Add('Every entry in exceptions needs a ruleId and a reason.') }
        elseif ($ruleId -notmatch '^[A-Za-z0-9*?-]+$') { $problems.Add("exceptions: ruleId '$ruleId' may only contain letters, digits, - and the wildcards * ?.") }
        foreach ($key in $exception.PSObject.Properties.Name) {
            if ($key -notin $allowedKeys) { $problems.Add("exceptions: unknown key '$key' (allowed: $($allowedKeys -join ', ')).") }
        }
    }

    $formats = @(Get-DauDitSetting -Object $config.report -Name 'formats' -Default @())
    foreach ($format in $formats) {
        if ($format -notin 'Html', 'Csv') { $problems.Add("report.formats: '$format' must be Html or Csv.") }
    }
    if ($formats.Count -gt 0 -and -not ((Get-DauDitSetting -Object $config.report -Name 'outputPath') -is [string] -and $config.report.outputPath)) {
        $problems.Add('report.outputPath must be a folder path when report.formats is not empty.')
    }

    $level = Get-DauDitSetting -Object $config.logging -Name 'level' -Default 'Info'
    if ($level -notin 'Info', 'Warning', 'Error') { $problems.Add("logging.level '$level' must be Info, Warning or Error.") }

    if ($problems.Count -gt 0) {
        throw ("Invalid config '{0}':`n - {1}" -f $Path, ($problems -join "`n - "))
    }

    Write-Verbose "Config '$Path' loaded: $(@($config.targets.ipRanges).Count) IP range(s)."
    $config
}
