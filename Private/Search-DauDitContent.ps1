function Get-DauDitDetector {
    <#
    .SYNOPSIS
        Returns the enabled detectors, each with its final regex pattern(s) filled in from the config.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Config)

    foreach ($detector in $script:DauDitDetectors) {
        $settings = $Config.detectors.($detector.Name)
        if (-not $settings -or -not $settings.enabled) { continue }

        $patterns = switch ($detector.Name) {
            'Password' { @($settings.patterns) }
            'PersonalEmail' {
                $domains = (@($settings.domains) | ForEach-Object { [regex]::Escape($_) }) -join '|'
                if ($domains) { '(?i)\b[A-Z0-9._%+-]+@(?:' + $domains + ')\b' }
            }
            default { @($detector.Pattern) }
        }
        if (-not $patterns) { continue }

        [pscustomobject]@{
            Name     = $detector.Name
            RuleId   = $detector.RuleId
            Severity = $detector.Severity
            Patterns = @($patterns)
            Test     = $detector.Test
            Mask     = $detector.Mask
        }
    }
}

function Search-DauDitContent {
    <#
    .SYNOPSIS
        Scans the files under a folder (or UNC share path) with every enabled detector.
    .DESCRIPTION
        - Only files with an extension from content.includeExtensions, within content.maxFileSizeMB
          and content.maxDepth, and not matching content.excludePaths are read.
        - Files that look binary (NUL byte in the first 8 KB) are skipped.
        - A match is only reported when it passes the detector's own check (checksum).
        - Findings contain the masked value only, never the raw match.
        - An unreadable file becomes an Error finding; the scan continues.
        - Files are handled one by one as Get-ChildItem finds them (pipeline), not listed all first:
          a folder with 500 000 files never sits in memory as one big list.
        - -Depth and -NoRecurse override content.maxDepth; Invoke-DauDitScan uses them for the parts of a split share
          (see Get-DauDitContentScanUnit).
    .EXAMPLE
        Search-DauDitContent -Path '\\FS01\Finance' -Config $config -ComputerName FS01 -Share Finance
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)]$Config,
        [Parameter(Mandatory)][string]$ComputerName,
        [string]$Share,
        [ValidateRange(0, 1000)][int]$Depth,
        [switch]$NoRecurse
    )

    $detectors = @(Get-DauDitDetector -Config $Config)
    if ($detectors.Count -eq 0) { Write-Verbose 'No detectors enabled.'; return }

    $extensions = @($Config.content.includeExtensions | ForEach-Object { $_.ToLowerInvariant() })
    $maxBytes = [long]($Config.content.maxFileSizeMB * 1MB)
    $excludes = @($Config.content.excludePaths)
    $skipped = 0

    # a share path that can't be reached at all is one ERR-UNREACHABLE finding, not "access denied".
    # (Seen in a real test run on Linux: UNC paths like \\server\share only work when DauDit runs on Windows.)
    if (-not (Test-Path -LiteralPath $Path)) {
        New-DauDitFinding -ComputerName $ComputerName -Protocol Content -Category Error -RuleId 'ERR-UNREACHABLE' `
            -Severity Info -Share $Share -Path $Path -Message "Share path '$Path' is not reachable (offline, no access, or DauDit is not running on Windows)."
        return
    }

    # Which files: the whole tree up to the depth, or (-NoRecurse) only the files directly in $Path.
    # -Depth also turns on -Recurse, so it is only passed when recursing.
    $listParams = @{ LiteralPath = $Path; File = $true; ErrorAction = 'SilentlyContinue'; ErrorVariable = 'listErrors' }
    if (-not $NoRecurse) {
        $listParams['Recurse'] = $true
        $listParams['Depth'] = if ($PSBoundParameters.ContainsKey('Depth')) { $Depth } else { [int]$Config.content.maxDepth }
    }

    # ForEach-Object handles each file as soon as Get-ChildItem finds it.
    # Inside a ForEach-Object scriptblock, 'return' means "go on with the next file" (like 'continue' in a foreach loop;
    # 'continue' itself would stop the whole pipeline here). $skipped is the variable of this function: the
    # ForEach-Object scriptblock runs in the same scope.
    Get-ChildItem @listParams | ForEach-Object {
        $file = $_
        $isExcluded = $false
        foreach ($pattern in $excludes) { if ($file.FullName -like $pattern) { $isExcluded = $true; break } }
        if ($isExcluded -or $extensions -notcontains $file.Extension.ToLowerInvariant() -or $file.Length -gt $maxBytes) {
            $skipped++; return
        }

        try {
            if (Test-DauDitBinaryFile -Path $file.FullName) { $skipped++; return }
            $lines = @(Get-Content -LiteralPath $file.FullName -ErrorAction Stop)
        }
        catch {
            New-DauDitFinding -ComputerName $ComputerName -Protocol Content -Category Error -RuleId 'ERR-ACCESS-DENIED' `
                -Severity Info -Share $Share -Path $file.FullName -Message "Could not read file: $($_.Exception.Message)"
            return
        }
        if ($lines.Count -eq 0) { return }

        foreach ($detector in $detectors) {
            # Select-String per detector: with several patterns at once, a line only reports the first pattern that hits.
            $hits = $lines | Select-String -Pattern $detector.Patterns -AllMatches -CaseSensitive
            foreach ($hit in $hits) {
                foreach ($match in $hit.Matches) {
                    if (-not (& $detector.Test $match.Value)) { continue }
                    New-DauDitFinding -ComputerName $ComputerName -Protocol Content -Category Content `
                        -RuleId $detector.RuleId -Severity $detector.Severity -Share $Share -Path $file.FullName `
                        -Detector $detector.Name -MaskedValue (& $detector.Mask $match.Value) -LineNumber $hit.LineNumber `
                        -Message "$($detector.Name) found in file."
                }
            }
        }
    }

    # Folders that could not be listed (collected by -ErrorVariable while the pipeline ran).
    foreach ($listError in $listErrors) {
        # Only a real "no rights" error is ERR-ACCESS-DENIED; anything else (a folder deleted during the scan, a path
        # that is too long) is ERR-SCANNER-FAILED, so the report doesn't send the admin looking for a rights problem.
        $ruleId = if ($listError.Exception -is [System.UnauthorizedAccessException]) { 'ERR-ACCESS-DENIED' } else { 'ERR-SCANNER-FAILED' }
        New-DauDitFinding -ComputerName $ComputerName -Protocol Content -Category Error -RuleId $ruleId `
            -Severity Info -Share $Share -Path "$($listError.TargetObject)" -Message "Could not list folder: $($listError.Exception.Message)"
    }

    if ($skipped -gt 0) {
        New-DauDitFinding -ComputerName $ComputerName -Protocol Content -Category Discovery -RuleId 'CONTENT-SKIPPED' `
            -Severity Info -Share $Share -Path $Path -Message "$skipped file(s) skipped (type, size, exclusion or binary)."
    }
}

function Test-DauDitBinaryFile {
    <#
    .SYNOPSIS
        $true when a file looks binary: a NUL byte in the first 8 KB.
    .DESCRIPTION
        Text files (in UTF-8 or ANSI) practically never contain a NUL byte; images, zips and executables nearly always do.
        Only the first 8 KB is read, so this is cheap even for big files.
    .EXAMPLE
        Test-DauDitBinaryFile -Path .\photo.jpg   # True
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][string]$Path)
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        $buffer = [byte[]]::new(8192)
        $read = $stream.Read($buffer, 0, $buffer.Length)
        [Array]::IndexOf($buffer, [byte]0, 0, $read) -ge 0
    }
    finally { $stream.Dispose() }
}
