function Invoke-DauDitParallel {
    <#
    .SYNOPSIS
        Runs a scriptblock once per input item on a RunspacePool (works on PowerShell 5.1 and 7).
    .DESCRIPTION
        This is the only place in DauDit that does threading.
        - Each job gets the item as its first argument, followed by -ArgumentList.
        - The DauDit module is imported into every runspace, so jobs can call module functions.
        - Jobs return their results; nothing is shared between threads, so no locking is needed.
        - A job that throws, or runs longer than -TimeoutSeconds, becomes an Error finding.
          One failing job never stops the others.
        - A job that is stopped after its time-out keeps what it already found (its output is
          collected while the job runs, in a PSDataCollection).
        - Progress and verbose output come from this (main) thread only.
        - Error findings name the item: -NameProperty picks a property of the item (e.g. 'IPAddress'),
          -ErrorProtocol sets their Protocol.
        - Tests: Pester mocks only exist in the test's own runspace. When $script:DauDitSequential is $true
          (set by the tests), the jobs run one by one in the current runspace, so mocks work. Same error handling.
    .EXAMPLE
        Invoke-DauDitParallel -InputObject 1..10 -ScriptBlock { param($n) $n * 2 } -ThrottleLimit 4
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$InputObject,
        [Parameter(Mandatory)][scriptblock]$ScriptBlock,
        [object[]]$ArgumentList = @(),
        [ValidateRange(1, 512)][int]$ThrottleLimit = 32,
        [ValidateRange(1, 86400)][int]$TimeoutSeconds = 300,
        [string]$Activity = 'DauDit',
        [string]$NameProperty,
        [ValidateSet('SMB', 'Samba', 'NFS', 'Discovery', 'Content')][string]$ErrorProtocol = 'Discovery',
        [switch]$NoModuleImport
    )

    if ($InputObject.Count -eq 0) { return }

    # The name used in error findings: a property of the item, or the item itself.
    $getName = {
        param($item)
        if ($NameProperty -and $item.PSObject.Properties[$NameProperty]) { "$($item.$NameProperty)" } else { "$item" }
    }

    if ($script:DauDitSequential) {
        foreach ($item in $InputObject) {
            try { & $ScriptBlock $item @ArgumentList }
            catch {
                New-DauDitFinding -ComputerName (& $getName $item) -Protocol $ErrorProtocol -Category Error -RuleId 'ERR-JOB-FAILED' `
                    -Severity Info -Message "Job failed: $($_.Exception.Message)"
            }
        }
        return
    }

    $sessionState = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    if (-not $NoModuleImport) {
        $sessionState.ImportPSModule((Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'DauDit.psd1'))
    }
    $pool = [runspacefactory]::CreateRunspacePool(1, $ThrottleLimit, $sessionState, $Host)
    $jobs = [System.Collections.Generic.List[object]]::new()

    try {
        $pool.Open()
        foreach ($item in $InputObject) {
            $ps = [powershell]::Create()
            $ps.RunspacePool = $pool
            if ($NoModuleImport) {
                [void]$ps.AddScript($ScriptBlock.ToString()).AddArgument($item)
            }
            else {
                # Run the job inside the DauDit module scope, so it can also call private helpers
                # (Test-DauDitIban, New-DauDitFinding, ...), not only the exported command.
                [void]$ps.AddScript('param($code) & (Get-Module DauDit) ([scriptblock]::Create($code)) @args').
                AddArgument($ScriptBlock.ToString()).AddArgument($item)
            }
            foreach ($argument in $ArgumentList) { [void]$ps.AddArgument($argument) }

            # The job writes its output into $output WHILE it runs (instead of handing everything over at the end).
            # So when a job is stopped after its time-out, what it already found is still there and is kept.
            # BeginInvoke(input, output) needs an input collection too; the jobs read no input, so it is empty and closed.
            $noInput = [System.Management.Automation.PSDataCollection[psobject]]::new()
            $noInput.Complete()
            $output = [System.Management.Automation.PSDataCollection[psobject]]::new()
            $jobs.Add([pscustomobject]@{
                    Item       = $item
                    PowerShell = $ps
                    Output     = $output
                    Handle     = $ps.BeginInvoke($noInput, $output)
                    Started    = $null
                })
        }

        $total = $jobs.Count
        $done = 0
        $pending = [System.Collections.Generic.List[object]]::new($jobs)
        while ($pending.Count -gt 0) {
            foreach ($job in @($pending)) {
                # The clock starts when the job actually runs, not while it waits for a free thread.
                if (-not $job.Started -and $job.PowerShell.InvocationStateInfo.State -eq 'Running') { $job.Started = Get-Date }
                $timedOut = $job.Started -and ((Get-Date) - $job.Started).TotalSeconds -gt $TimeoutSeconds

                if ($job.Handle.IsCompleted) {
                    try {
                        [void]$job.PowerShell.EndInvoke($job.Handle)   # throws if the job threw; output is in $job.Output
                        $job.Output
                        foreach ($err in $job.PowerShell.Streams.Error) {
                            Write-Verbose "[$($job.Item)] $err"
                        }
                    }
                    catch {
                        # EndInvoke wraps the job's own error; report the inner message (no ?? operator: PS 5.1).
                        $reason = $_.Exception.Message
                        if ($_.Exception.InnerException) { $reason = $_.Exception.InnerException.Message }
                        New-DauDitFinding -ComputerName (& $getName $job.Item) -Protocol $ErrorProtocol -Category Error -RuleId 'ERR-JOB-FAILED' `
                            -Severity Info -Message "Job failed: $reason"
                    }
                }
                elseif ($timedOut) {
                    $job.PowerShell.Stop()
                    $job.Output   # partial result: everything the job found before it was stopped
                    New-DauDitFinding -ComputerName (& $getName $job.Item) -Protocol $ErrorProtocol -Category Error -RuleId 'ERR-TIMEOUT' `
                        -Severity Info -Message "Stopped after $TimeoutSeconds seconds. The $($job.Output.Count) result(s) found before that are kept; the rest was not scanned."
                }
                else { continue }

                $job.PowerShell.Dispose()
                [void]$pending.Remove($job)
                $done++
                Write-Progress -Activity $Activity -Status "$done of $total" -PercentComplete ($done / $total * 100)
            }
            if ($pending.Count -gt 0) { Start-Sleep -Milliseconds 50 }
        }
    }
    finally {
        foreach ($job in $jobs) { if ($job.PowerShell) { $job.PowerShell.Dispose() } }
        $pool.Close()
        $pool.Dispose()
        Write-Progress -Activity $Activity -Completed
    }
}
