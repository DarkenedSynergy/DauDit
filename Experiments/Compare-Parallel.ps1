# Proposal, "Wat ik ga testen": RunspacePool versus ForEach-Object -Parallel (and Start-Job, and no parallelism).
# Run on PowerShell 7 (ForEach-Object -Parallel doesn't exist in 5.1). Output: one line per method and workload.
#   pwsh -File .\Experiments\Compare-Parallel.ps1
[CmdletBinding()]
param([int]$Items = 32, [int]$SleepMs = 500, [int]$ThrottleLimit = 8)

$module = Import-Module (Join-Path $PSScriptRoot '..\DauDit.psd1') -Force -PassThru
# Invoke-DauDitParallel is private. "& $module { ... }" runs the block inside the module (same trick as the module uses).

# Workload 1 "slow job": every item waits $SleepMs (like waiting for a port time-out or an SSH answer).
# Workload 2 "tiny job": every item does almost nothing, so only the start-up cost of each method is measured.
$workloads = @(
    @{ Name = "slow ($Items x $SleepMs ms)"; Block = { param($n, $ms) Start-Sleep -Milliseconds $ms; $n } }
    @{ Name = "tiny ($Items x no work)"; Block = { param($n, $ms) $n } }
)

foreach ($w in $workloads) {
    $block = $w.Block
    $results = [ordered]@{}

    $results['Sequential (foreach)'] = Measure-Command { foreach ($i in 1..$Items) { $null = & $block $i $SleepMs } }

    $results['RunspacePool (Invoke-DauDitParallel)'] = Measure-Command {
        $null = & $module { param($B, $N, $Ms, $T) Invoke-DauDitParallel -InputObject (1..$N) -ScriptBlock $B -ArgumentList $Ms -ThrottleLimit $T -NoModuleImport } $block $Items $SleepMs $ThrottleLimit
    }
    $results['RunspacePool + module import per runspace'] = Measure-Command {
        $null = & $module { param($B, $N, $Ms, $T) Invoke-DauDitParallel -InputObject (1..$N) -ScriptBlock $B -ArgumentList $Ms -ThrottleLimit $T } $block $Items $SleepMs $ThrottleLimit
    }
    # -Parallel can't take a scriptblock variable as the job (it would lose its runspace), so the work is written out;
    # $using: copies a value from this runspace into the parallel one.
    $wait = if ($w.Name -like 'slow*') { $SleepMs } else { 0 }
    $results['ForEach-Object -Parallel (PS 7 only)'] = Measure-Command {
        $null = 1..$Items | ForEach-Object -ThrottleLimit $ThrottleLimit -Parallel { Start-Sleep -Milliseconds $using:wait; $_ }
    }
    $results['Start-Job (one process per job)'] = Measure-Command {
        # Start-Job has no throttle: all jobs start at once, each in a new pwsh process.
        $jobs = foreach ($i in 1..$Items) { Start-Job -ScriptBlock $block -ArgumentList $i, $SleepMs }
        $null = $jobs | Wait-Job | Receive-Job
        $jobs | Remove-Job
    }

    foreach ($k in $results.Keys) {
        [pscustomobject]@{ Workload = $w.Name; Method = $k; Seconds = [math]::Round($results[$k].TotalSeconds, 2) }
    }
}
