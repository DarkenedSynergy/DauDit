function Find-DauDitHost {
    <#
    .SYNOPSIS
        Parallel TCP port scan: finds hosts with SMB (445), NFS (2049) or SSH (22) open.
    .DESCRIPTION
        Runs one job per IP address on a RunspacePool (Invoke-DauDitParallel).
        Each port gets a short connect time-out, so dead addresses cost little.
        Returns one object per host that has at least one open port.
    .EXAMPLE
        Find-DauDitHost -IpAddress (Expand-DauDitIpRange '10.0.0.0/24') -ThrottleLimit 64
    #>
    # the empty catch in the probe is on purpose (a refused or unreachable port = closed, not an error).
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingEmptyCatchBlock', '', Justification = 'Connection refused means the port is closed.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$IpAddress,
        [hashtable]$Port = @{ SMB = 445; NFS = 2049; SSH = 22 },
        [ValidateRange(50, 10000)][int]$TimeoutMs = 500,
        [ValidateRange(1, 512)][int]$ThrottleLimit = 64
    )

    $probe = {
        param($ip, $ports, $timeoutMs)
        $open = foreach ($name in $ports.Keys) {
            $client = [System.Net.Sockets.TcpClient]::new()
            try {
                $task = $client.ConnectAsync($ip, [int]$ports[$name])
                if ($task.Wait($timeoutMs) -and $client.Connected) { $name }
            }
            catch { } # refused / unreachable = closed
            finally { $client.Dispose() }
        }
        if ($open) {
            [pscustomobject]@{
                PSTypeName = 'DauDit.Host'
                IPAddress  = $ip
                OpenPorts  = @($open | Sort-Object)
            }
        }
    }

    Invoke-DauDitParallel -InputObject $IpAddress -ScriptBlock $probe -ArgumentList $Port, $TimeoutMs `
        -ThrottleLimit $ThrottleLimit -TimeoutSeconds ([Math]::Ceiling($TimeoutMs * $Port.Count / 1000) + 10) `
        -Activity 'DauDit: scanning IP range' -NoModuleImport
}
