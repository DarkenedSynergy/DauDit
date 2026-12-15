function Resolve-DauDitHostName {
    <#
    .SYNOPSIS
        Reverse DNS: turns an IP into a host name, or returns the IP when there is no DNS record.
    .DESCRIPTION
        Kerberos (Windows) needs a name; with only an IP Windows falls back to NTLM. SSH also connects to this name,
        so known_hosts must contain it.
    .EXAMPLE
        Resolve-DauDitHostName -IPAddress 10.0.0.12   # fs01.corp.local
    #>
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$IPAddress)
    try { [System.Net.Dns]::GetHostEntry($IPAddress).HostName }
    catch { $IPAddress }
}

function Invoke-DauDitHostScan {
    <#
    .SYNOPSIS
        Runs every scanner that applies to one host. Invoke-DauDitScan runs this once per host, in parallel.
    .DESCRIPTION
        This function is the body of one RunspacePool job, so it handles one host from start to end:
          1. Resolve the IP to a name.
          2. For each scanner in $script:DauDitScanners (sorted by Order):
             skip it when it is disabled in the config, ask it if it Applies to this host, then Scan.
          3. Each scanner has its own try/catch: if the Samba scanner fails, the NFS scanner on the same host still runs.
        $done tells later scanners which ones already ran: Windows skips a host that the Samba scanner handled.
        Output: DauDit.Finding and DauDit.Share objects. Nothing is shared with other threads.
    .EXAMPLE
        Invoke-DauDitHostScan -HostInfo $hostFromFindDauDitHost -Config $config
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$HostInfo,
        [Parameter(Mandatory)]$Config,
        [System.Management.Automation.PSCredential]$Credential = [System.Management.Automation.PSCredential]::Empty
    )

    # A copy with a ComputerName added, so the original object from the port scan is not changed from this thread.
    $target = [pscustomobject]@{
        IPAddress    = $HostInfo.IPAddress
        ComputerName = Resolve-DauDitHostName -IPAddress $HostInfo.IPAddress
        OpenPorts    = @($HostInfo.OpenPorts)
    }

    $done = [System.Collections.Generic.List[string]]::new()
    foreach ($scanner in @($script:DauDitScanners | Sort-Object -Property Order)) {
        $settings = Get-DauDitSetting -Object $Config.scanners -Name $scanner.ConfigKey
        if (-not (Get-DauDitSetting -Object $settings -Name 'enabled' -Default $false)) { continue }

        try {
            if (-not (& $scanner.Applies $target $Config $done)) { continue }
            & $scanner.Scan $target $Config $Credential
            $done.Add($scanner.Name)
        }
        catch {
            New-DauDitErrorFinding -ComputerName $target.ComputerName -Protocol $scanner.Protocol -ErrorRecord $_
        }
    }
}
