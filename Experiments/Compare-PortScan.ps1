# Proposal, "Wat ik ga testen": my port scan versus Nmap, on results and on speed.
# Needs nmap on the PATH. Compares the hosts/ports found and the time taken for one range.
#   pwsh -File .\Experiments\Compare-PortScan.ps1 -Range 10.0.0.0/24
[CmdletBinding()]
param(
    [string]$Range = '127.0.0.1-127.0.0.254',
    [int]$TimeoutMs = 500,
    [int]$ThrottleLimit = 64
)

$module = Import-Module (Join-Path $PSScriptRoot '..\DauDit.psd1') -Force -PassThru
$ports = [ordered]@{ SSH = 22; SMB = 445; NFS = 2049 }

# --- DauDit (private functions, run inside the module) ---
$dauditTime = Measure-Command {
    $daudit = & $module {
        param($R, $P, $T, $L)
        $addresses = @(Expand-DauDitIpRange -Range @($R))
        Find-DauDitHost -IpAddress $addresses -Port $P -TimeoutMs $T -ThrottleLimit $L
    } $Range ([hashtable]$ports) $TimeoutMs $ThrottleLimit
}
$dauditSet = @($daudit | Where-Object { $_.PSObject.Properties['OpenPorts'] } | ForEach-Object {
        $ip = $_.IPAddress; $_.OpenPorts | ForEach-Object { "$ip/$_" } } | Sort-Object)

# --- Nmap: -n no DNS, -Pn no ping first (DauDit doesn't ping either), -oG - = "grepable" output on stdout ---
# Nmap wants a range like 127.0.0.1-254, so the last octet is cut from the end address.
$nmapRange = $Range -replace '^(\d+\.\d+\.\d+\.)(\d+)-\d+\.\d+\.\d+\.(\d+)$', '$1$2-$3'
$nmapTime = Measure-Command {
    $grepable = & nmap -n -Pn --open -p ($ports.Values -join ',') -T4 --max-rtt-timeout "$($TimeoutMs)ms" -oG - $nmapRange
}
$names = @{ '22' = 'SSH'; '445' = 'SMB'; '2049' = 'NFS' }
$nmapSet = @(foreach ($line in $grepable) {
        if ($line -match '^Host: (\S+).*Ports: (.*)$') {
            $ip = $Matches[1]
            foreach ($entry in $Matches[2] -split ',\s*') {
                if ($entry -match '^(\d+)/open/') { "$ip/$($names[$Matches[1]])" }
            }
        }
    }) | Sort-Object

$diff = @(Compare-Object -ReferenceObject $nmapSet -DifferenceObject $dauditSet)
[pscustomobject]@{
    Range              = $Range
    Addresses          = @(& $module { param($R) Expand-DauDitIpRange -Range @($R) } $Range).Count
    DauDitSeconds      = [math]::Round($dauditTime.TotalSeconds, 2)
    NmapSeconds        = [math]::Round($nmapTime.TotalSeconds, 2)
    DauDitOpenPorts    = $dauditSet.Count
    NmapOpenPorts      = $nmapSet.Count
    OnlyInNmap         = @($diff | Where-Object SideIndicator -eq '<=' | ForEach-Object InputObject) -join ' '
    OnlyInDauDit       = @($diff | Where-Object SideIndicator -eq '=>' | ForEach-Object InputObject) -join ' '
}
