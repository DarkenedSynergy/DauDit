function ConvertTo-DauDitIpNumber {
    <#
    .SYNOPSIS
        Turns an IPv4 address into one unsigned 32-bit number, so a range can be counted with +1.
    .DESCRIPTION
        An address is 4 bytes in network order (big-endian). BitConverter reads bytes little-endian on x86,
        so the bytes are reversed first. 10.0.0.1 -> 167772161.
    .EXAMPLE
        ConvertTo-DauDitIpNumber -IpAddress 10.0.0.1
    #>
    [CmdletBinding()]
    [OutputType([uint32])]
    param([Parameter(Mandatory)][System.Net.IPAddress]$IpAddress)
    $bytes = $IpAddress.GetAddressBytes()
    [Array]::Reverse($bytes)
    [BitConverter]::ToUInt32($bytes, 0)
}

function ConvertFrom-DauDitIpNumber {
    <#
    .SYNOPSIS
        Turns a 32-bit number back into an IPv4 address (the reverse of ConvertTo-DauDitIpNumber).
    .DESCRIPTION
        Same byte reversal as ConvertTo-DauDitIpNumber, then [System.Net.IPAddress] makes the dotted text. 167772161 -> 10.0.0.1.
    .EXAMPLE
        ConvertFrom-DauDitIpNumber -Number 167772161
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][uint32]$Number)
    $bytes = [BitConverter]::GetBytes($Number)
    [Array]::Reverse($bytes)
    ([System.Net.IPAddress]::new($bytes)).ToString()
}

function Test-DauDitIpRange {
    <#
    .SYNOPSIS
        Returns $true when the text is a single IPv4 address, a CIDR block or a start-end range.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Range)

    $ipPattern = '^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$'
    if ($Range -match '^(?<ip>[^/]+)/(?<bits>\d{1,2})$') {
        # Copy the groups first: the next -match overwrites $Matches.
        $ip = $Matches.ip; $bits = [int]$Matches.bits
        return ($ip -match $ipPattern) -and ($bits -ge 8) -and ($bits -le 32)
    }
    if ($Range -match '^(?<start>[^-]+)-(?<end>[^-]+)$') {
        $startIp = $Matches.start.Trim(); $endIp = $Matches.end.Trim()
        if (-not (($startIp -match $ipPattern) -and ($endIp -match $ipPattern))) { return $false }
        return (ConvertTo-DauDitIpNumber $startIp) -le (ConvertTo-DauDitIpNumber $endIp)
    }
    return $Range -match $ipPattern
}

function Expand-DauDitIpRange {
    <#
    .SYNOPSIS
        Expands IP ranges (single IP, CIDR or start-end) into a list of host addresses.
    .DESCRIPTION
        For CIDR blocks of /30 and larger the network and broadcast addresses are skipped.
        Addresses in -Exclude are left out. Duplicates are removed.
    .EXAMPLE
        Expand-DauDitIpRange -Range '10.0.0.0/30'   # 10.0.0.1, 10.0.0.2
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string[]]$Range,
        [string[]]$Exclude = @(),
        [ValidateRange(1, 1048576)][int]$MaxHosts = 65536
    )

    $seen = [System.Collections.Generic.HashSet[string]]::new()
    $excluded = [System.Collections.Generic.HashSet[string]]::new([string[]]@($Exclude))

    foreach ($item in $Range) {
        if (-not (Test-DauDitIpRange -Range $item)) { throw "'$item' is not a valid IP, CIDR or range." }

        if ($item -match '^(?<ip>[^/]+)/(?<bits>\d{1,2})$') {
            $bits = [int]$Matches.bits
            $size = [uint64][Math]::Pow(2, 32 - $bits)
            $mask = [uint64]4294967296 - $size
            $network = [uint64](ConvertTo-DauDitIpNumber $Matches.ip) -band $mask
            $first = $network; $last = $network + $size - 1
            if ($bits -le 30) { $first++; $last-- }
        }
        elseif ($item -match '^(?<start>[^-]+)-(?<end>[^-]+)$') {
            $first = [uint64](ConvertTo-DauDitIpNumber $Matches.start.Trim())
            $last = [uint64](ConvertTo-DauDitIpNumber $Matches.end.Trim())
        }
        else {
            $first = [uint64](ConvertTo-DauDitIpNumber $item); $last = $first
        }

        if (($last - $first + 1) -gt $MaxHosts) {
            throw "Range '$item' has $($last - $first + 1) addresses, more than the limit of $MaxHosts."
        }

        for ($n = $first; $n -le $last; $n++) {
            $ip = ConvertFrom-DauDitIpNumber ([uint32]$n)
            if (-not $excluded.Contains($ip) -and $seen.Add($ip)) { $ip }
        }
    }
}
