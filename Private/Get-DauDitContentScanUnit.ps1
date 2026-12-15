function Get-DauDitContentScanUnit {
    <#
    .SYNOPSIS
        Splits one share into parts for the content scan: the files in the share root, plus one part per top-level folder.
    .DESCRIPTION
        The content scan runs one job per part (Invoke-DauDitScan, round 4). Without this split, one job = one share,
        so a big server share (hundreds of thousands of files) would be scanned by a single thread while the others
        have nothing to do. With the split, \\FS01\Data\Finance, \\FS01\Data\HR, ... are scanned at the same time.

        Parts it returns (DauDit.ScanUnit):
          - Path = the share root, Recurse = $false: only the files directly in the root.
          - Path = each top-level folder, Recurse = $true, Depth = MaxDepth - 1.
            One level lower, so together they reach exactly as deep as scanning the whole share with -Depth MaxDepth.
        Falls back to ONE part for the whole share when MaxDepth is 0 (no subfolders wanted) or when the root can't
        be listed (offline, access denied). Search-DauDitContent then reports the real problem as an error finding.
    .EXAMPLE
        Get-DauDitContentScanUnit -Share $share -MaxDepth 8
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Share,
        [Parameter(Mandatory)][ValidateRange(0, 1000)][int]$MaxDepth
    )

    $newUnit = {
        param([string]$Path, [bool]$Recurse, [int]$Depth)
        [pscustomobject]@{
            PSTypeName   = 'DauDit.ScanUnit'
            ComputerName = $Share.ComputerName
            Share        = $Share.Name
            Path         = $Path
            Recurse      = $Recurse
            Depth        = $Depth
        }
    }

    if ($MaxDepth -eq 0) { return (& $newUnit $Share.UncPath $false 0) }

    try {
        $folders = @(Get-ChildItem -LiteralPath $Share.UncPath -Directory -ErrorAction Stop)
    }
    catch {
        return (& $newUnit $Share.UncPath $true $MaxDepth)   # can't split: one part, the content scan reports the error
    }

    & $newUnit $Share.UncPath $false 0
    foreach ($folder in $folders) { & $newUnit $folder.FullName $true ($MaxDepth - 1) }
}
