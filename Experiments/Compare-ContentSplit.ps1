# Measures the content scan of ONE big share: as one job (milestone 2) versus split into parts (one job per top-level folder).
# Makes a fake share with -Folders top-level folders of -FilesPerFolder small text files each (fake data, a few with an IBAN).
#   pwsh -File .\Experiments\Compare-ContentSplit.ps1 -Folders 8 -FilesPerFolder 1500
[CmdletBinding()]
param([int]$Folders = 8, [int]$FilesPerFolder = 1500, [int]$ThrottleLimit = 8)

$module = Import-Module (Join-Path $PSScriptRoot '..\DauDit.psd1') -Force -PassThru
$config = Get-Content (Join-Path $PSScriptRoot '..\Examples\daudit.config.json') -Raw | ConvertFrom-Json

$root = Join-Path ([System.IO.Path]::GetTempPath()) ("daudit-split-" + [guid]::NewGuid())
foreach ($f in 1..$Folders) {
    $dir = Join-Path $root "Dept$f\Archive"
    [void](New-Item -ItemType Directory -Path $dir -Force)
    foreach ($n in 1..$FilesPerFolder) {
        $text = if ($n % 500 -eq 0) { 'Pay to BE68 5390 0754 7034 please' } else { "Meeting notes $n, nothing secret here." }
        [System.IO.File]::WriteAllText((Join-Path $dir "note$n.txt"), $text)
    }
}
$share = [pscustomobject]@{ ComputerName = 'lab'; Name = 'Data'; UncPath = $root }

try {
    $results = & $module {
        param($Share, $Config, $Throttle)
        $job = { param($unit, $cfg)
            Search-DauDitContent -Path $unit.Path -Config $cfg -ComputerName $unit.ComputerName -Share $unit.Share -Depth $unit.Depth -NoRecurse:(-not $unit.Recurse) }

        $wholeUnit = [pscustomobject]@{ ComputerName = $Share.ComputerName; Share = $Share.Name; Path = $Share.UncPath; Recurse = $true; Depth = 8 }
        $splitUnits = @(Get-DauDitContentScanUnit -Share $Share -MaxDepth 8)

        $wholeFound = $null; $splitFound = $null
        $wholeTime = Measure-Command { $wholeFound = @(Invoke-DauDitParallel -InputObject @($wholeUnit) -ScriptBlock $job -ArgumentList $Config -ThrottleLimit $Throttle) }
        $splitTime = Measure-Command { $splitFound = @(Invoke-DauDitParallel -InputObject $splitUnits -ScriptBlock $job -ArgumentList $Config -ThrottleLimit $Throttle) }

        [pscustomobject]@{ Method = 'One job for the whole share'; Jobs = 1; Seconds = [math]::Round($wholeTime.TotalSeconds, 2)
            ContentFindings = @($wholeFound | Where-Object Category -eq 'Content').Count }
        [pscustomobject]@{ Method = 'Split per top-level folder'; Jobs = $splitUnits.Count; Seconds = [math]::Round($splitTime.TotalSeconds, 2)
            ContentFindings = @($splitFound | Where-Object Category -eq 'Content').Count }
    } $share $config $ThrottleLimit
    $results
}
finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
