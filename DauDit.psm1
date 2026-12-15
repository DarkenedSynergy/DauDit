#Requires -Version 5.1
Set-StrictMode -Version Latest

# Load private helpers and the report first, then the public commands.
foreach ($folder in 'Private', 'Report', 'Public') {
    $folderPath = Join-Path -Path $PSScriptRoot -ChildPath $folder
    if (-not (Test-Path -LiteralPath $folderPath)) { continue }
    foreach ($file in Get-ChildItem -LiteralPath $folderPath -Filter '*.ps1' -File) {
        . $file.FullName
    }
}

# Plug-ins: every file in Detectors\ and Scanners\ defines its own functions and returns one object
# that describes it. Adding a detector or scanner = adding one file.
$script:DauDitDetectors = @(
    foreach ($file in Get-ChildItem -LiteralPath (Join-Path -Path $PSScriptRoot -ChildPath 'Detectors') -Filter '*.ps1' -File) {
        . $file.FullName
    }
)
$script:DauDitScanners = @(
    foreach ($file in Get-ChildItem -LiteralPath (Join-Path -Path $PSScriptRoot -ChildPath 'Scanners') -Filter '*.ps1' -File) {
        . $file.FullName
    }
)

# Log file and minimum log level, set per scan by Invoke-DauDitScan. Initialised here because strict mode
# fails on reading a variable that was never set.
$script:DauDitLogPath = $null
$script:DauDitLogLevel = 'Info'

# $true only in Pester tests: Invoke-DauDitParallel then runs jobs one by one so mocks work (see that function).
$script:DauDitSequential = $false

Export-ModuleMember -Function 'Invoke-DauDitScan'
