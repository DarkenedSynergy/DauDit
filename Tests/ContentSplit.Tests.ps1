# Tests for splitting a share into parts (Get-DauDitContentScanUnit) and for -Depth / -NoRecurse in Search-DauDitContent.
# The most important test: scanning all parts gives exactly the same findings as scanning the whole share at once.
BeforeAll {
    Import-Module "$PSScriptRoot/../DauDit.psd1" -Force
    $script:config = Get-Content "$PSScriptRoot/../Examples/daudit.config.json" -Raw | ConvertFrom-Json

    # A fake share: one file in the root, two top-level folders, one of them with a deeper folder.
    $script:shareRoot = Join-Path $TestDrive 'Data'
    $layout = @{
        'root.txt'                     = 'IBAN BE68 5390 0754 7034'
        'Finance/f1.txt'               = 'mail jan.peeters@gmail.com'
        'Finance/2026/q1/deep.txt'     = 'password = Lente#2025'
        'HR/staff.csv'                 = 'RRN 85.07.30-033.28'
    }
    foreach ($relative in $layout.Keys) {
        $file = Join-Path $shareRoot $relative
        New-Item -ItemType Directory -Path (Split-Path $file) -Force | Out-Null
        Set-Content -Path $file -Value $layout[$relative]
    }
    $script:share = [pscustomobject]@{ ComputerName = 'FS01'; Name = 'Data'; UncPath = $shareRoot }

    # Helper: content findings as "file:line:detector", sorted, so two scans can be compared.
    function Get-FindingKey { param($Finding) @($Finding | Where-Object Category -eq 'Content' |
            ForEach-Object { '{0}:{1}:{2}' -f (Split-Path $_.Path -Leaf), $_.LineNumber, $_.Detector } | Sort-Object) }
}

Describe 'Get-DauDitContentScanUnit' {
    It 'returns the root files plus one part per top-level folder' {
        $units = @(InModuleScope DauDit -Parameters @{ S = $share } { Get-DauDitContentScanUnit -Share $S -MaxDepth 8 })
        $units | Should -HaveCount 3
        ($units | Where-Object { -not $_.Recurse }).Path | Should -Be $shareRoot
        @($units | Where-Object Recurse | ForEach-Object { Split-Path $_.Path -Leaf } | Sort-Object) | Should -Be @('Finance', 'HR')
        ($units | Where-Object Recurse).Depth | Should -Be @(7, 7)
    }
    It 'keeps the share as one part when MaxDepth is 0' {
        $units = @(InModuleScope DauDit -Parameters @{ S = $share } { Get-DauDitContentScanUnit -Share $S -MaxDepth 0 })
        $units | Should -HaveCount 1
        $units[0].Recurse | Should -BeFalse
    }
    It 'keeps the share as one part when the root cannot be listed' {
        $offline = [pscustomobject]@{ ComputerName = 'FS02'; Name = 'Gone'; UncPath = (Join-Path $TestDrive 'offline') }
        $units = @(InModuleScope DauDit -Parameters @{ S = $offline } { Get-DauDitContentScanUnit -Share $S -MaxDepth 8 })
        $units | Should -HaveCount 1
        $units[0].Recurse | Should -BeTrue
        $units[0].Depth | Should -Be 8
    }
}

Describe 'Search-DauDitContent depth options' {
    It 'with -NoRecurse only reads the files directly in the folder' {
        $result = InModuleScope DauDit -Parameters @{ P = $shareRoot; C = $config } { Search-DauDitContent -Path $P -Config $C -ComputerName FS01 -NoRecurse }
        Get-FindingKey $result | Should -Be @('root.txt:1:Iban')
    }
    It 'with -Depth stops at that depth' {
        $finance = Join-Path $shareRoot 'Finance'
        $result = InModuleScope DauDit -Parameters @{ P = $finance; C = $config } { Search-DauDitContent -Path $P -Config $C -ComputerName FS01 -Depth 0 }
        Get-FindingKey $result | Should -Be @('f1.txt:1:PersonalEmail')   # deep.txt is 2 folders lower
    }
}

Describe 'Split scan gives the same result as a whole-share scan' {
    It 'finds exactly the same content findings at depth <Depth>' -ForEach @(@{ Depth = 8 }, @{ Depth = 3 }, @{ Depth = 2 }, @{ Depth = 0 }) {
        $whole = InModuleScope DauDit -Parameters @{ P = $shareRoot; C = $config; D = $Depth } {
            Search-DauDitContent -Path $P -Config $C -ComputerName FS01 -Share Data -Depth $D
        }
        $split = InModuleScope DauDit -Parameters @{ S = $share; C = $config; D = $Depth } {
            foreach ($unit in Get-DauDitContentScanUnit -Share $S -MaxDepth $D) {
                Search-DauDitContent -Path $unit.Path -Config $C -ComputerName $unit.ComputerName -Share $unit.Share `
                    -Depth $unit.Depth -NoRecurse:(-not $unit.Recurse)
            }
        }
        Get-FindingKey $split | Should -Be (Get-FindingKey $whole)
        # deep.txt is in Finance/2026/q1: 3 folder levels below the root, so it needs depth 3 or more.
        $expected = @{ 8 = 4; 3 = 4; 2 = 3; 0 = 1 }[$Depth]
        @(Get-FindingKey $whole) | Should -HaveCount $expected
    }
}
