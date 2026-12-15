# Tests for the HTML and CSV report (Report/ folder).
BeforeAll {
    Import-Module "$PSScriptRoot/../DauDit.psd1" -Force

    # A small, fixed set of findings: one of each kind the report puts in its own section.
    $script:sample = InModuleScope DauDit {
        New-DauDitFinding -ComputerName 'FS01' -Protocol SMB -Category Permission -RuleId 'PERM-EVERYONE-WRITE' -Severity High `
            -Share 'Finance' -Principal 'Everyone' -Rights 'Change' -Source Share -Message 'Everyone can write' -Recommendation 'Remove Everyone'
        New-DauDitFinding -ComputerName 'FS01' -Protocol SMB -Category Permission -RuleId 'PERM-ACCESS' -Severity Info `
            -Share 'Finance' -Principal 'CORP\Finance' -Rights 'Full' -Source Share -ExpandedUsers @('asmith', 'jdoe') -Message 'CORP\Finance: Full'
        New-DauDitFinding -ComputerName 'FS01' -Protocol Content -Category Content -RuleId 'CONTENT-IBAN' -Severity Medium `
            -Share 'Finance' -Path '\\FS01\Finance\<script>alert(1)</script>.txt' -Detector 'Iban' -MaskedValue 'BE68 **** 7034' -LineNumber 3 -Message 'IBAN found'
        New-DauDitFinding -ComputerName 'nas01' -Protocol NFS -Category Permission -RuleId 'NFS-WORLD-RW-NO-ROOT-SQUASH' -Severity Critical `
            -Share '/srv/data' -Message 'World rw + no_root_squash'
        New-DauDitFinding -ComputerName '10.0.0.30' -Protocol NFS -Category Error -RuleId 'ERR-TIMEOUT' -Severity Info -Message 'Timed out'
        New-DauDitFinding -ComputerName '10.0.0.10' -Protocol Discovery -Category Discovery -RuleId 'DISC-HOST' -Severity Info -Message 'Open: SMB'
        $accepted = New-DauDitFinding -ComputerName 'FS01' -Protocol SMB -Category Permission -RuleId 'PERM-EVERYONE-READ' -Severity Medium `
            -Share 'Public' -Principal 'Everyone' -Message 'Everyone can read'
        $accepted.Exception = 'Intended public share'
        $accepted
    }
}

Describe 'Get-DauDitSeverityRank' {
    It 'sorts Critical first and Info last' {
        $sorted = InModuleScope DauDit { 'Info', 'Low', 'Critical', 'Medium', 'High' | Sort-Object { Get-DauDitSeverityRank $_ } }
        $sorted | Should -Be @('Critical', 'High', 'Medium', 'Low', 'Info')
    }
    It 'puts an unknown value last instead of failing' {
        InModuleScope DauDit { Get-DauDitSeverityRank 'Whatever' } | Should -Be 5
    }
}

Describe 'ConvertTo-DauDitReportRow' {
    It 'joins ExpandedUsers into one cell' {
        $row = InModuleScope DauDit -Parameters @{ F = $sample[1] } { ConvertTo-DauDitReportRow -Finding $F }
        $row.ExpandedUsers | Should -Be 'asmith; jdoe'
    }
    It 'writes the timestamp as ISO 8601' {
        $row = InModuleScope DauDit -Parameters @{ F = $sample[0] } { ConvertTo-DauDitReportRow -Finding $F }
        $row.Timestamp | Should -Match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$'
    }
    It 'always has the same columns, also for an object with missing fields' {
        $row = InModuleScope DauDit { ConvertTo-DauDitReportRow -Finding ([pscustomobject]@{ RuleId = 'X' }) }
        $row.PSObject.Properties.Name | Should -Contain 'MaskedValue'
        $row.PSObject.Properties.Name | Should -HaveCount 18
    }
    It 'defuses a cell that Excel would read as a formula (<Value>), only with -ForCsv' -ForEach @(
        @{ Value = '=HYPERLINK("http://x")' }, @{ Value = '+1+1' }, @{ Value = '-2+3' }, @{ Value = '@SUM(A1)' }
    ) {
        $finding = [pscustomobject]@{ Path = $Value }
        $csvRow = InModuleScope DauDit -Parameters @{ F = $finding } { ConvertTo-DauDitReportRow -Finding $F -ForCsv }
        $htmlRow = InModuleScope DauDit -Parameters @{ F = $finding } { ConvertTo-DauDitReportRow -Finding $F }
        $csvRow.Path | Should -Be "'$Value"
        $htmlRow.Path | Should -Be $Value
    }
}

Describe 'Export-DauDitCsvReport' {
    It 'writes one row per finding, most severe first' {
        $path = Join-Path $TestDrive 'r.csv'
        InModuleScope DauDit -Parameters @{ F = $sample; P = $path } { Export-DauDitCsvReport -Finding $F -Path $P }
        $rows = @(Import-Csv $path -Delimiter (Get-Culture).TextInfo.ListSeparator)
        $rows | Should -HaveCount $sample.Count
        $rows[0].Severity | Should -Be 'Critical'
        $rows[-1].Severity | Should -Be 'Info'
        ($rows | Where-Object RuleId -eq 'PERM-EVERYONE-READ').Exception | Should -Be 'Intended public share'
    }
    It 'starts with a UTF-8 BOM so Excel shows accents correctly' {
        $path = Join-Path $TestDrive 'bom.csv'
        InModuleScope DauDit -Parameters @{ F = $sample; P = $path } { Export-DauDitCsvReport -Finding $F -Path $P }
        $bytes = [System.IO.File]::ReadAllBytes($path)
        $bytes[0..2] | Should -Be @(0xEF, 0xBB, 0xBF)
    }
    It 'writes only the header when there are no findings' {
        $path = Join-Path $TestDrive 'empty.csv'
        InModuleScope DauDit -Parameters @{ P = $path } { Export-DauDitCsvReport -Finding @() -Path $P }
        $lines = @(Get-Content $path)
        $lines | Should -HaveCount 1
        $lines[0] | Should -Match '"Severity"'
    }
    It 'never contains a #TYPE line' {
        $path = Join-Path $TestDrive 'type.csv'
        InModuleScope DauDit -Parameters @{ F = $sample; P = $path } { Export-DauDitCsvReport -Finding $F -Path $P }
        Get-Content $path -Raw | Should -Not -Match '#TYPE'
    }
}

Describe 'Export-DauDitHtmlReport' {
    BeforeAll {
        $script:htmlPath = Join-Path $TestDrive 'r.html'
        InModuleScope DauDit -Parameters @{ F = $sample; P = $htmlPath } {
            Export-DauDitHtmlReport -Finding $F -Path $P -Summary @{ Hosts = 2; Shares = 3; ConfigPath = 'test.json' }
        }
        $script:html = Get-Content $htmlPath -Raw
    }

    It 'has every section with the right count' {
        $html | Should -Match 'Risks \(3\)'                  # Critical, High, Medium (not the accepted one, not Info)
        $html | Should -Match 'Who can access what \(1\)'
        $html | Should -Match 'Errors \(1\)'
        $html | Should -Match 'Accepted exceptions \(1\)'
        $html | Should -Match 'Hosts found \(1\)'
    }
    It 'counts risks per severity in the summary' {
        $html | Should -Match '<tr class="sev-critical"><td>Critical</td><td>1</td></tr>'
        $html | Should -Match '<tr class="sev-low"><td>Low</td><td>0</td></tr>'
    }
    It 'colours risk rows by severity' {
        $html | Should -Match '<tr class="sev-high"><td>High</td><td>PERM-EVERYONE-WRITE</td>'
    }
    It 'HTML-encodes values, so a file name cannot inject script' {
        $html | Should -Not -Match '<script>alert'
        $html | Should -Match '&lt;script&gt;alert'
    }
    It 'shows the masked value, never more' {
        $html | Should -Match 'BE68 \*\*\*\* 7034'
    }
    It 'shows the real AD users of a group' {
        $html | Should -Match 'asmith; jdoe'
    }
    It 'shows the reason of an accepted exception' {
        $html | Should -Match 'Intended public share'
    }
    It 'is a complete page with a title and UTF-8 charset' {
        $html | Should -Match '<title>DauDit report</title>'
        $html | Should -Match '<meta charset="utf-8">'
        $html | Should -Not -Match 'HTML TABLE'
        $html | Should -Not -Match '<table>\s*</table>'
    }
    It 'counts errors per type above the full error list' {
        $html | Should -Match 'Count per type'
        $html | Should -Match '<td>ERR-TIMEOUT</td><td>NFS</td><td>1</td>'
    }
    It 'lists only port-scan results under Hosts found (not skipped-file counts)' {
        $skippedPath = Join-Path $TestDrive 'skipped.html'
        $withSkipped = @($sample) + @(InModuleScope DauDit {
                New-DauDitFinding -ComputerName FS01 -Protocol Content -Category Discovery -RuleId 'CONTENT-SKIPPED' -Severity Info -Message '3 file(s) skipped'
            })
        InModuleScope DauDit -Parameters @{ F = $withSkipped; P = $skippedPath } { Export-DauDitHtmlReport -Finding $F -Path $P }
        Get-Content $skippedPath -Raw | Should -Match 'Hosts found \(1\)'
    }
    It 'still writes a page when there are no findings' {
        $path = Join-Path $TestDrive 'empty.html'
        InModuleScope DauDit -Parameters @{ P = $path } { Export-DauDitHtmlReport -Finding @() -Path $P }
        Get-Content $path -Raw | Should -Match 'Risks \(0\)'
    }
}

Describe 'Export-DauDitReport' {
    It 'writes the formats from the config with a timestamped name and returns the files' {
        $config = [pscustomobject]@{ report = [pscustomobject]@{ outputPath = (Join-Path $TestDrive 'out'); formats = @('Html', 'Csv') } }
        $files = @(InModuleScope DauDit -Parameters @{ F = $sample; C = $config } {
                Export-DauDitReport -Finding $F -Config $C -Timestamp ([datetime]'2026-12-13 10:15:00')
            })
        $files.Name | Should -Be @('daudit-report-20261213-101500.html', 'daudit-report-20261213-101500.csv')
        $files | ForEach-Object { $_.FullName | Should -Exist }
    }
    It 'writes nothing when report.formats is empty' {
        $config = [pscustomobject]@{ report = [pscustomobject]@{ outputPath = (Join-Path $TestDrive 'none'); formats = @() } }
        InModuleScope DauDit -Parameters @{ F = $sample; C = $config } { Export-DauDitReport -Finding $F -Config $C } | Should -BeNullOrEmpty
        Join-Path $TestDrive 'none' | Should -Not -Exist
    }
    It 'resolves a relative folder from the current PowerShell location' {
        Push-Location $TestDrive
        try {
            $config = [pscustomobject]@{ report = [pscustomobject]@{ outputPath = './relative'; formats = @('Csv') } }
            $file = InModuleScope DauDit -Parameters @{ F = $sample; C = $config } { Export-DauDitReport -Finding $F -Config $C }
            $file.DirectoryName | Should -Be (Join-Path $TestDrive 'relative')
        }
        finally { Pop-Location }
    }
}

Describe 'Protect-DauDitReportFile' {
    It 'makes the file readable for the owner only (mode 600) on Linux/macOS' -Skip:([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT) {
        $path = Join-Path $TestDrive 'secret.txt'
        Set-Content -Path $path -Value 'x'
        InModuleScope DauDit -Parameters @{ P = $path } { Protect-DauDitReportFile -Path $P }
        [System.IO.File]::GetUnixFileMode($path) | Should -Be ([System.IO.UnixFileMode]'UserRead, UserWrite')
    }
    It 'turns off inheritance and keeps only the owner, SYSTEM and Administrators on Windows' -Skip:([System.Environment]::OSVersion.Platform -ne [System.PlatformID]::Win32NT) {
        $path = Join-Path $TestDrive 'secret.txt'
        Set-Content -Path $path -Value 'x'
        InModuleScope DauDit -Parameters @{ P = $path } { Protect-DauDitReportFile -Path $P }
        $acl = Get-Acl -LiteralPath $path
        $acl.AreAccessRulesProtected | Should -BeTrue
        $sids = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value })
        $sids | Should -Contain 'S-1-5-18'
        $sids | Should -Contain 'S-1-5-32-544'
        $sids | Should -HaveCount 3
    }
    It 'warns instead of failing when the rights cannot be set' {
        $missing = Join-Path $TestDrive 'does-not-exist.txt'
        { InModuleScope DauDit -Parameters @{ P = $missing } { Protect-DauDitReportFile -Path $P -WarningAction SilentlyContinue } } | Should -Not -Throw
    }
}
