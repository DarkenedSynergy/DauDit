# End-to-end tests of Invoke-DauDitScan: all four rounds, with every network call mocked.
# Pester mocks only exist in this runspace, so these tests set $script:DauDitSequential = $true:
# Invoke-DauDitParallel then runs the jobs one by one here (same code path, same error handling).
# The last Describe runs real runspaces without mocks, to prove the scanners load and fail safely in threads.

BeforeAll {
    Import-Module "$PSScriptRoot/../DauDit.psd1" -Force
    $script:samples = "$PSScriptRoot/Samples"

    $cfg = Get-Content "$PSScriptRoot/../Examples/daudit.config.json" -Raw | ConvertFrom-Json
    $cfg.logging.path = Join-Path $TestDrive 'logs'
    $cfg.report.outputPath = Join-Path $TestDrive 'reports'
    # One exception that matches (guest write on nas01) and the example's one that matches nothing.
    $cfg.exceptions += [pscustomobject]@{ ruleId = 'SAMBA-GUEST-WRITE'; computerName = 'nas01'; reason = 'Lab: accepted for test' }
    $script:configPath = Join-Path $TestDrive 'scan.config.json'
    $cfg | ConvertTo-Json -Depth 10 | Set-Content -Path $configPath
}

Describe 'Invoke-DauDitScan (all rounds, mocked network)' {
    BeforeAll {
        InModuleScope DauDit { $script:DauDitSequential = $true }

        # Round 1: three hosts. fs01 = Windows, nas01 = Linux with Samba + NFS, broken = SSH fails.
        Mock Find-DauDitHost -ModuleName DauDit {
            [pscustomobject]@{ PSTypeName = 'DauDit.Host'; IPAddress = '10.0.0.10'; OpenPorts = @('SMB') }
            [pscustomobject]@{ PSTypeName = 'DauDit.Host'; IPAddress = '10.0.0.20'; OpenPorts = @('NFS', 'SMB', 'SSH') }
            [pscustomobject]@{ PSTypeName = 'DauDit.Host'; IPAddress = '10.0.0.30'; OpenPorts = @('NFS', 'SSH') }
        }
        Mock Resolve-DauDitHostName -ModuleName DauDit {
            switch ($IPAddress) { '10.0.0.10' { 'fs01' } '10.0.0.20' { 'nas01' } default { $IPAddress } }
        }

        # Round 2, Linux: SSH answers per host and command.
        $testparm = Get-Content "$samples/testparm-s.txt"
        $exportfs = Get-Content "$samples/exportfs-v.txt"
        Mock Invoke-DauDitSsh -ModuleName DauDit {
            if ($ComputerName -eq '10.0.0.30') { throw 'SSH to 10.0.0.30 failed: Permission denied (publickey).' }
            $output = switch -Wildcard ($Command) { 'command -v*' { '/usr/bin/testparm' } 'testparm*' { $testparm } 'sudo*' { $exportfs } }
            [pscustomobject]@{ ExitCode = 0; Output = @($output); Error = '' }
        }

        # Round 2, Windows: one share with Everyone + a domain group. Pretend DauDit runs on Windows (tests also run on Linux).
        Mock Test-DauDitIsWindows -ModuleName DauDit { $true }
        Mock New-DauDitCimSession -ModuleName DauDit { 'fake' }
        Mock Remove-DauDitCimSession -ModuleName DauDit { }
        Mock Get-DauDitSmbShare -ModuleName DauDit { [pscustomobject]@{ Name = 'Finance'; Path = 'D:\Finance' } }
        Mock Get-DauDitSmbShareAccess -ModuleName DauDit {
            [pscustomobject]@{ AccountName = 'Everyone'; AccessRight = 'Change'; AccessControlType = 'Allow' }
            [pscustomobject]@{ AccountName = 'CORP\Finance'; AccessRight = 'Full'; AccessControlType = 'Allow' }
        }
        Mock Get-DauDitNtfsAcl -ModuleName DauDit { [pscustomobject]@{ Access = @() } }

        # Round 3: CORP\Finance = jdoe + asmith.
        Mock Get-DauDitAdObject -ModuleName DauDit {
            if ($LdapFilter -eq '(sAMAccountName=Finance)') {
                [pscustomobject]@{ SamAccountName = 'Finance'; DistinguishedName = 'CN=Finance'; IsGroup = $true; Members = @('CN=jdoe', 'CN=asmith') }
            }
            elseif ($LdapFilter -match '^\(distinguishedName=CN=(\w+)\)$') {
                [pscustomobject]@{ SamAccountName = $Matches[1]; DistinguishedName = "CN=$($Matches[1])"; IsGroup = $false; Members = @() }
            }
        }

        # Round 4: the content scan returns one fake finding per share it was asked to scan.
        Mock Search-DauDitContent -ModuleName DauDit {
            # A hand-made object with only some fields: the report must cope with missing fields too.
            [pscustomobject]@{ RuleId = 'CONTENT-TEST'; ComputerName = $ComputerName; Share = $Share; Path = $Path; Category = 'Content'; Principal = $null; Severity = 'High' }
        }

        $script:findings = @(Invoke-DauDitScan -ConfigPath $configPath -InformationAction SilentlyContinue -WarningVariable scanWarnings -WarningAction SilentlyContinue)
        $script:scanWarnings = $scanWarnings
    }
    AfterAll { InModuleScope DauDit { $script:DauDitSequential = $false } }

    It 'reports every discovered host' {
        @($findings | Where-Object RuleId -eq 'DISC-HOST') | Should -HaveCount 3
    }

    It 'scans the Samba host as Samba, not as Windows' {
        ($findings | Where-Object RuleId -eq 'SAMBA-GUEST-WRITE').ComputerName | Should -Be 'nas01'
        Should -Invoke New-DauDitCimSession -ModuleName DauDit -Times 1 -Exactly -Scope Describe -ParameterFilter { $ComputerName -eq 'fs01' }
        Should -Invoke New-DauDitCimSession -ModuleName DauDit -Times 0 -Exactly -Scope Describe -ParameterFilter { $ComputerName -eq 'nas01' }
    }

    It 'runs the NFS scanner on the same Linux host' {
        ($findings | Where-Object RuleId -eq 'NFS-WORLD-RW-NO-ROOT-SQUASH').ComputerName | Should -Be 'nas01'
    }

    It 'flags Everyone on the Windows share' {
        ($findings | Where-Object RuleId -eq 'PERM-EVERYONE-WRITE').ComputerName | Should -Be 'fs01'
    }

    It 'adds the real AD users to the rights of a group' {
        $finance = $findings | Where-Object { $_.Principal -eq 'CORP\Finance' }
        $finance.ExpandedUsers | Should -Be @('asmith', 'jdoe')
    }

    It 'turns the failing host into error findings and still scans the others' {
        $errors = @($findings | Where-Object { $_.Category -eq 'Error' -and $_.ComputerName -eq '10.0.0.30' })
        $errors.RuleId | Should -Contain 'ERR-ACCESS-DENIED'
        @($findings | Where-Object ComputerName -eq 'nas01').Count | Should -BeGreaterThan 5
    }

    It 'content-scans SMB and Samba shares only (not NFS, not [homes])' {
        $scanned = @($findings | Where-Object RuleId -eq 'CONTENT-TEST' | ForEach-Object { "$($_.ComputerName)\$($_.Share)" } | Sort-Object)
        $scanned | Should -Be @('fs01\Finance', 'nas01\Docs', 'nas01\Finance', 'nas01\Public', 'nas01\Team')
    }

    It 'marks the finding that matches an exception, and keeps it in the output' {
        $accepted = @($findings | Where-Object { $_.PSObject.Properties['Exception'] -and $_.Exception })
        $accepted.RuleId | Should -Be @('SAMBA-GUEST-WRITE')
        $accepted[0].Exception | Should -Be 'Lab: accepted for test'
    }

    It 'warns about an exception that matched nothing' {
        "$scanWarnings" | Should -Match "PERM-EVERYONE-READ' matched no finding"
    }

    It 'writes one HTML and one CSV report with every finding' {
        $html = @(Get-ChildItem (Join-Path $TestDrive 'reports') -Filter 'daudit-report-*.html')
        $csv = @(Get-ChildItem (Join-Path $TestDrive 'reports') -Filter 'daudit-report-*.csv')
        $html | Should -HaveCount 1
        $csv | Should -HaveCount 1
        @(Import-Csv $csv[0].FullName -Delimiter (Get-Culture).TextInfo.ListSeparator) | Should -HaveCount $findings.Count
        Get-Content $html[0].FullName -Raw | Should -Match 'Accepted exceptions \(1\)'
    }

    It 'returns DiscoveryHost findings in the output too (they are in the report)' {
        @($findings | Where-Object Category -eq 'Discovery').Count | Should -Be 3
    }

    It 'writes a log file' {
        Get-ChildItem (Join-Path $TestDrive 'logs') -Filter 'daudit-*.log' | Should -Not -BeNullOrEmpty
    }
}

# the person's example network, 50 user PCs and 1 file server, all with port 445 open.
Describe 'Company network: 50 user PCs without WinRM + 1 file server (mocked)' {
    BeforeAll {
        InModuleScope DauDit { $script:DauDitSequential = $true }
        Mock Test-DauDitIsWindows -ModuleName DauDit { $true }
        Mock Find-DauDitHost -ModuleName DauDit {
            foreach ($n in 1..50) { [pscustomobject]@{ PSTypeName = 'DauDit.Host'; IPAddress = "10.0.0.$(100 + $n)"; OpenPorts = @('SMB') } }
            [pscustomobject]@{ PSTypeName = 'DauDit.Host'; IPAddress = '10.0.0.10'; OpenPorts = @('SMB') }
        }
        Mock Resolve-DauDitHostName -ModuleName DauDit { if ($IPAddress -eq '10.0.0.10') { 'fs01' } else { 'pc' + $IPAddress.Split('.')[-1] } }
        Mock New-DauDitCimSession -ModuleName DauDit {
            if ($ComputerName -like 'pc*') { throw 'WinRM cannot complete the operation.' }
            'fake'
        }
        Mock Remove-DauDitCimSession -ModuleName DauDit { }
        Mock Get-DauDitSmbShare -ModuleName DauDit { [pscustomobject]@{ Name = 'Data'; Path = 'D:\Data' } }
        Mock Get-DauDitSmbShareAccess -ModuleName DauDit { [pscustomobject]@{ AccountName = 'Everyone'; AccessRight = 'Full'; AccessControlType = 'Allow' } }
        Mock Get-DauDitNtfsAcl -ModuleName DauDit { [pscustomobject]@{ Access = @() } }
        Mock Get-DauDitAdObject -ModuleName DauDit { }
        Mock Search-DauDitContent -ModuleName DauDit { }

        $cfg = Get-Content $configPath -Raw | ConvertFrom-Json
        $cfg.report.outputPath = Join-Path $TestDrive 'company-reports'
        $cfg.report.formats = @('Html')
        $cfg.exceptions = @()
        $script:companyConfig = Join-Path $TestDrive 'company.config.json'
        $cfg | ConvertTo-Json -Depth 10 | Set-Content -Path $companyConfig
        $script:companyFindings = @(Invoke-DauDitScan -ConfigPath $companyConfig -InformationAction SilentlyContinue -WarningAction SilentlyContinue)
        $script:companyHtml = Get-Content (Get-ChildItem (Join-Path $TestDrive 'company-reports') -Filter *.html).FullName -Raw
    }
    AfterAll { InModuleScope DauDit { $script:DauDitSequential = $false } }

    It 'still scans the file server' {
        ($companyFindings | Where-Object RuleId -eq 'PERM-EVERYONE-WRITE').ComputerName | Should -Be 'fs01'
    }
    It 'gives one unreachable error per PC, with the excludeHosts hint' {
        $pcErrors = @($companyFindings | Where-Object { $_.Category -eq 'Error' -and $_.ComputerName -like 'pc*' })
        $pcErrors | Should -HaveCount 50
        $pcErrors.RuleId | Select-Object -Unique | Should -Be 'ERR-UNREACHABLE'
        $pcErrors[0].Message | Should -Match 'targets.excludeHosts'
    }
    It 'shows the 50 errors as one line in the count per type' {
        $companyHtml | Should -Match '<td>ERR-UNREACHABLE</td><td>SMB</td><td>50</td>'
    }
}

Describe 'Windows scanner when DauDit does not run on Windows' {
    It 'gives a clear error finding instead of a missing-command error' {
        Mock Test-DauDitIsWindows -ModuleName DauDit { $false }
        $result = InModuleScope DauDit -Parameters @{ Path = $configPath } {
            $config = Import-DauDitConfig -Path $Path
            $config.scanners.samba.enabled = $false
            Invoke-DauDitHostScan -HostInfo ([pscustomobject]@{ IPAddress = '10.0.0.10'; OpenPorts = @('SMB') }) -Config $config
        }
        $result.RuleId | Should -Be 'ERR-SCANNER-FAILED'
        $result.Message | Should -Match 'needs DauDit to run on Windows'
    }
}

Describe 'Host scans in real runspaces (no mocks)' {
    It 'loads the scanners in every runspace and turns failures into findings per host' {
        # NFS open without SSH: the NFS scanner refuses with a clear message. Each job runs in its own runspace.
        $hosts = 1..3 | ForEach-Object { [pscustomobject]@{ IPAddress = '127.0.0.1'; OpenPorts = @('NFS') } }
        $result = @(InModuleScope DauDit -Parameters @{ Hosts = $hosts; Path = $configPath } {
                $config = Import-DauDitConfig -Path $Path
                Invoke-DauDitParallel -InputObject $Hosts -ScriptBlock { param($h, $c) Invoke-DauDitHostScan -HostInfo $h -Config $c } `
                    -ArgumentList $config -ThrottleLimit 3 -NameProperty IPAddress
            })
        $result | Should -HaveCount 3
        $result.Protocol | Should -Be @('NFS', 'NFS', 'NFS')
        $result[0].Message | Should -Match 'SSH is closed'
    }

    It 'names the host in a job error finding (NameProperty)' {
        $result = InModuleScope DauDit {
            Invoke-DauDitParallel -InputObject @([pscustomobject]@{ IPAddress = '10.9.9.9' }) -ScriptBlock { param($h) throw 'boom' } `
                -NameProperty IPAddress -ErrorProtocol SMB -NoModuleImport
        }
        $result.ComputerName | Should -Be '10.9.9.9'
        $result.Protocol | Should -Be 'SMB'
    }
}
