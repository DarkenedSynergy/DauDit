BeforeAll {
    Import-Module "$PSScriptRoot/../DauDit.psd1" -Force
}

Describe 'Expand-DauDitIpRange' {
    It 'expands <Range> to <Count> host(s)' -ForEach @(
        @{ Range = '10.0.0.5';             Count = 1 }
        @{ Range = '10.0.0.0/30';          Count = 2 }     # network and broadcast skipped
        @{ Range = '10.0.0.0/24';          Count = 254 }
        @{ Range = '10.0.0.8/32';          Count = 1 }
        @{ Range = '10.0.0.250-10.0.1.5';  Count = 12 }    # crosses an octet boundary
    ) {
        @(InModuleScope DauDit -Parameters @{ Range = $Range } { Expand-DauDitIpRange -Range $Range }).Count | Should -Be $Count
    }

    It 'removes excluded hosts and duplicates' {
        $ips = InModuleScope DauDit { Expand-DauDitIpRange -Range '10.0.0.0/30', '10.0.0.1' -Exclude '10.0.0.2' }
        $ips | Should -Be @('10.0.0.1')
    }

    It 'refuses ranges that are too large' {
        { InModuleScope DauDit { Expand-DauDitIpRange -Range '10.0.0.0/8' } } | Should -Throw '*more than the limit*'
    }
}

Describe 'Invoke-DauDitParallel' {
    It 'returns one result per input' {
        $result = InModuleScope DauDit { Invoke-DauDitParallel -InputObject (1..20) -ScriptBlock { param($n) $n * 2 } -ThrottleLimit 5 -NoModuleImport }
        ($result | Sort-Object) | Should -Be ((1..20) | ForEach-Object { $_ * 2 })
    }

    It 'runs jobs in parallel' {
        $elapsed = Measure-Command {
            InModuleScope DauDit { Invoke-DauDitParallel -InputObject (1..8) -ScriptBlock { param($n) Start-Sleep -Milliseconds 500 } -ThrottleLimit 8 -NoModuleImport }
        }
        $elapsed.TotalSeconds | Should -BeLessThan 3   # sequential would take 4 s
    }

    It 'turns a failing job into an Error finding without stopping the others' {
        $result = @(InModuleScope DauDit {
                Invoke-DauDitParallel -InputObject (1..3) -ScriptBlock { param($n) if ($n -eq 2) { throw 'boom' }; $n } -NoModuleImport
            })
        @($result | Where-Object { $_ -is [int] }) | Should -HaveCount 2
        $err = $result | Where-Object { $_.PSObject.TypeNames -contains 'DauDit.Finding' }
        $err.RuleId | Should -Be 'ERR-JOB-FAILED'
        $err.ComputerName | Should -Be '2'
        $err.Message | Should -Match 'boom'
    }

    It 'stops a job that runs too long' {
        $result = @(InModuleScope DauDit {
                Invoke-DauDitParallel -InputObject @('slow') -ScriptBlock { param($n) Start-Sleep -Seconds 30 } -TimeoutSeconds 1 -NoModuleImport
            })
        $result.RuleId | Should -Be 'ERR-TIMEOUT'
    }

    # a big share that hits its time-out must not lose what was already found.
    It 'keeps what a job found before its time-out' {
        $result = @(InModuleScope DauDit {
                Invoke-DauDitParallel -InputObject @('slow') -ScriptBlock { param($n) 'found-1'; 'found-2'; Start-Sleep -Seconds 30; 'never' } `
                    -TimeoutSeconds 1 -NoModuleImport
            })
        $result[0..1] | Should -Be @('found-1', 'found-2')
        $result | Should -Not -Contain 'never'
        $result[-1].RuleId | Should -Be 'ERR-TIMEOUT'
        $result[-1].Message | Should -Match 'The 2 result\(s\) found before that are kept'
    }

    It 'still returns all output of jobs that finish normally, in a real pool' {
        $result = @(InModuleScope DauDit {
                Invoke-DauDitParallel -InputObject (1..20) -ScriptBlock { param($n) $n; $n * 100 } -ThrottleLimit 4 -NoModuleImport
            })
        $result | Should -HaveCount 40
        ($result | Measure-Object -Sum).Sum | Should -Be (210 + 21000)
    }

    It 'can use module functions inside the runspaces' {
        $result = InModuleScope DauDit { Invoke-DauDitParallel -InputObject @('BE68539007547034') -ScriptBlock { param($v) Test-DauDitIban -Value $v } }
        $result | Should -BeTrue
    }
}

Describe 'Find-DauDitHost' {
    BeforeAll {
        # A local listener stands in for an SMB server.
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        $listener.Start()
        $openPort = $listener.LocalEndpoint.Port
    }
    AfterAll { $listener.Stop() }

    It 'reports the open port and skips closed ones' {
        $result = InModuleScope DauDit -Parameters @{ OpenPort = $openPort } {
            Find-DauDitHost -IpAddress '127.0.0.1' -Port @{ SMB = $OpenPort; NFS = 1 } -TimeoutMs 300
        }
        $result.IPAddress | Should -Be '127.0.0.1'
        $result.OpenPorts | Should -Be @('SMB')
    }

    It 'returns nothing for a host without open ports' {
        $result = InModuleScope DauDit { Find-DauDitHost -IpAddress '127.0.0.1' -Port @{ NFS = 1 } -TimeoutMs 200 }
        $result | Should -BeNullOrEmpty
    }
}
