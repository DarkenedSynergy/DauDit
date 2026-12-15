# Tests for config exceptions (Find-DauDitException).
BeforeAll {
    Import-Module "$PSScriptRoot/../DauDit.psd1" -Force
}

Describe 'Find-DauDitException' {
    BeforeAll {
        $script:finding = InModuleScope DauDit {
            New-DauDitFinding -ComputerName 'FS01' -Protocol SMB -Category Permission -RuleId 'PERM-EVERYONE-READ' -Severity Medium `
                -Share 'Public' -Path '\\FS01\Public' -Principal 'Everyone' -Message 'Everyone can read'
        }
    }

    It 'matches <Case>' -ForEach @(
        @{ Case = 'on ruleId only';                Exception = @{ ruleId = 'PERM-EVERYONE-READ'; reason = 'r' } }
        @{ Case = 'on ruleId + host + share';      Exception = @{ ruleId = 'PERM-EVERYONE-READ'; computerName = 'FS01'; share = 'Public'; reason = 'r' } }
        @{ Case = 'with a wildcard in ruleId';     Exception = @{ ruleId = 'PERM-*'; reason = 'r' } }
        @{ Case = 'with a wildcard in the host';   Exception = @{ ruleId = 'PERM-EVERYONE-READ'; computerName = 'FS0?'; reason = 'r' } }
        @{ Case = 'ignoring case';                 Exception = @{ ruleId = 'perm-everyone-read'; share = 'public'; reason = 'r' } }
        @{ Case = 'on principal';                  Exception = @{ ruleId = 'PERM-EVERYONE-READ'; principal = 'Everyone'; reason = 'r' } }
    ) {
        $entry = [pscustomobject]$Exception
        InModuleScope DauDit -Parameters @{ F = $finding; E = $entry } { Find-DauDitException -Finding $F -Exception @($E) } |
            Should -Be $entry
    }

    It 'does not match <Case>' -ForEach @(
        @{ Case = 'another rule';   Exception = @{ ruleId = 'PERM-EVERYONE-WRITE'; reason = 'r' } }
        @{ Case = 'another host';   Exception = @{ ruleId = 'PERM-EVERYONE-READ'; computerName = 'FS02'; reason = 'r' } }
        @{ Case = 'another share';  Exception = @{ ruleId = 'PERM-EVERYONE-READ'; share = 'Finance'; reason = 'r' } }
        @{ Case = 'another path';   Exception = @{ ruleId = 'PERM-EVERYONE-READ'; path = '\\FS01\Other*'; reason = 'r' } }
    ) {
        $entry = [pscustomobject]$Exception
        InModuleScope DauDit -Parameters @{ F = $finding; E = $entry } { Find-DauDitException -Finding $F -Exception @($E) } |
            Should -BeNullOrEmpty
    }

    It 'returns the first matching exception when several match' {
        $first = [pscustomobject]@{ ruleId = 'PERM-*'; reason = 'first' }
        $second = [pscustomobject]@{ ruleId = 'PERM-EVERYONE-READ'; reason = 'second' }
        $result = InModuleScope DauDit -Parameters @{ F = $finding; E = @($first, $second) } { Find-DauDitException -Finding $F -Exception $E }
        $result.reason | Should -Be 'first'
    }

    It 'returns nothing when there are no exceptions' {
        InModuleScope DauDit -Parameters @{ F = $finding } { Find-DauDitException -Finding $F -Exception @() } | Should -BeNullOrEmpty
    }

    It 'treats a field the finding does not have as empty (no error)' {
        $error1 = InModuleScope DauDit {
            New-DauDitFinding -ComputerName 'FS01' -Protocol SMB -Category Error -RuleId 'ERR-TIMEOUT' -Severity Info -Message 'time-out'
        }
        $entry = [pscustomobject]@{ ruleId = 'ERR-TIMEOUT'; share = 'Public'; reason = 'r' }
        InModuleScope DauDit -Parameters @{ F = $error1; E = $entry } { Find-DauDitException -Finding $F -Exception @($E) } | Should -BeNullOrEmpty
    }
}
