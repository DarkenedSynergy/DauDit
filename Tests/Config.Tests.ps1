BeforeAll {
    Import-Module "$PSScriptRoot/../DauDit.psd1" -Force
    $examplePath = "$PSScriptRoot/../Examples/daudit.config.json"

    function Write-TestConfig {
        param([scriptblock]$Change)
        $config = Get-Content $examplePath -Raw | ConvertFrom-Json
        & $Change $config
        $path = Join-Path $TestDrive ("config-{0}.json" -f [guid]::NewGuid())
        $config | ConvertTo-Json -Depth 10 | Set-Content -Path $path
        $path
    }
}

Describe 'Import-DauDitConfig' {
    It 'loads the example config' {
        $config = InModuleScope DauDit -Parameters @{ Path = $examplePath } { Import-DauDitConfig -Path $Path }
        $config.schemaVersion | Should -Be 1
    }

    It 'rejects <Case>' -ForEach @(
        @{ Case = 'an invalid CIDR';      Change = { param($c) $c.targets.ipRanges = @('10.0.0.0/40') };      Expected = 'ipRanges' }
        @{ Case = 'a reversed range';     Change = { param($c) $c.targets.ipRanges = @('10.0.0.9-10.0.0.1') }; Expected = 'ipRanges' }
        @{ Case = 'a negative time-out';  Change = { param($c) $c.discovery.timeoutMs = -1 };                  Expected = 'timeoutMs' }
        @{ Case = 'too many threads';     Change = { param($c) $c.discovery.throttleLimit = 5000 };            Expected = 'throttleLimit' }
        @{ Case = 'a bad regex';          Change = { param($c) $c.detectors.password.patterns = @('([') };     Expected = 'regex' }
        @{ Case = 'a bad extension';      Change = { param($c) $c.content.includeExtensions = @('txt') };      Expected = 'includeExtensions' }
        @{ Case = 'a missing section';    Change = { param($c) $c.PSObject.Properties.Remove('detectors') };   Expected = "Missing section 'detectors'" }
        # exceptions, report and logging checks.
        @{ Case = 'an exception without reason'; Change = { param($c) $c.exceptions = @([pscustomobject]@{ ruleId = 'PERM-ACCESS' }) }; Expected = 'ruleId and a reason' }
        @{ Case = 'an exception with an unknown key'; Change = { param($c) $c.exceptions = @([pscustomobject]@{ ruleId = 'PERM-ACCESS'; server = 'FS01'; reason = 'x' }) }; Expected = "unknown key 'server'" }
        @{ Case = 'an exception with a bad ruleId'; Change = { param($c) $c.exceptions = @([pscustomobject]@{ ruleId = 'PERM ACCESS'; reason = 'x' }) }; Expected = 'may only contain' }
        @{ Case = 'an unknown report format'; Change = { param($c) $c.report.formats = @('Pdf') };          Expected = 'report.formats' }
        @{ Case = 'a missing report folder'; Change = { param($c) $c.report.outputPath = '' };             Expected = 'report.outputPath' }
        @{ Case = 'an unknown log level';   Change = { param($c) $c.logging.level = 'Debug' };            Expected = 'logging.level' }
    ) {
        $path = Write-TestConfig -Change $Change
        { InModuleScope DauDit -Parameters @{ Path = $path } { Import-DauDitConfig -Path $Path } } | Should -Throw "*$Expected*"
    }

    It 'accepts a config without an exceptions section' {
        $path = Write-TestConfig -Change { param($c) $c.PSObject.Properties.Remove('exceptions') }
        { InModuleScope DauDit -Parameters @{ Path = $path } { Import-DauDitConfig -Path $Path } } | Should -Not -Throw
    }

    It 'rejects a file that is not JSON' {
        $path = Join-Path $TestDrive 'broken.json'
        Set-Content -Path $path -Value '{ not json'
        { InModuleScope DauDit -Parameters @{ Path = $path } { Import-DauDitConfig -Path $Path } } | Should -Throw '*not valid JSON*'
    }
}

Describe 'Invoke-DauDitScan parameter validation' {
    It 'rejects a missing config file' {
        { Invoke-DauDitScan -ConfigPath (Join-Path $TestDrive 'nope.json') } | Should -Throw '*not found*'
    }
    It 'rejects a ThrottleLimit of 0' {
        { Invoke-DauDitScan -ConfigPath $examplePath -ThrottleLimit 0 } | Should -Throw
    }
}
