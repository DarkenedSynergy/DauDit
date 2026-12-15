BeforeAll {
    Import-Module "$PSScriptRoot/../DauDit.psd1" -Force
}

Describe 'IBAN check (mod-97)' {
    It 'accepts valid IBAN <Value>' -ForEach @(
        @{ Value = 'BE68539007547034' }
        @{ Value = 'BE68 5390 0754 7034' }
        @{ Value = 'NL91ABNA0417164300' }
        @{ Value = 'DE89370400440532013000' }
        @{ Value = 'GB82WEST12345698765432' }
    ) {
        InModuleScope DauDit -Parameters @{ Value = $Value } { Test-DauDitIban -Value $Value } | Should -BeTrue
    }

    It 'rejects invalid IBAN <Value>' -ForEach @(
        @{ Value = 'BE68539007547035' }   # last digit changed
        @{ Value = 'BE86539007547034' }   # check digits swapped
        @{ Value = 'BE6853900754' }       # too short
        @{ Value = '' }
    ) {
        InModuleScope DauDit -Parameters @{ Value = $Value } { Test-DauDitIban -Value $Value } | Should -BeFalse
    }
}

Describe 'Rijksregisternummer check' {
    It 'accepts valid number <Value>' -ForEach @(
        @{ Value = '85.07.30-033.28' }    # born before 2000
        @{ Value = '85073003328' }
        @{ Value = '01.02.03-123.45' }    # born in 2000 or later: 2 in front before mod 97
        @{ Value = '90.21.01-001.66' }    # bis number (month + 20)
    ) {
        InModuleScope DauDit -Parameters @{ Value = $Value } { Test-DauDitRrn -Value $Value } | Should -BeTrue
    }

    It 'rejects invalid number <Value>' -ForEach @(
        @{ Value = '85.07.30-033.29' }    # wrong check digits
        @{ Value = '85.13.30-033.28' }    # month 13
        @{ Value = '85.07.32-033.28' }    # day 32
        @{ Value = '8507300332' }         # 10 digits
    ) {
        InModuleScope DauDit -Parameters @{ Value = $Value } { Test-DauDitRrn -Value $Value } | Should -BeFalse
    }
}

Describe 'Masking' {
    It 'masks <Name> as <Expected>' -ForEach @(
        @{ Name = 'Iban';          Value = 'BE68 5390 0754 7034'; Expected = 'BE68 **** 7034' }
        @{ Name = 'Rrn';           Value = '85.07.30-033.28';     Expected = '**.**.**-***.28' }
        @{ Name = 'Password';      Value = 'password = Secret123'; Expected = 'password = S*******3' }
        @{ Name = 'Password';      Value = "ConvertTo-SecureString 'Secret123' -AsPlainText"; Expected = "ConvertTo-SecureString 'S*******3' -AsPlainText" }
        @{ Name = 'Password';      Value = '"password": "Secret123"'; Expected = '"password": "S*******3"' }
        @{ Name = 'Password';      Value = 'key="DbPassword" value="Secret123"'; Expected = 'key="DbPassword" value="S*******3"' }
        @{ Name = 'Password';      Value = '<password>Secret123'; Expected = '<password>S*******3' }
        @{ Name = 'PersonalEmail'; Value = 'jan.peeters@gmail.com'; Expected = 'j***@gmail.com' }
    ) {
        InModuleScope DauDit -Parameters @{ Name = $Name; Value = $Value } {
            $detector = $script:DauDitDetectors | Where-Object Name -EQ $Name
            & $detector.Mask $Value
        } | Should -BeExactly $Expected
    }

    It 'fully masks short values' {
        InModuleScope DauDit { ConvertTo-DauDitMaskedString -Value 'abc' } | Should -BeExactly '***'
    }
}

Describe 'Password detector filter' {
    It 'ignores placeholder <Value>' -ForEach @(
        @{ Value = 'password = ****' }
        @{ Value = 'password = changeme' }
        @{ Value = 'password = $env:PW' }
        @{ Value = 'password = abc' }
        @{ Value = 'pwd = Get-Location' }
        @{ Value = 'password: ${DB_PASS}' }
        @{ Value = 'password=%DBPASS%' }
        @{ Value = 'password = true' }
        @{ Value = 'password: incorrect' }
        @{ Value = 'password: {{ db_password }}' }
    ) {
        InModuleScope DauDit -Parameters @{ Value = $Value } {
            $detector = $script:DauDitDetectors | Where-Object Name -EQ 'Password'
            & $detector.Test $Value
        } | Should -BeFalse
    }
}

Describe 'Search-DauDitContent' {
    BeforeAll {
        $config = Get-Content ("$PSScriptRoot/../Examples/daudit.config.json") -Raw | ConvertFrom-Json
        $share = Join-Path $TestDrive 'Finance'
        New-Item -ItemType Directory -Path (Join-Path $share 'sub') -Force | Out-Null
        Set-Content -Path (Join-Path $share 'klanten.csv') -Value @(
            'naam;iban;rrn;mail'
            'Jan;BE68 5390 0754 7034;85.07.30-033.28;jan.peeters@gmail.com'
            'Fout;BE68 5390 0754 7035;85.07.30-033.29;jan@bedrijf.be'
        )
        Set-Content -Path "$share/sub/deploy.ps1" -Value '$cred = "x"; password = Winter2026!'
        Set-Content -Path (Join-Path $share 'foto.jpg') -Value 'BE68539007547034'   # wrong extension
        [System.IO.File]::WriteAllBytes((Join-Path $share 'data.txt'), [byte[]](66, 69, 0, 1, 2))   # binary

        $findings = @(InModuleScope DauDit -Parameters @{ Path = $share; Config = $config } {
                Search-DauDitContent -Path $Path -Config $Config -ComputerName 'FS01' -Share 'Finance'
            })
        $content = @($findings | Where-Object Category -EQ 'Content')
    }

    It 'finds exactly the valid IBAN, RRN, password and personal email' {
        ($content.Detector | Sort-Object) | Should -Be @('Iban', 'Password', 'PersonalEmail', 'Rrn')
    }

    It 'never stores a raw value' {
        $text = $findings | ConvertTo-Csv | Out-String
        $text | Should -Not -Match '5390 0754'
        $text | Should -Not -Match 'Winter2026'
        $text | Should -Not -Match '033\.28'
    }

    It 'reports the line number' {
        ($content | Where-Object Detector -EQ 'Iban').LineNumber | Should -Be 2
    }

    It 'counts skipped files (wrong extension and binary)' {
        ($findings | Where-Object RuleId -EQ 'CONTENT-SKIPPED').Message | Should -Match '^2 file'
    }

    It 'respects disabled detectors' {
        $config.detectors.iban.enabled = $false
        $result = @(InModuleScope DauDit -Parameters @{ Path = $share; Config = $config } {
                Search-DauDitContent -Path $Path -Config $Config -ComputerName 'FS01'
            })
        $config.detectors.iban.enabled = $true
        $result.Detector | Should -Not -Contain 'Iban'
    }

    # found in a real run on Linux, where \\server\share paths don't exist.
    It 'gives one ERR-UNREACHABLE finding for a share path that does not exist' {
        $missing = Join-Path $TestDrive 'no-such-share'
        $result = @(InModuleScope DauDit -Parameters @{ Path = $missing; Config = $config } {
                Search-DauDitContent -Path $Path -Config $Config -ComputerName 'FS01' -Share 'Gone'
            })
        $result | Should -HaveCount 1
        $result[0].RuleId | Should -Be 'ERR-UNREACHABLE'
        $result[0].Share | Should -Be 'Gone'
    }
}

Describe 'Password detector with the example config patterns' {
    # Runs the real content search on one file, so the config regexes, Test and Mask are tested together.
    BeforeAll {
        $config = Get-Content ("$PSScriptRoot/../Examples/daudit.config.json") -Raw | ConvertFrom-Json
        $folder = Join-Path $TestDrive 'Passwords'
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
        $script:lines = @(
            '"password": "Hunter2abc"'                          # 1  JSON
            '<add key="DbPassword" value="Hunter2abc"/>'        # 2  XML key/value (.config)
            '<password>Hunter2abc</password>'                   # 3  XML element
            'password = "my secret phrase"'                     # 4  quoted value with spaces
            'Server=db;Uid=sa;Pwd=Hunter2abc;Database=x'        # 5  connection string
            '$dbPassword = ''Winter2026!'''                     # 6  PowerShell variable with a password in it
            '$pwd = Get-Location'                               # 7  built-in variable, not a password
            'password: ${DB_PASS}'                              # 8  reference to an environment variable
            'password=%DBPASS%'                                 # 9  Windows variable
            'password = true'                                   # 10 a setting
            'Login failed: password: incorrect'                 # 11 log line
            '$password = Read-Host -AsSecureString'             # 12 asks the user, nothing stored
        )
        Set-Content -Path (Join-Path $folder 'cases.txt') -Value $script:lines
        $script:found = @(InModuleScope DauDit -Parameters @{ Path = $folder; Config = $config } {
                Search-DauDitContent -Path $Path -Config $Config -ComputerName 'FS01'
            } | Where-Object Detector -EQ 'Password')
    }

    It 'reports line <Line>' -ForEach @(1, 2, 3, 4, 5, 6 | ForEach-Object { @{ Line = $_ } }) {
        $script:found.LineNumber | Should -Contain $Line
    }

    It 'ignores line <Line>' -ForEach @(7, 8, 9, 10, 11, 12 | ForEach-Object { @{ Line = $_ } }) {
        $script:found.LineNumber | Should -Not -Contain $Line
    }

    It 'never stores the raw password' {
        ($script:found | ConvertTo-Csv | Out-String) | Should -Not -Match 'Hunter2abc|Winter2026|secret phrase'
    }

    It 'stops a connection string value at the semicolon' {
        ($script:found | Where-Object LineNumber -EQ 5).MaskedValue | Should -BeExactly 'Pwd=H********c'
    }
}
