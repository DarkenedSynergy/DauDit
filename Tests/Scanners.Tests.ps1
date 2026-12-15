# Scanner tests. No real servers: SSH, CIM, Get-Acl and ADSI go through small wrapper functions
# (Invoke-DauDitSsh, Get-DauDitSmbShare, Get-DauDitNtfsAcl, Get-DauDitAdObject, ...) that are mocked here.
# The Samba/NFS samples in Samples\ are real-format output of 'testparm -s', 'exportfs -v' and /etc/exports.

BeforeAll {
    Import-Module "$PSScriptRoot/../DauDit.psd1" -Force
    $script:samples = "$PSScriptRoot/Samples"
    $script:config = Get-Content "$PSScriptRoot/../Examples/daudit.config.json" -Raw | ConvertFrom-Json
}

Describe 'Samba scanner' {
    BeforeAll {
        $script:sections = InModuleScope DauDit -Parameters @{ Lines = (Get-Content "$samples/testparm-s.txt") } {
            ConvertFrom-DauDitSambaConfig -Line $Lines
        }
    }

    It 'parses every [section] with its settings' {
        $sections.Name | Should -Be @('global', 'homes', 'printers', 'Public', 'Docs', 'Team', 'Finance')
        ($sections | Where-Object Name -eq 'Public').Settings['guest ok'] | Should -Be 'Yes'
        ($sections | Where-Object Name -eq 'global').Settings['idmap config * : backend'] | Should -Be 'tdb'
    }

    It 'flags <Share> as <RuleId>' -ForEach @(
        @{ Share = 'Public'; RuleId = 'SAMBA-GUEST-WRITE'; Severity = 'High' }
        @{ Share = 'Docs'; RuleId = 'SAMBA-GUEST-READ'; Severity = 'Medium' }
        @{ Share = 'Team'; RuleId = 'SAMBA-EVERYONE-WRITE'; Severity = 'High' }
    ) {
        $section = $sections | Where-Object Name -eq $Share
        $result = @(InModuleScope DauDit -Parameters @{ S = $section } { Get-DauDitSambaFinding -ComputerName 'nas01' -Section $S })
        $risk = $result | Where-Object RuleId -ne 'SAMBA-SHARE'
        $risk.RuleId | Should -Be $RuleId
        $risk.Severity | Should -Be $Severity
        $risk.Source | Should -Be 'smb.conf'
    }

    It 'gives a share with valid users only the access listing' {
        $section = $sections | Where-Object Name -eq 'Finance'
        $result = @(InModuleScope DauDit -Parameters @{ S = $section } { Get-DauDitSambaFinding -ComputerName 'nas01' -Section $S })
        $result.RuleId | Should -Be 'SAMBA-SHARE'
        $result.Principal | Should -Be '@finance'
        $result.Rights | Should -Be 'read, write'
    }

    It 'reads testparm over SSH and returns findings and share records' {
        $result = InModuleScope DauDit -Parameters @{ Lines = (Get-Content "$samples/testparm-s.txt"); Config = $config } {
            Mock Invoke-DauDitSsh { [pscustomobject]@{ ExitCode = 0; Output = $Lines; Error = '' } } -ParameterFilter { $Command -eq 'testparm -s' }
            Get-DauDitSambaShare -ComputerName 'nas01' -Config $Config
        }
        $shares = @($result | Where-Object { $_.PSObject.TypeNames -contains 'DauDit.Share' })
        $shares.Name | Should -Be @('homes', 'Public', 'Docs', 'Team', 'Finance')   # global and printers skipped
        ($shares | Where-Object Name -eq 'Public').UncPath | Should -Be '\\nas01\Public'
        ($shares | Where-Object Name -eq 'homes').ContentScan | Should -BeFalse
    }

    It 'throws when testparm fails, so the host gets an error finding' {
        {
            InModuleScope DauDit -Parameters @{ Config = $config } {
                Mock Invoke-DauDitSsh { [pscustomobject]@{ ExitCode = 1; Output = @(); Error = 'Permission denied' } }
                Get-DauDitSambaShare -ComputerName 'nas01' -Config $Config
            }
        } | Should -Throw '*testparm -s failed*Permission denied*'
    }
}

Describe 'NFS scanner' {
    It 'parses exportfs -v output, including a wrapped line' {
        $exports = @(InModuleScope DauDit -Parameters @{ Lines = (Get-Content "$samples/exportfs-v.txt") } { ConvertFrom-DauDitNfsExport -Line $Lines })
        $exports | Should -HaveCount 4
        $exports[0].Client | Should -Be '*'                     # <world> becomes *
        $exports[2].Path | Should -Be '/srv/nfs/a/very/long/path/to/backups'
        $exports[2].Client | Should -Be '10.0.0.5'
        $exports[2].Options | Should -Contain 'no_root_squash'
    }

    It 'parses /etc/exports: several clients, quotes, defaults, continuation and comments' {
        $exports = @(InModuleScope DauDit -Parameters @{ Lines = (Get-Content "$samples/etc-exports.txt") } { ConvertFrom-DauDitNfsExport -Line $Lines })
        $exports | Should -HaveCount 6
        ($exports | ForEach-Object { "$($_.Path)|$($_.Client)" }) | Should -Be @(
            '/srv/nfs/public|*', '/srv/nfs/public|10.0.0.5', '/srv/nfs/with space|10.0.0.0/24'
            '/srv/nfs/legacy|host1.lab.local', '/srv/nfs/legacy|host2.lab.local', '/srv/nfs/open|*'
        )
        $exports[3].Options | Should -Be @('ro', 'sync')    # '-ro,sync' default for a client without brackets
        $exports[4].Options | Should -Be @('rw')
    }

    It 'rates <Client>(<Options>) as <RuleId>' -ForEach @(
        @{ Client = '*'; Options = 'rw,no_root_squash'; RuleId = 'NFS-WORLD-RW-NO-ROOT-SQUASH'; Severity = 'Critical' }
        @{ Client = '*'; Options = 'rw,root_squash'; RuleId = 'NFS-WORLD-WRITE'; Severity = 'High' }
        @{ Client = '*'; Options = 'ro'; RuleId = 'NFS-WORLD-READ'; Severity = 'Medium' }
        @{ Client = '10.0.0.5'; Options = 'rw,no_root_squash'; RuleId = 'NFS-NO-ROOT-SQUASH'; Severity = 'High' }
    ) {
        $export = [pscustomobject]@{ Path = '/srv/x'; Client = $Client; Options = $Options -split ',' }
        $risk = @(InModuleScope DauDit -Parameters @{ E = $export } { Get-DauDitNfsFinding -ComputerName 'nas01' -Export $E }) |
            Where-Object RuleId -ne 'NFS-EXPORT'
        $risk.RuleId | Should -Be $RuleId
        $risk.Severity | Should -Be $Severity
    }

    It 'gives a restricted read-only export only the access listing' {
        $export = [pscustomobject]@{ Path = '/srv/x'; Client = '10.0.0.0/24'; Options = @('ro', 'root_squash') }
        $result = @(InModuleScope DauDit -Parameters @{ E = $export } { Get-DauDitNfsFinding -ComputerName 'nas01' -Export $E })
        $result.RuleId | Should -Be 'NFS-EXPORT'
    }

    It 'falls back to /etc/exports when sudo exportfs is not allowed' {
        $result = InModuleScope DauDit -Parameters @{ Lines = (Get-Content "$samples/etc-exports.txt"); Config = $config } {
            Mock Invoke-DauDitSsh { [pscustomobject]@{ ExitCode = 1; Output = @(); Error = 'sudo: a password is required' } } -ParameterFilter { $Command -like 'sudo*' }
            Mock Invoke-DauDitSsh { [pscustomobject]@{ ExitCode = 0; Output = $Lines; Error = '' } } -ParameterFilter { $Command -like 'cat*' }
            Get-DauDitNfsExport -ComputerName 'nas01' -Config $Config
        }
        ($result | Where-Object RuleId -eq 'NFS-EXPORT' | Select-Object -First 1).Message | Should -Match '/etc/exports'
        @($result | Where-Object { $_.PSObject.TypeNames -contains 'DauDit.Share' }) | Should -HaveCount 4   # one per path
        @($result | Where-Object { $_.PSObject.TypeNames -contains 'DauDit.Share' -and $_.ContentScan }) | Should -HaveCount 0
    }
}

Describe 'Windows scanner' {
    It 'recognises write rights: <Rights> = <Expected>' -ForEach @(
        @{ Rights = 'Full'; Expected = $true }
        @{ Rights = 'Change'; Expected = $true }
        @{ Rights = 'Read'; Expected = $false }
        @{ Rights = 'Modify, Synchronize'; Expected = $true }
        @{ Rights = 'ReadAndExecute, Synchronize'; Expected = $false }
        @{ Rights = '268435456'; Expected = $true }       # GENERIC_ALL
        @{ Rights = '-1610612736'; Expected = $false }    # GENERIC_READ | GENERIC_EXECUTE
    ) {
        InModuleScope DauDit -Parameters @{ R = $Rights } { Test-DauDitWriteRight -Rights $R } | Should -Be $Expected
    }

    It 'rates <Principal> with <Rights> as <RuleIds>' -ForEach @(
        @{ Principal = 'Everyone'; Rights = 'Change'; RuleIds = 'PERM-ACCESS,PERM-EVERYONE-WRITE' }
        @{ Principal = 'NT AUTHORITY\Authenticated Users'; Rights = 'Read'; RuleIds = 'PERM-ACCESS,PERM-EVERYONE-READ' }
        @{ Principal = 'Iedereen'; Rights = 'Read'; RuleIds = 'PERM-ACCESS,PERM-EVERYONE-READ' }   # Dutch Windows
        @{ Principal = 'S-1-5-21-1111-2222-3333-1105'; Rights = 'Modify'; RuleIds = 'PERM-ACCESS,PERM-ORPHANED-SID' }
        @{ Principal = 'CORP\Finance'; Rights = 'Full'; RuleIds = 'PERM-ACCESS' }
    ) {
        $result = @(InModuleScope DauDit -Parameters @{ P = $Principal; R = $Rights } {
                Get-DauDitAccessFinding -ComputerName 'fs01' -Share 'Data' -Principal $P -Rights $R -Source Share
            })
        ($result.RuleId -join ',') | Should -Be $RuleIds
    }

    It 'never flags a Deny entry' {
        $result = @(InModuleScope DauDit { Get-DauDitAccessFinding -ComputerName 'fs01' -Share 'Data' -Principal 'Everyone' -Rights 'Full' -Source Share -IsAllow $false })
        $result.RuleId | Should -Be 'PERM-ACCESS'
        $result.Rights | Should -Be 'Deny Full'
    }

    Context 'full scan of one host with mocked CIM and Get-Acl' {
        BeforeAll {
            $script:result = InModuleScope DauDit -Parameters @{ Config = $config } {
                Mock New-DauDitCimSession { 'fake-session' }
                Mock Remove-DauDitCimSession { }
                Mock Get-DauDitSmbShare {
                    [pscustomobject]@{ Name = 'Finance'; Path = 'D:\Finance' }
                    [pscustomobject]@{ Name = 'Locked'; Path = 'D:\Locked' }
                }
                Mock Get-DauDitSmbShareAccess {
                    [pscustomobject]@{ AccountName = 'Everyone'; AccessRight = 'Change'; AccessControlType = 'Allow' }
                    [pscustomobject]@{ AccountName = 'CORP\Finance'; AccessRight = 'Full'; AccessControlType = 'Allow' }
                }
                Mock Get-DauDitNtfsAcl {
                    [pscustomobject]@{ Access = @(
                            [pscustomobject]@{ IdentityReference = 'S-1-5-21-1111-2222-3333-1105'; FileSystemRights = 'Modify, Synchronize'; AccessControlType = 'Allow' }
                            [pscustomobject]@{ IdentityReference = 'BUILTIN\Users'; FileSystemRights = 'ReadAndExecute, Synchronize'; AccessControlType = 'Allow' }
                        )
                    }
                } -ParameterFilter { $Path -like '*Finance' }
                Mock Get-DauDitNtfsAcl { throw [System.UnauthorizedAccessException]::new('Access is denied.') } -ParameterFilter { $Path -like '*Locked' }

                Get-DauDitWindowsShare -ComputerName 'fs01' -Config $Config
                Should -Invoke Remove-DauDitCimSession -Times 1 -Exactly   # the session is always closed
            }
        }

        It 'returns a share record per share' {
            @($result | Where-Object { $_.PSObject.TypeNames -contains 'DauDit.Share' }).UncPath | Should -Be @('\\fs01\Finance', '\\fs01\Locked')
        }

        It 'flags share and NTFS risks separately' {
            ($result | Where-Object RuleId -eq 'PERM-EVERYONE-WRITE').Source | Should -Contain 'Share'
            ($result | Where-Object RuleId -eq 'PERM-ORPHANED-SID').Source | Should -Be 'NTFS'
            ($result | Where-Object { $_.RuleId -eq 'PERM-EVERYONE-READ' -and $_.Principal -eq 'BUILTIN\Users' }).Source | Should -Be 'NTFS'
        }

        It 'turns access denied on one share into an error finding and keeps going' {
            $err = $result | Where-Object Category -eq 'Error'
            $err.RuleId | Should -Be 'ERR-ACCESS-DENIED'
            $err.Share | Should -Be 'Locked'
            @($result | Where-Object { $_.Share -eq 'Locked' -and $_.Source -eq 'Share' }).Count | Should -BeGreaterThan 0   # share rights still read
        }
    }

    # user PCs have 445 open but usually no WinRM. The error must say what to do and keep the right rule id.
    It 'gives a "<Expected>" error with a hint when WinRM fails (<Case>)' -ForEach @(
        @{ Case = 'WinRM off';      Message = 'WinRM cannot complete the operation.'; Expected = 'ERR-UNREACHABLE' }
        @{ Case = 'wrong account';  Message = 'Access is denied.';                     Expected = 'ERR-ACCESS-DENIED' }
    ) {
        $result = InModuleScope DauDit -Parameters @{ Config = $config; M = $Message } {
            Mock New-DauDitCimSession { throw $M }
            try { Get-DauDitWindowsShare -ComputerName 'pc042' -Config $Config }
            catch { New-DauDitErrorFinding -ComputerName 'pc042' -Protocol SMB -ErrorRecord $_ }
        }
        $result.RuleId | Should -Be $Expected
        $result.Message | Should -Match 'targets.excludeHosts'
    }
}

Describe 'AD group expansion (ADSI mocked)' {
    BeforeEach {
        # A fake directory: Finance contains jdoe and Nested; Nested contains asmith and Finance again (a loop).
        # Deep1 > Deep2 > Deep3 > deepuser is a chain for the depth limit.
        Mock Get-DauDitAdObject -ModuleName DauDit -MockWith {
            $directory = @{
                'CN=Finance,DC=corp' = [pscustomobject]@{ SamAccountName = 'Finance'; DistinguishedName = 'CN=Finance,DC=corp'; IsGroup = $true; Members = @('CN=jdoe,DC=corp', 'CN=Nested,DC=corp') }
                'CN=Nested,DC=corp'  = [pscustomobject]@{ SamAccountName = 'Nested'; DistinguishedName = 'CN=Nested,DC=corp'; IsGroup = $true; Members = @('CN=asmith,DC=corp', 'CN=Finance,DC=corp') }
                'CN=jdoe,DC=corp'    = [pscustomobject]@{ SamAccountName = 'jdoe'; DistinguishedName = 'CN=jdoe,DC=corp'; IsGroup = $false; Members = @() }
                'CN=asmith,DC=corp'  = [pscustomobject]@{ SamAccountName = 'asmith'; DistinguishedName = 'CN=asmith,DC=corp'; IsGroup = $false; Members = @() }
                'CN=Deep1,DC=corp'   = [pscustomobject]@{ SamAccountName = 'Deep1'; DistinguishedName = 'CN=Deep1,DC=corp'; IsGroup = $true; Members = @('CN=Deep2,DC=corp') }
                'CN=Deep2,DC=corp'   = [pscustomobject]@{ SamAccountName = 'Deep2'; DistinguishedName = 'CN=Deep2,DC=corp'; IsGroup = $true; Members = @('CN=Deep3,DC=corp') }
                'CN=Deep3,DC=corp'   = [pscustomobject]@{ SamAccountName = 'Deep3'; DistinguishedName = 'CN=Deep3,DC=corp'; IsGroup = $true; Members = @('CN=deepuser,DC=corp') }
                'CN=deepuser,DC=corp' = [pscustomobject]@{ SamAccountName = 'deepuser'; DistinguishedName = 'CN=deepuser,DC=corp'; IsGroup = $false; Members = @() }
            }
            if ($LdapFilter -match '^\(sAMAccountName=(.+)\)$') {
                $name = $Matches[1]
                $directory.Values | Where-Object SamAccountName -eq $name
            }
            elseif ($LdapFilter -match '^\(distinguishedName=(.+)\)$') { $directory[$Matches[1]] }
        }
    }

    It 'expands nested groups to users and survives a loop' {
        $r = InModuleScope DauDit {
            Resolve-DauDitGroupMember -Principal 'CORP\Finance'
        }
        $r.Users | Should -Be @('asmith', 'jdoe')
    }

    It 'returns a user as itself' {
        $r = InModuleScope DauDit { Resolve-DauDitGroupMember -Principal 'CORP\jdoe' }
        $r.Users | Should -Be @('jdoe')
    }

    It 'stops at maxGroupDepth and says so' {
        $r = InModuleScope DauDit { Resolve-DauDitGroupMember -Principal 'CORP\Deep1' -MaxDepth 2 }
        $r.Users | Should -BeNullOrEmpty
        $r.Notes | Should -Match 'depth 2'
    }

    It 'notes a principal that is not in AD' {
        $r = InModuleScope DauDit { Resolve-DauDitGroupMember -Principal 'FS01\LocalAdmins' }
        $r.Notes | Should -Match 'not found'
    }

    It 'escapes LDAP special characters' {
        InModuleScope DauDit { ConvertTo-DauDitLdapFilterValue -Value 'Sales (EU)*\x' } | Should -Be 'Sales \28EU\29\2a\5cx'
    }

    It 'only expands DOMAIN\name principals: <Principal> = <Expected>' -ForEach @(
        @{ Principal = 'CORP\Finance'; Expected = $true }
        @{ Principal = 'BUILTIN\Users'; Expected = $false }
        @{ Principal = 'NT AUTHORITY\SYSTEM'; Expected = $false }
        @{ Principal = 'Everyone'; Expected = $false }
        @{ Principal = 'S-1-5-21-1-2-3-4'; Expected = $false }
    ) {
        InModuleScope DauDit -Parameters @{ P = $Principal } { Test-DauDitAdPrincipal -Principal $P } | Should -Be $Expected
    }
}

Describe 'New-DauDitErrorFinding' {
    It 'classifies "<Message>" as <RuleId>' -ForEach @(
        @{ Message = 'SSH to x failed: daudit@x: Permission denied (publickey).'; RuleId = 'ERR-ACCESS-DENIED' }
        @{ Message = 'Access is denied.'; RuleId = 'ERR-ACCESS-DENIED' }
        @{ Message = 'SSH to x failed: ssh: connect to host x port 22: Connection timed out'; RuleId = 'ERR-TIMEOUT' }
        @{ Message = 'SSH to x failed: Connection refused'; RuleId = 'ERR-UNREACHABLE' }
        @{ Message = 'WinRM cannot complete the operation.'; RuleId = 'ERR-UNREACHABLE' }
        @{ Message = 'something odd'; RuleId = 'ERR-SCANNER-FAILED' }
    ) {
        $f = InModuleScope DauDit -Parameters @{ M = $Message } {
            try { throw $M } catch { New-DauDitErrorFinding -ComputerName 'h' -Protocol SMB -ErrorRecord $_ }
        }
        $f.RuleId | Should -Be $RuleId
        $f.Category | Should -Be 'Error'
        $f.Severity | Should -Be 'Info'
    }
}
