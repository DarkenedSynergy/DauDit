# How DauDit works

> Sections 18 to 25 are milestone 3 (13 Dec 2026), Claude assisted with coding.

## Reading order for a code review

Follow the scan from start to end; each step names the file and the section here that explains it.

| # | File | What it does | Section |
| --- | --- | --- | --- |
| 1 | `DauDit.psm1`, `DauDit.psd1` | Loads all files, collects detector and scanner plug-ins | 1, 12 |
| 2 | `Public/Invoke-DauDitScan.ps1` | The one command: the four rounds, exceptions, report | 11, 18, 19, 25 |
| 3 | `Private/Import-DauDitConfig.ps1`, `Get-DauDitSetting.ps1` | Reads and checks the JSON config | 3 |
| 4 | `Private/Expand-DauDitIpRange.ps1` | IP ranges to addresses | 4 |
| 5 | `Private/Invoke-DauDitParallel.ps1` | The RunspacePool, used by every round | 5, 25 |
| 6 | `Private/Find-DauDitHost.ps1` | Round 1: port scan | 6 |
| 7 | `Private/Invoke-DauDitHostScan.ps1`, `Scanners/*.ps1`, `Private/Invoke-DauDitSsh.ps1` | Round 2: Samba, NFS, Windows scanners | 12–15 |
| 8 | `Private/Resolve-DauDitGroupMember.ps1` | Round 3: AD groups to users (ADSI) | 15 |
| 9 | `Private/Get-DauDitContentScanUnit.ps1`, `Search-DauDitContent.ps1`, `Detectors/*.ps1` | Round 4: content scan | 7, 8, 25 |
| 10 | `Private/New-DauDitFinding.ps1`, `New-DauDitErrorFinding.ps1`, `New-DauDitShare.ps1`, `ConvertTo-DauDitMaskedString.ps1` | The records everything produces | 2 |
| 11 | `Private/Find-DauDitException.ps1` | Accepted findings | 18 |
| 12 | `Report/*.ps1`, `Private/Protect-DauDitReportFile.ps1` | HTML and CSV report, file rights | 19, 20 |
| 13 | `Private/Write-DauDitLog.ps1`, `Test-DauDitIsWindows.ps1` | Logging, platform check | 21, 20 |
| 14 | `Tests/*.Tests.ps1` | Pester tests | 9, 16, 23 |

Every function has comment-based help: `Get-Help <name> -Full` inside the module (`& (Get-Module DauDit) { Get-Help Find-DauDitException -Full }`).
