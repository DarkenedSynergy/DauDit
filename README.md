# DauDit

DauDit audits file shares (Windows SMB, Samba and NFS): **who can access what, and what sensitive data is in it**.
It is read-only and runs on Windows PowerShell 5.1 and PowerShell 7.


## Quick start

```powershell
Import-Module .\DauDit\DauDit.psd1
Copy-Item .\DauDit\Examples\daudit.config.json .\my.config.json   # edit IP ranges, exceptions, report folder
Invoke-DauDitScan -ConfigPath .\my.config.json -Verbose
Get-Help Invoke-DauDitScan -Full
```

The scan returns every finding to the pipeline and writes the report to `report.outputPath`:

- `daudit-report-<date>-<time>.html`: summary per severity, risks, who can access what (with the real AD users), errors,
  accepted exceptions, hosts found. Found values are masked.
- `daudit-report-<date>-<time>.csv`: every finding as one row, most severe first (separator of your Windows language, UTF-8).

Only the account that ran the scan (plus SYSTEM and Administrators) can read the report files.
Example output from a real scan of a test Samba server: [Examples/sample-report-lab-run.html](Examples/sample-report-lab-run.html).

```powershell
# Only the serious ones, on screen
Invoke-DauDitScan -ConfigPath .\my.config.json | Where-Object Severity -in 'Critical', 'High' | Format-Table
```

## Config in short

| Section | What it sets |
| --- | --- |
| `targets` | `ipRanges` (IP, CIDR or range), `excludeHosts` |
| `discovery` | ports (445, 2049, 22), `timeoutMs` per port, `throttleLimit` (threads) |
| `scanners` | `throttleLimit`, `hostTimeoutSeconds`, and per scanner `enabled` + SSH user/key or AD options |
| `content` | extensions, max file size, depth, `excludePaths`, `shareTimeoutSeconds` |
| `detectors` | per detector `enabled`; password patterns; personal email domains |
| `exceptions` | accepted findings: `ruleId` + `reason`, optional `computerName`, `share`, `path`, `principal` (wildcards allowed) |
| `report` | `outputPath`, `formats` (`Html`, `Csv`) |
| `logging` | `path`, `level` (`Info`, `Warning`, `Error`) |

## Tests and analysis

```powershell
Invoke-Pester .\DauDit\Tests -Output Detailed    # Pester 5
# PSScriptAnalyzer: see HOW-IT-WORKS.md section 24 for the exact commands and settings files
```

## Structure

| Folder | Contents |
| --- | --- |
| `Public/` | `Invoke-DauDitScan`, the one exported command |
| `Private/` | Config import, finding and share records, masking, IP ranges, RunspacePool helper, port scan, host scan job, SSH wrapper, AD expansion, content scan, exceptions, report file rights, logging |
| `Detectors/` | One file per detector (IBAN, rijksregisternummer, password, personal email). Add a file to add a detector. |
| `Scanners/` | One file per scanner (Windows, Samba, NFS). Add a file to add a scanner. |
| `Report/` | HTML and CSV report |
| `Tests/` | Pester 5 tests with fake data; `Samples/` has real-format testparm/exportfs output |
| `Examples/` | Example config, the config and output of the real test scan |
| `CI/` | GitHub Actions workflow (extra #6, never run): Pester + PSScriptAnalyzer on Windows PowerShell 5.1 and PowerShell 7 |
| `Experiments/` | Tool comparisons from the proposal (RunspacePool vs -Parallel, own scan vs Nmap, password detector vs gitleaks) and the split content scan, results in `RESULTS.md` |
