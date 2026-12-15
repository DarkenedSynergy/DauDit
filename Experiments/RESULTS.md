# Tool comparisons

## 1. RunspacePool vs ForEach-Object -Parallel vs Start-Job

`pwsh -File .\Experiments\Compare-Parallel.ps1` (32 items, 8 threads). Two runs, same picture; second run:

| Method | 32 × 500 ms wait | 32 × no work (start-up cost) |
| --- | --- | --- |
| Sequential `foreach` | 16.04 s | 0.00 s |
| **RunspacePool** (`Invoke-DauDitParallel`, no module import) | **2.39 s** | 0.26 s |
| RunspacePool + DauDit module imported in every runspace | 2.85 s | 0.72 s |
| `ForEach-Object -Parallel` (PS 7 only) | 2.31 s | 0.24 s |
| `Start-Job` (one process per job, no throttle) | 3.11 s | 2.59 s |

What it shows:
- The theoretical best with 8 threads is 32 / 8 × 0.5 s = 2.0 s. RunspacePool and `-Parallel` are both close, and equally fast:
  `-Parallel` is built on runspaces too. **The reason to keep RunspacePool is not speed but that it also works on Windows PowerShell 5.1.**
- `Start-Job` is slower even without a throttle, because each job starts a new PowerShell process (~80 ms each here).
- Importing the module in every runspace costs about 0.5 s per round. That's why the port scan uses `-NoModuleImport`.

## 2. Own port scan vs Nmap

`pwsh -File .\Experiments\Compare-PortScan.ps1 -Range <range>` (ports 22, 445, 2049; 500 ms time-out; 64 threads).
Nmap 7.94: `nmap -n -Pn --open -p 22,445,2049 -T4 --max-rtt-timeout 500ms`.

| Range | Addresses | DauDit | Nmap | Same result? |
| --- | --- | --- | --- | --- |
| 127.0.0.1–127.0.0.254 (loopback, real sshd + smbd, fake 2049 listener) | 254 | 1.47–1.58 s | 0.10–0.11 s | Yes: 509 open ports in both, 0 differences |
| 192.0.2.1–192.0.2.16 (mostly no host: time-outs) | 16 | 1.71 s | 1.60 s | Yes: 2 open ports in both |

What it shows:
- **Same hosts and ports found**, so the own scan is correct on these ranges.
- Nmap is much faster when every port answers at once (loopback): it sends raw packets from one process, DauDit opens a
  full TCP connection per port and pays ~1.4 s for starting 64 runspaces. When addresses don't answer, the time-out decides
  and both are about equal.
- Keep the own scan (no install, works the same everywhere, proposal choice) and use Nmap to check the results, as the proposal says.
  Possible improvement (not done): try the three ports of one host at the same time instead of one after the other.

## 3. Password detector vs gitleaks

`pwsh -File .\Experiments\Compare-PasswordDetector.ps1 -Gitleaks <path to gitleaks>`. gitleaks 8.21.2, `gitleaks dir`, default rules.
The script writes 26 fake lines in 5 files (`.config`, `.ps1`, `.json`, `.ini`, `.txt`), each labelled:
10 stored passwords, 13 non-secrets that look like one (`$pwd = Get-Location`, `password = changeme`, `${DB_PASS}`, ...),
and 3 other secrets (GitHub token, AWS secret key, payment API key).

| Tool | Passwords found | False alarms | Other secrets found |
| --- | --- | --- | --- |
| DauDit password detector | **9 of 10** | 0 of 13 | 0 of 3 |
| gitleaks (default rules) | 0 of 10 | 0 of 13 | 2 of 3 |

What it shows:
- The two tools look for **different things**. gitleaks looks for API keys and tokens with a known format (and skips the AWS
  documentation example key). Plain passwords like `password = Lente#2025` have no format, so gitleaks doesn't report them.
  That fits the proposal ("gitleaks richt zich op secrets in code en dient als referentie").
- DauDit missed one line: free Dutch text `nieuw wachtwoord voor jan is Welkom123`. There is no `key = value`, so no pattern
  matches. Adding Dutch keys (`wachtwoord`, `paswoord`) to `detectors.password.patterns` would catch `wachtwoord: ...`, but not free text.
- Possible extra (not done): a detector for token formats, or run gitleaks next to DauDit.

## 4. Content scan of one big share: one job vs split per top-level folder 

`pwsh -File .\Experiments\Compare-ContentSplit.ps1` (fake share: 8 folders × 1500 small files, 8 threads, 4 CPU cores, two runs).

| Method | Jobs | Time | Content findings |
| --- | --- | --- | --- |
| One job for the whole share (milestone 2) | 1 | 10.3 s / 12.2 s | 24 |
| Split per top-level folder (now) | 9 | 3.9 s / 4.7 s | 24 |

About 2.6× faster here, same findings. On a real network the threads mostly wait for file reads, so more threads help even more;
measure it in the lab.
