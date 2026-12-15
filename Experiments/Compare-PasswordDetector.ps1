# Proposal, "Wat ik ga testen": my password detector versus gitleaks.
# Writes a labelled set of fake files to a temp folder, runs both tools on it and compares per line.
# Needs the gitleaks binary (https://github.com/gitleaks/gitleaks/releases).
#   pwsh -File .\Experiments\Compare-PasswordDetector.ps1 -Gitleaks C:\tools\gitleaks.exe
[CmdletBinding()]
param([string]$Gitleaks = 'gitleaks')

$module = Import-Module (Join-Path $PSScriptRoot '..\DauDit.psd1') -Force -PassThru
$config = Get-Content (Join-Path $PSScriptRoot '..\Examples\daudit.config.json') -Raw | ConvertFrom-Json
foreach ($name in 'iban', 'rrn', 'personalEmail') { $config.detectors.$name.enabled = $false }   # password only

# Label per line: P = a stored password (should be found), N = not a secret (should NOT be found),
# S = another kind of secret (API key/token: not a "password", but nice to find). All values are fake.
# Hashtables (L = label, T = text), not @('P', '...'): arrays inside @( ) would be flattened into one list.
$corpus = [ordered]@{
    'app.config'    = @(
        @{ L = 'P'; T = '<add key="DbPassword" value="Zomer2026!x"/>' }
        @{ L = 'P'; T = '<add name="Main" connectionString="Server=sql01;User Id=app;Password=Qw3rty!2026;" />' }
        @{ L = 'N'; T = '<add key="PasswordMinLength" value="12"/>' }
        @{ L = 'N'; T = '<add key="RequirePassword" value="true"/>' }
    )
    'deploy.ps1'    = @(
        @{ L = 'P'; T = '$cred = ConvertTo-SecureString ''Winter2026!'' -AsPlainText -Force' }
        @{ L = 'P'; T = '$adminPassword = "S3cr3t-Adm1n"' }
        @{ L = 'N'; T = '$password = Read-Host -AsSecureString' }
        @{ L = 'N'; T = '$pwd = Get-Location' }
        @{ L = 'N'; T = '$Password = $env:DEPLOY_PASSWORD' }
        @{ L = 'S'; T = '$token = "ghp_R4nd0mF4k3T0k3nV4lu3F0rT3st1ng0123"' }
    )
    'settings.json' = @(
        @{ L = 'P'; T = '  "password": "Hunter2abc",' }
        @{ L = 'P'; T = '  "smtpPassword": "mail-Pa55word",' }
        @{ L = 'N'; T = '  "password": "",' }
        @{ L = 'N'; T = '  "password": "${DB_PASS}",' }
        @{ L = 'N'; T = '  "passwordPolicy": "strong",' }
        @{ L = 'S'; T = '  "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY",' }
    )
    'db.ini'        = @(
        @{ L = 'P'; T = 'password = Lente#2025' }
        @{ L = 'P'; T = 'pwd=Herfst_2024' }
        @{ L = 'N'; T = 'password = changeme' }
        @{ L = 'N'; T = 'password=%DBPASS%' }
        @{ L = 'N'; T = '; set password in the vault, not here' }
    )
    'notes.txt'     = @(
        @{ L = 'P'; T = 'wifi password: Gastennet2026!' }
        @{ L = 'P'; T = 'nieuw wachtwoord voor jan is Welkom123 (eerste login)' }
        @{ L = 'N'; T = 'Login failed: password: incorrect' }
        @{ L = 'N'; T = 'Reset your password at https://intranet/reset' }
        @{ L = 'S'; T = 'api_key=sk_live_51HfAkEkEyF0rT3st1nG0nLy00aBcDeF' }
    )
}

$folder = Join-Path ([System.IO.Path]::GetTempPath()) ("daudit-pwcompare-" + [guid]::NewGuid())
[void](New-Item -ItemType Directory -Path $folder)
$labels = @{}
foreach ($file in $corpus.Keys) {
    $lines = $corpus[$file]
    Set-Content -LiteralPath (Join-Path $folder $file) -Value @($lines | ForEach-Object { $_.T })
    for ($i = 0; $i -lt $lines.Count; $i++) { $labels["$file`:$($i + 1)"] = $lines[$i].L }
}

try {
    # --- DauDit ---
    $dauditHits = @(& $module { param($P, $C) Search-DauDitContent -Path $P -Config $C -ComputerName 'lab' } $folder $config |
            Where-Object Detector -eq 'Password' | ForEach-Object { "$(Split-Path $_.Path -Leaf):$($_.LineNumber)" } | Sort-Object -Unique)

    # --- gitleaks: "dir" scans a folder without git history; report as JSON ---
    $report = Join-Path $folder 'gitleaks.json'
    & $Gitleaks dir $folder --report-format json --report-path $report --no-banner --log-level error --exit-code 0
    $gitleaksHits = @(Get-Content $report -Raw | ConvertFrom-Json | Where-Object { $_.File -notlike '*gitleaks.json' } |
            ForEach-Object { "$(Split-Path $_.File -Leaf):$($_.StartLine)" } | Sort-Object -Unique)

    foreach ($tool in @(@{ Name = 'DauDit'; Hits = $dauditHits }, @{ Name = 'gitleaks'; Hits = $gitleaksHits })) {
        $hits = $tool.Hits
        $p = @($labels.Keys | Where-Object { $labels[$_] -eq 'P' })
        $n = @($labels.Keys | Where-Object { $labels[$_] -eq 'N' })
        $s = @($labels.Keys | Where-Object { $labels[$_] -eq 'S' })
        [pscustomobject]@{
            Tool               = $tool.Name
            PasswordsFound     = "$(@($p | Where-Object { $_ -in $hits }).Count) of $($p.Count)"
            FalseAlarms        = "$(@($n | Where-Object { $_ -in $hits }).Count) of $($n.Count)"
            OtherSecretsFound  = "$(@($s | Where-Object { $_ -in $hits }).Count) of $($s.Count)"
            MissedPasswords    = (@($p | Where-Object { $_ -notin $hits } | Sort-Object) -join ' ')
            FalseAlarmLines    = (@($n | Where-Object { $_ -in $hits } | Sort-Object) -join ' ')
        }
    }
}
finally {
    Remove-Item -LiteralPath $folder -Recurse -Force
}
