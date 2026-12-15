function Invoke-DauDitSsh {
    <#
    .SYNOPSIS
        Runs one command on a Linux host with the OpenSSH client and returns its output and exit code.
    .DESCRIPTION
        All SSH traffic in DauDit goes through this one function, so Pester can mock it
        (the Samba and NFS scanners are tested with sample testparm/exportfs output, without a real server).

        Options and why:
          -i <key>                 key-based login; DauDit never handles SSH passwords
          BatchMode=yes            never ask for a password or host key: a prompt would hang a runspace forever
          ConnectTimeout=10        a dead host fails fast
          ServerAliveInterval=5    a connection that drops mid-command is noticed (3 x 5 s)
        The host key must already be in known_hosts (StrictHostKeyChecking stays at the safe default).
        Exit code 255 means SSH itself failed (connect, key, host key): that throws.
        Any other exit code belongs to the remote command and is returned, so the caller decides.
    .EXAMPLE
        Invoke-DauDitSsh -ComputerName 10.0.0.20 -User daudit -KeyPath ~/.ssh/daudit_ed25519 -Command 'testparm -s'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)][string]$User,
        [Parameter(Mandatory)][string]$KeyPath,
        [Parameter(Mandatory)][string]$Command,
        [ValidateRange(1, 300)][int]$ConnectTimeoutSeconds = 10
    )

    $ssh = Get-Command -Name ssh -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $ssh) { throw 'OpenSSH client (ssh) not found. Install the OpenSSH client feature.' }

    # '~' is expanded here, so the config can use the same path on Windows and Linux.
    if ($KeyPath.StartsWith('~')) { $KeyPath = Join-Path -Path $HOME -ChildPath $KeyPath.Substring(1).TrimStart('/', '\') }
    if (-not (Test-Path -LiteralPath $KeyPath -PathType Leaf)) { throw "SSH key '$KeyPath' not found." }

    $arguments = @(
        '-i', $KeyPath
        '-o', 'BatchMode=yes'
        '-o', "ConnectTimeout=$ConnectTimeoutSeconds"
        '-o', 'ServerAliveInterval=5'
        '-o', 'ServerAliveCountMax=3'
        '-l', $User
        $ComputerName
        $Command
    )

    # 2>&1 merges stderr into the output as ErrorRecord objects. In Windows PowerShell 5.1 those would become
    # terminating errors if the caller uses -ErrorAction Stop, so this function keeps the preference at Continue.
    $ErrorActionPreference = 'Continue'
    $all = & $ssh.Source @arguments 2>&1
    $exitCode = $LASTEXITCODE

    $stdout = @($all | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] } | ForEach-Object { "$_" })
    $stderr = (@($all | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { "$_" }) -join ' ').Trim()

    if ($exitCode -eq 255) { throw "SSH to $ComputerName failed: $stderr" }

    [pscustomobject]@{
        ExitCode = $exitCode
        Output   = $stdout
        Error    = $stderr
    }
}
