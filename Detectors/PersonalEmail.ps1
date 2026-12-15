# Detector: private e-mail addresses (gmail, hotmail, ...). Domains come from the config.

[pscustomobject]@{
    PSTypeName = 'DauDit.Detector'
    Name       = 'PersonalEmail'
    RuleId     = 'CONTENT-PERSONAL-EMAIL'
    Severity   = 'Low'
    Pattern    = $null   # built from config: detectors.personalEmail.domains
    ConfigKey  = 'domains'
    Test       = { param([string]$Match) $true }
    Mask       = {
        param([string]$Match)
        $local, $domain = $Match -split '@', 2
        $local.Substring(0, 1) + '***@' + $domain
    }
}
