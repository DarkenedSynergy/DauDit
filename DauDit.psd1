@{
    RootModule           = 'DauDit.psm1'
    ModuleVersion        = '0.3.0'
    GUID                 = '6b0e2d4a-3f7c-4c1e-9a55-1d7e2c8b9f10'
    Author               = 'Aidan De Greef'
    Description          = 'DauDit: audits Windows, Samba and NFS file shares: who can access what, and what sensitive data is in them. Read-only.'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FunctionsToExport    = @('Invoke-DauDitScan')
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
    PrivateData          = @{ PSData = @{ Tags = @('Audit', 'FileShare', 'SMB', 'NFS', 'Samba', 'GDPR')} }
}
