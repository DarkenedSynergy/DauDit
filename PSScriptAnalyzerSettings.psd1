# Run: Invoke-ScriptAnalyzer -Path .\DauDit -Recurse -Settings .\DauDit\PSScriptAnalyzerSettings.psd1
# Every excluded rule has a reason. All other default rules stay on.
@{
    Severity     = @('Error', 'Warning', 'Information')
    ExcludeRules = @(
        # New-DauDitFinding, New-DauDitShare, New-DauDitErrorFinding and New/Remove-DauDitCimSession only build objects in
        # memory or open/close a read-only CIM session. They change nothing on any system, so -WhatIf would mean nothing.
        'PSUseShouldProcessForStateChangingFunctions'
        # Plug-in contract: every scanner's Applies/Scan scriptblock and every detector's Test/Mask has the same
        # parameters, also when one plug-in doesn't need all of them. The rule also misses parameters that are
        # used inside a nested scriptblock (NameProperty in Invoke-DauDitParallel).
        'PSReviewUnusedParameter'
    )
    Rules        = @{
        # Check that the code only uses commands and types that exist in Windows PowerShell 5.1 and PowerShell 7.
        PSUseCompatibleSyntax   = @{ Enable = $true; TargetVersions = @('5.1', '7.0') }
        # Commands and .NET types: checked against profiles that ship with PSScriptAnalyzer.
        # win-8_x64_10.0.17763.0 = Windows Server 2019; 5.1 = Windows PowerShell, 7.0.0 = PowerShell 7.
        PSUseCompatibleCommands = @{ Enable = $true; TargetProfiles = @(
                'win-8_x64_10.0.17763.0_5.1.17763.316_x64_4.0.30319.42000_framework'
                'win-8_x64_10.0.17763.0_7.0.0_x64_3.1.2_core') }
        PSUseCompatibleTypes    = @{ Enable = $true; TargetProfiles = @(
                'win-8_x64_10.0.17763.0_5.1.17763.316_x64_4.0.30319.42000_framework'
                'win-8_x64_10.0.17763.0_7.0.0_x64_3.1.2_core') }
    }
}
