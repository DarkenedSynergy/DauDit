# Settings for the Tests folder: the module settings plus two rules that give false alarms in Pester files.
# Run: Invoke-ScriptAnalyzer -Path .\DauDit\Tests -Settings .\DauDit\Tests\PSScriptAnalyzerSettings.psd1
@{
    Severity     = @('Error', 'Warning', 'Information')
    ExcludeRules = @(
        'PSUseShouldProcessForStateChangingFunctions', 'PSReviewUnusedParameter'   # same reasons as the module settings
        # Tests use fake host names (FS01, nas01) on purpose; they are test data, not real servers.
        'PSAvoidUsingComputerNameHardcoded'
        # Pester: a variable set in BeforeAll and read in It looks "unused" to the analyzer (it doesn't know Pester scopes).
        'PSUseDeclaredVarsMoreThanAssignments'
    )
}
