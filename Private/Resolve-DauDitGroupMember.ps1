function ConvertTo-DauDitLdapFilterValue {
    <#
    .SYNOPSIS
        Escapes a value for use inside an LDAP filter (RFC 4515), so a name with ( ) * or \ can't break the query.
    .EXAMPLE
        ConvertTo-DauDitLdapFilterValue 'Sales (EU)'    # Sales \28EU\29
    #>
    [OutputType([string])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Value)
    # Backslash first, otherwise the backslashes added by the other replacements would be escaped again.
    $Value.Replace('\', '\5c').Replace('*', '\2a').Replace('(', '\28').Replace(')', '\29').Replace([string][char]0, '\00')
}

function Get-DauDitAdObject {
    <#
    .SYNOPSIS
        Thin ADSI wrapper: runs one LDAP query against the current domain. Mocked in the Pester tests.
    .DESCRIPTION
        [adsisearcher] is the PowerShell shortcut for System.DirectoryServices.DirectorySearcher.
        It is built into Windows, so no RSAT / ActiveDirectory module is needed (proposal tool table).
        Known limit: AD returns at most 1500 values of 'member' per query (range retrieval); bigger groups are cut off.
        Source: https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.directorysearcher
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$LdapFilter)

    $searcher = [adsisearcher]$LdapFilter
    $searcher.PageSize = 1000
    [void]$searcher.PropertiesToLoad.AddRange([string[]]@('samaccountname', 'distinguishedname', 'objectclass', 'member'))
    $results = $searcher.FindAll()
    try {
        foreach ($result in $results) {
            $p = $result.Properties
            [pscustomobject]@{
                SamAccountName    = [string]($p['samaccountname'] | Select-Object -First 1)
                DistinguishedName = [string]($p['distinguishedname'] | Select-Object -First 1)
                IsGroup           = @($p['objectclass']) -contains 'group'
                Members           = @($p['member'])
            }
        }
    }
    finally { $results.Dispose() }   # FindAll() holds unmanaged resources
}

function Expand-DauDitAdGroup {
    <#
    .SYNOPSIS
        Recursive part of Resolve-DauDitGroupMember: adds every user under one group to $Users.
    .DESCRIPTION
        $Visited remembers every group already expanded. When group A is in B and B is in A (a loop),
        the second visit stops immediately, so the recursion always ends. MaxDepth is a second safety net.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Group,
        [Parameter(Mandatory)][int]$Depth,
        [Parameter(Mandatory)][int]$MaxDepth,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.HashSet[string]]$Users,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.HashSet[string]]$Visited,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Notes
    )

    if (-not $Visited.Add($Group.DistinguishedName)) { return }   # Add() returns $false when it was already there
    if ($Depth -gt $MaxDepth) { $Notes.Add("Stopped at depth $MaxDepth in group '$($Group.SamAccountName)'."); return }

    foreach ($memberDn in $Group.Members) {
        $filter = '(distinguishedName={0})' -f (ConvertTo-DauDitLdapFilterValue -Value $memberDn)
        $member = Get-DauDitAdObject -LdapFilter $filter | Select-Object -First 1
        if (-not $member) { $Notes.Add("Member not found in AD: $memberDn"); continue }

        if ($member.IsGroup) {
            Expand-DauDitAdGroup -Group $member -Depth ($Depth + 1) -MaxDepth $MaxDepth -Users $Users -Visited $Visited -Notes $Notes
        }
        elseif ($member.SamAccountName) { [void]$Users.Add($member.SamAccountName) }
        else { [void]$Users.Add($member.DistinguishedName) }   # e.g. a foreign security principal from another domain
    }
}

function Resolve-DauDitGroupMember {
    <#
    .SYNOPSIS
        Expands an AD principal (DOMAIN\name) to the real user accounts behind it, through nested groups.
    .DESCRIPTION
        A user returns itself. A group returns every user in it, at any depth.
        Built-in principals (Everyone, BUILTIN\..., NT AUTHORITY\...) are not AD objects and are skipped by the caller.
        Alternative considered: the LDAP_MATCHING_RULE_IN_CHAIN filter (1.2.840.113556.1.4.1941) lets the domain
        controller do the recursion in one query. The manual recursion is kept because it shows the depth limit
        and the loop protection explicitly, and it reports where it stopped.
    .EXAMPLE
        Resolve-DauDitGroupMember -Principal 'CORP\Finance' -MaxDepth 10
    #>
    [CmdletBinding()]
    [OutputType('DauDit.GroupExpansion')]
    param(
        [Parameter(Mandatory)][string]$Principal,
        [ValidateRange(1, 100)][int]$MaxDepth = 10
    )

    $name = ($Principal -split '\\')[-1]
    $users = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $visited = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $notes = [System.Collections.Generic.List[string]]::new()

    $filter = '(sAMAccountName={0})' -f (ConvertTo-DauDitLdapFilterValue -Value $name)
    $object = Get-DauDitAdObject -LdapFilter $filter | Select-Object -First 1

    if (-not $object) { $notes.Add("'$Principal' not found in AD (local account?).") }
    elseif ($object.IsGroup) {
        Expand-DauDitAdGroup -Group $object -Depth 1 -MaxDepth $MaxDepth -Users $users -Visited $visited -Notes $notes
    }
    else { [void]$users.Add($object.SamAccountName) }

    [pscustomobject]@{
        PSTypeName = 'DauDit.GroupExpansion'
        Principal  = $Principal
        Users      = @($users | Sort-Object)
        Notes      = @($notes)
    }
}

function Test-DauDitAdPrincipal {
    <#
    .SYNOPSIS
        $true for DOMAIN\name principals that can live in AD.
    .DESCRIPTION
        Built-in and well-known ones (BUILTIN, NT AUTHORITY, ... also the Dutch names) can't be looked up in AD,
        and a bare SID has no name because the account was deleted (an orphan).
    .EXAMPLE
        Test-DauDitAdPrincipal -Principal 'CORP\Finance'   # True
    #>
    [OutputType([bool])]
    param([Parameter(Mandatory)][string]$Principal)
    if ($Principal -notmatch '^(?<domain>[^\\]+)\\(?<name>.+)$') { return $false }
    $Matches.domain -notin 'BUILTIN', 'NT AUTHORITY', 'NT SERVICE', 'APPLICATION PACKAGE AUTHORITY', 'INGEBOUWD', 'NT-INSTANTIE'
}
