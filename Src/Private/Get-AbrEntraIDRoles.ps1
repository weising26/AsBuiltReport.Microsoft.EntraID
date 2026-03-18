function Get-AbrEntraIDRoles {
    [CmdletBinding()]
    param (
        [Parameter(Position = 0, Mandatory)]
        [string]$TenantId
    )

    begin {
        Write-PScriboMessage -Message "Collecting Entra ID Role Assignments for tenant $TenantId."
        Show-AbrDebugExecutionTime -Start -TitleMessage 'Directory Roles'
    }

    process {
        Section -Style Heading2 'Directory Roles' {
            Paragraph "The following section documents the Entra ID directory role assignments for tenant $TenantId, including ACSC Essential Eight Maturity Level compliance checks."
            BlankLine

            try {
                Write-Host "    - Retrieving active directory role assignments..."
                $RoleAssignments = Get-MgRoleManagementDirectoryRoleAssignment -All `
                    -ExpandProperty RoleDefinition `
                    -ErrorAction Stop

                # Resolve each principal using typed endpoints (typed calls return consistent
                # displayName/UPN unlike Get-MgDirectoryObject AdditionalProperties)
                $script:PrincipalCache = @{}
                foreach ($Assignment in $RoleAssignments) {
                    $pid = $Assignment.PrincipalId
                    if ($script:PrincipalCache.ContainsKey($pid)) { continue }
                    $resolved = $null
                    # Try User
                    try {
                        $U = Get-MgUser -UserId $pid -Property 'id,displayName,userPrincipalName,accountEnabled,assignedLicenses,mail' -ErrorAction SilentlyContinue
                        if ($U) {
                            $resolved = [pscustomobject]@{
                                Kind       = 'User'
                                DisplayName= $U.DisplayName
                                UPN        = $U.UserPrincipalName
                                Enabled    = $U.AccountEnabled
                                Licensed   = ($U.AssignedLicenses.Count -gt 0)
                                HasMailbox = ($null -ne $U.Mail -and $U.Mail -ne '')
                                Mail       = $U.Mail
                            }
                        }
                    } catch {}
                    if (-not $resolved) {
                        # Try Service Principal
                        try {
                            $SP = Get-MgServicePrincipal -ServicePrincipalId $pid -Property 'id,displayName,appId' -ErrorAction SilentlyContinue
                            if ($SP) {
                                $resolved = [pscustomobject]@{
                                    Kind       = 'Service Principal'
                                    DisplayName= $SP.DisplayName
                                    UPN        = "AppId: $($SP.AppId)"
                                    Enabled    = $true
                                    Licensed   = $false
                                    HasMailbox = $false
                                    Mail       = '--'
                                }
                            }
                        } catch {}
                    }
                    if (-not $resolved) {
                        # Try Group
                        try {
                            $G = Get-MgGroup -GroupId $pid -Property 'id,displayName,mail' -ErrorAction SilentlyContinue
                            if ($G) {
                                $resolved = [pscustomobject]@{
                                    Kind       = 'Group'
                                    DisplayName= $G.DisplayName
                                    UPN        = if ($G.Mail) { $G.Mail } else { '--' }
                                    Enabled    = $true
                                    Licensed   = $false
                                    HasMailbox = $false
                                    Mail       = '--'
                                }
                            }
                        } catch {}
                    }
                    if (-not $resolved) {
                        $resolved = [pscustomobject]@{
                            Kind       = 'Unknown/Foreign'
                            DisplayName= "Unknown ($pid)"
                            UPN        = '--'
                            Enabled    = $null
                            Licensed   = $false
                            HasMailbox = $false
                            Mail       = '--'
                        }
                    }
                    $script:PrincipalCache[$pid] = $resolved
                }

                if ($RoleAssignments) {

                    $PrivilegedRoles = @(
                        'Global Administrator','Privileged Role Administrator','Security Administrator',
                        'Exchange Administrator','SharePoint Administrator','Conditional Access Administrator',
                        'Authentication Administrator','Helpdesk Administrator','User Administrator',
                        'Application Administrator','Cloud Application Administrator',
                        'Billing Administrator','Password Administrator'
                    )

                    # --- Summary ---
                    $UniqueRoles      = ($RoleAssignments | Select-Object -ExpandProperty RoleDefinition | Select-Object -ExpandProperty DisplayName -Unique | Measure-Object).Count
                    $UniquePrincipals = ($RoleAssignments | Select-Object -ExpandProperty PrincipalId -Unique | Measure-Object).Count
                    $PrivAssignments  = @($RoleAssignments | Where-Object { $PrivilegedRoles -contains $_.RoleDefinition.DisplayName }).Count
                    $GACount          = @($RoleAssignments | Where-Object { $_.RoleDefinition.DisplayName -eq 'Global Administrator' }).Count

                    $RoleSumObj = [System.Collections.ArrayList]::new()
                    $roleSumInObj = [ordered] @{
                        'Total Role Assignments'       = @($RoleAssignments).Count
                        'Unique Roles Assigned'        = $UniqueRoles
                        'Unique Principals with Roles' = $UniquePrincipals
                        'Privileged Role Assignments'  = $PrivAssignments
                        'Global Administrators'        = $GACount
                    }
                    $RoleSumObj.Add([pscustomobject]$roleSumInObj) | Out-Null
                    $null = (& {
                        if ($HealthCheck.EntraID.Roles) {
                            $null = ($RoleSumObj | Where-Object { [int]$_.'Global Administrators' -gt 5 }        | Set-Style -Style Critical | Out-Null)
                            $null = ($RoleSumObj | Where-Object { [int]$_.'Privileged Role Assignments' -gt 10 } | Set-Style -Style Warning  | Out-Null)
                        }
                    })
                    $RoleSumTableParams = @{ Name = "Role Assignment Summary - $TenantId"; List = $true; ColumnWidths = 55, 45 }
                    if ($Report.ShowTableCaptions) { $RoleSumTableParams['Caption'] = "- $($RoleSumTableParams.Name)" }
                    $RoleSumObj | Table @RoleSumTableParams

                    # --- All Role Assignments ---
                    $RoleObj = [System.Collections.ArrayList]::new()
                    foreach ($Assignment in ($RoleAssignments | Sort-Object { $_.RoleDefinition.DisplayName })) {
                        try {
                            $RoleName = $Assignment.RoleDefinition.DisplayName
                            $IsPriv   = $PrivilegedRoles -contains $RoleName
                            $P        = $script:PrincipalCache[$Assignment.PrincipalId]
                            $roleInObj = [ordered] @{
                                'Role Name'       = $RoleName
                                'Privileged'      = if ($IsPriv) { 'Yes' } else { 'No' }
                                'Principal Name'  = if ($P) { $P.DisplayName } else { $Assignment.PrincipalId }
                                'Principal UPN'   = if ($P) { $P.UPN }         else { '--' }
                                'Principal Type'  = if ($P) { $P.Kind }        else { 'Unknown' }
                                'Directory Scope' = if ($Assignment.DirectoryScopeId -and $Assignment.DirectoryScopeId -ne '/') { $Assignment.DirectoryScopeId } else { 'Tenant-wide (/)' }
                            }
                            $RoleObj.Add([pscustomobject](ConvertTo-HashToYN $roleInObj)) | Out-Null
                        } catch {
                            Write-PScriboMessage -IsWarning -Message "Role assignment processing: $($_.Exception.Message)"
                        }
                    }
                    $null = (& {
                        if ($HealthCheck.EntraID.Roles) {
                            $null = ($RoleObj | Where-Object { $_.'Privileged' -eq 'Yes' }                     | Set-Style -Style Warning  | Out-Null)
                            $null = ($RoleObj | Where-Object { $_.'Role Name'  -eq 'Global Administrator' }    | Set-Style -Style Critical | Out-Null)
                        }
                    })
                    $RoleTableParams = @{ Name = "Directory Role Assignments - $TenantId"; List = $false; ColumnWidths = 22, 10, 20, 22, 14, 12 }
                    if ($Report.ShowTableCaptions) { $RoleTableParams['Caption'] = "- $($RoleTableParams.Name)" }
                    $RoleObj | Table @RoleTableParams
                    $null = ($script:ExcelSheets['Role Assignments'] = $RoleObj)

                    # --- Global Admins + ACSC E8 ---
                    if ($InfoLevel.Roles -ge 1) {
                        $GlobalAdmins = @($RoleAssignments | Where-Object { $_.RoleDefinition.DisplayName -eq 'Global Administrator' })
                        if ($GlobalAdmins.Count -gt 0) {
                            Section -Style Heading3 'Global Administrators' {
                                Paragraph "The following $($GlobalAdmins.Count) principal(s) hold the Global Administrator role in tenant $TenantId."
                                BlankLine
                                Paragraph "ACSC Essential Eight: GA accounts must be dedicated cloud-only accounts with no licence, no mailbox, and must not be used for daily activity. Maximum 5 Global Administrators recommended."
                                BlankLine

                                $GAObj = [System.Collections.ArrayList]::new()
                                foreach ($GA in ($GlobalAdmins | Sort-Object { ($script:PrincipalCache[$_.PrincipalId]).DisplayName })) {
                                    $P = $script:PrincipalCache[$GA.PrincipalId]
                                    $HasLicence = if ($P) { $P.Licensed }   else { $false }
                                    $HasMailbox = if ($P) { $P.HasMailbox } else { $false }
                                    $AccEnabled = if ($P) { $P.Enabled }    else { $null }
                                    $gaInObj = [ordered] @{
                                        'Display Name'          = if ($P) { $P.DisplayName } else { "Unknown ($($GA.PrincipalId))" }
                                        'UPN'                   = if ($P) { $P.UPN }         else { '--' }
                                        'Principal Type'        = if ($P) { $P.Kind }        else { 'Unknown' }
                                        'Account Enabled'       = if ($null -ne $AccEnabled) { $AccEnabled } else { '--' }
                                        'Licence (E8: None)'    = if ($HasLicence)  { '[FAIL] Has licence'   } else { '[OK] No licence' }
                                        'Mailbox (E8: None)'    = if ($HasMailbox)  { '[FAIL] Has mailbox'   } else { '[OK] No mailbox' }
                                    }
                                    $GAObj.Add([pscustomobject](ConvertTo-HashToYN $gaInObj)) | Out-Null
                                }
                                $null = (& {
                                    if ($HealthCheck.EntraID.Roles) {
                                        if ($GlobalAdmins.Count -gt 5)     { $null = ($GAObj | Set-Style -Style Critical | Out-Null) }
                                        elseif ($GlobalAdmins.Count -gt 2) { $null = ($GAObj | Set-Style -Style Warning  | Out-Null) }
                                        $null = ($GAObj | Where-Object { $_.'Licence (E8: None)' -like '*FAIL*' } | Set-Style -Style Critical | Out-Null)
                                        $null = ($GAObj | Where-Object { $_.'Mailbox (E8: None)'  -like '*FAIL*' } | Set-Style -Style Critical | Out-Null)
                                    }
                                })
                                $GATableParams = @{ Name = "Global Administrators - $TenantId"; List = $false; ColumnWidths = 18, 22, 13, 11, 18, 18 }
                                if ($Report.ShowTableCaptions) { $GATableParams['Caption'] = "- $($GATableParams.Name)" }
                                $GAObj | Table @GATableParams
                                $null = ($script:ExcelSheets['Global Admins'] = $GAObj)

                                # ACSC E8 Assessment table
                                BlankLine
                                Paragraph "ACSC Essential Eight Maturity Level Assessment -- Global Administrator Accounts:"
                                BlankLine

                                $GALicensed = @($GAObj | Where-Object { $_.'Licence (E8: None)' -like '*FAIL*' }).Count
                                $GAMailbox  = @($GAObj | Where-Object { $_.'Mailbox (E8: None)'  -like '*FAIL*' }).Count
                                $GANonUser  = @($GlobalAdmins | Where-Object { ($script:PrincipalCache[$_.PrincipalId]).Kind -ne 'User' }).Count

                                $E8Checks = @(
                                    [pscustomobject]@{ 'ML' = 'ML1'; 'Control' = 'GA count <= 5';                       'Status' = if ($GlobalAdmins.Count -le 5) {'[OK]'} else {'[FAIL]'}; 'Detail' = "$($GlobalAdmins.Count) GA(s) assigned. $(if($GlobalAdmins.Count -gt 5){'Reduce to 5 or fewer.'} else {'Compliant.'})"}
                                    [pscustomobject]@{ 'ML' = 'ML1'; 'Control' = 'GA accounts are cloud-only';          'Status' = '[INFO]'; 'Detail' = 'Verify GA accounts have OnPremisesSyncEnabled = false (cloud-only, not AD-synced)'}
                                    [pscustomobject]@{ 'ML' = 'ML2'; 'Control' = 'GA accounts have no licence';         'Status' = if ($GALicensed -eq 0) {'[OK]'} else {'[FAIL]'}; 'Detail' = if ($GALicensed -eq 0) {'No GA accounts have licences.'} else {"$GALicensed GA account(s) have licences -- remove all licences from dedicated admin accounts."}}
                                    [pscustomobject]@{ 'ML' = 'ML2'; 'Control' = 'GA accounts have no mailbox';         'Status' = if ($GAMailbox -eq 0)  {'[OK]'} else {'[FAIL]'}; 'Detail' = if ($GAMailbox -eq 0)  {'No GA accounts have mailboxes.'} else {"$GAMailbox GA account(s) have mailboxes -- dedicated admin accounts must not receive email."}}
                                    [pscustomobject]@{ 'ML' = 'ML2'; 'Control' = 'GA assignments are user objects only';'Status' = if ($GANonUser -eq 0) {'[OK]'} else {'[WARN]'}; 'Detail' = if ($GANonUser -eq 0) {'All GAs are user accounts.'} else {"$GANonUser non-user principal(s) hold GA role."}}
                                    [pscustomobject]@{ 'ML' = 'ML3'; 'Control' = 'GA use phishing-resistant MFA';       'Status' = '[INFO]'; 'Detail' = 'Verify via Conditional Access policy targeting admin roles enforcing FIDO2, CBA, or Windows Hello for Business'}
                                    [pscustomobject]@{ 'ML' = 'ML3'; 'Control' = 'GA are separate accounts';            'Status' = '[INFO]'; 'Detail' = 'Verify GA UPNs are dedicated admin accounts (e.g. admin@domain, adm-user@domain) not shared with daily-use accounts'}
                                    [pscustomobject]@{ 'ML' = 'ML3'; 'Control' = 'GA access is PIM-gated (JIT)';        'Status' = '[INFO]'; 'Detail' = 'Best practice: GA role should require PIM activation (just-in-time) rather than permanent assignment'}
                                )
                                New-AbrE8AssessmentTable -Checks $E8Checks -Name 'GA Assessment' -TenantId $TenantId
                                $null = ($script:ExcelSheets['E8 GA Assessment'] = $E8Checks)

                                if ($script:IncludeCISBaseline) {
                                    BlankLine
                                    Paragraph "CIS Microsoft 365 Foundations Benchmark Assessment -- Global Administrator Accounts:"
                                    BlankLine
                                    $CISGAChecks = @(
                                        [pscustomobject]@{ 'CISControl' = '1.1.3'; 'Level' = 'L1'; 'Status' = if ($GlobalAdmins.Count -ge 2 -and $GlobalAdmins.Count -le 5) {'[OK]'} elseif ($GlobalAdmins.Count -gt 5) {'[FAIL]'} else {'[WARN]'}; 'Detail' = "Ensure between 2 and 5 Global Administrators are designated. Currently $($GlobalAdmins.Count) assigned." }
                                        [pscustomobject]@{ 'CISControl' = '1.1.4'; 'Level' = 'L1'; 'Status' = if ($GALicensed -eq 0) {'[OK]'} else {'[FAIL]'}; 'Detail' = "Ensure GA accounts have no product licences. $GALicensed GA account(s) currently have licences." }
                                        [pscustomobject]@{ 'CISControl' = '1.1.5'; 'Level' = 'L1'; 'Status' = if ($GAMailbox -eq 0) {'[OK]'} else {'[FAIL]'}; 'Detail' = "Ensure GA accounts have no mailboxes. $GAMailbox GA account(s) currently have a mailbox." }
                                        [pscustomobject]@{ 'CISControl' = '1.1.6'; 'Level' = 'L2'; 'Status' = '[INFO]'; 'Detail' = "Ensure GA accounts are cloud-only (OnPremisesSyncEnabled = false). Verify manually." }
                                        [pscustomobject]@{ 'CISControl' = '1.1.7'; 'Level' = 'L2'; 'Status' = if ($GANonUser -eq 0) {'[OK]'} else {'[FAIL]'}; 'Detail' = "Ensure only user objects hold the GA role. $GANonUser non-user principal(s) currently hold GA." }
                                    )
                                    New-AbrCISAssessmentTable -Checks $CISGAChecks -Name 'Global Administrators' -TenantId $TenantId
                                    $null = ($script:ExcelSheets['CIS GA Assessment'] = $CISGAChecks)
                                }
                            }
                        }
                    }

                    # --- PIM Eligible (InfoLevel 2 only) ---
                    if ($InfoLevel.Roles -ge 2) {
                    try {
                        Write-Host "    - Retrieving PIM eligible role assignments..."
                        $PIMEligible = Get-MgRoleManagementDirectoryRoleEligibilitySchedule -All `
                            -ExpandProperty RoleDefinition -ErrorAction SilentlyContinue

                        if ($PIMEligible) {
                            foreach ($Elig in $PIMEligible) {
                                $pid = $Elig.PrincipalId
                                if (-not $script:PrincipalCache.ContainsKey($pid)) {
                                    try {
                                        $U = Get-MgUser -UserId $pid -Property 'id,displayName,userPrincipalName' -ErrorAction SilentlyContinue
                                        if ($U) { $script:PrincipalCache[$pid] = [pscustomobject]@{ Kind='User'; DisplayName=$U.DisplayName; UPN=$U.UserPrincipalName } }
                                    } catch {}
                                }
                            }
                        }

                        if ($PIMEligible -and @($PIMEligible).Count -gt 0) {
                            Section -Style Heading3 'PIM Eligible Role Assignments' {
                                Paragraph "The following principals have PIM-eligible (just-in-time) role assignments in tenant $TenantId. PIM is an ACSC Essential Eight ML3 control -- all privileged access should be time-bound and require activation."
                                BlankLine
                                $PimObj = [System.Collections.ArrayList]::new()
                                foreach ($Elig in ($PIMEligible | Sort-Object { $_.RoleDefinition.DisplayName })) {
                                    $P = $script:PrincipalCache[$Elig.PrincipalId]
                                    $pimInObj = [ordered] @{
                                        'Role Name'      = $Elig.RoleDefinition.DisplayName
                                        'Principal Name' = if ($P) { $P.DisplayName } else { $Elig.PrincipalId }
                                        'Principal UPN'  = if ($P -and $P.UPN) { $P.UPN } else { '--' }
                                        'Schedule Start' = if ($Elig.ScheduleInfo.StartDateTime)          { ($Elig.ScheduleInfo.StartDateTime).ToString('yyyy-MM-dd') }          else { '--' }
                                        'Schedule End'   = if ($Elig.ScheduleInfo.Expiration.EndDateTime) { ($Elig.ScheduleInfo.Expiration.EndDateTime).ToString('yyyy-MM-dd') } else { 'No Expiry' }
                                        'Status'         = $Elig.Status
                                    }
                                    $PimObj.Add([pscustomobject]$pimInObj) | Out-Null
                                }
                                $PimTableParams = @{ Name = "PIM Eligible Assignments - $TenantId"; List = $false; ColumnWidths = 22, 20, 24, 12, 12, 10 }
                                if ($Report.ShowTableCaptions) { $PimTableParams['Caption'] = "- $($PimTableParams.Name)" }
                                $PimObj | Table @PimTableParams
                                $null = ($script:ExcelSheets['PIM Eligible'] = $PimObj)
                            }
                        }
                    } catch {
                        Write-AbrSectionError -Section 'PIM Eligible Assignments' -Message "$($_.Exception.Message)"
                    }
                    } # end InfoLevel.Roles -ge 2

                } else {
                    Paragraph "No directory role assignments found in tenant $TenantId."
                }

            } catch {
                Write-AbrSectionError -Section 'Directory Roles section' -Message "$($_.Exception.Message)"
            }
        } # end Section Directory Roles
    }

    end {
        Show-AbrDebugExecutionTime -End -TitleMessage 'Directory Roles'
    }
}
