function Get-AbrEntraIDIdentityProtection {
    [CmdletBinding()]
    param ([Parameter(Position=0,Mandatory)][string]$TenantId)

    begin {
        Write-PScriboMessage "Collecting Identity Protection data for tenant $TenantId."
        Show-AbrDebugExecutionTime -Start -TitleMessage 'Identity Protection'
    }

    process {
        Section -Style Heading2 'Identity Protection' {
            Paragraph "The following section documents the Microsoft Entra ID Identity Protection configuration for tenant $TenantId, including risky users, risk detections, and risk-based Conditional Access policy coverage."
            BlankLine

            try {
                #region Risk Policy Summary
                Write-Host "    - Retrieving Identity Protection risk policies..."
                $CAPolicies = Get-MgIdentityConditionalAccessPolicy -All -ErrorAction SilentlyContinue

                # Detect sign-in risk CA policies
                $SignInRiskPolicies = @($CAPolicies | Where-Object {
                    $_.Conditions.SignInRiskLevels.Count -gt 0 -and $_.State -eq 'enabled'
                })
                # Detect user risk CA policies
                $UserRiskPolicies = @($CAPolicies | Where-Object {
                    $_.Conditions.UserRiskLevels.Count -gt 0 -and $_.State -eq 'enabled'
                })

                $RiskPolicySumObj = [System.Collections.ArrayList]::new()
                $riskSumInObj = [ordered] @{
                    'Sign-In Risk CA Policies (Enforced)' = $SignInRiskPolicies.Count
                    'User Risk CA Policies (Enforced)'    = $UserRiskPolicies.Count
                    'Sign-In Risk Levels Covered'         = if ($SignInRiskPolicies.Count -gt 0) { ($SignInRiskPolicies.Conditions.SignInRiskLevels | Select-Object -Unique) -join ', ' } else { 'None' }
                    'User Risk Levels Covered'            = if ($UserRiskPolicies.Count -gt 0) { ($UserRiskPolicies.Conditions.UserRiskLevels | Select-Object -Unique) -join ', ' } else { 'None' }
                }
                $RiskPolicySumObj.Add([pscustomobject]$riskSumInObj) | Out-Null
                $null = (& {
                    if ($HealthCheck.EntraID.ConditionalAccess) {
                        $null = ($RiskPolicySumObj | Where-Object { [int]$_.'Sign-In Risk CA Policies (Enforced)' -eq 0 } | Set-Style -Style Warning | Out-Null)
                        $null = ($RiskPolicySumObj | Where-Object { [int]$_.'User Risk CA Policies (Enforced)'  -eq 0 } | Set-Style -Style Warning | Out-Null)
                    }
                })
                $RiskPolTableParams = @{ Name = "Risk-Based CA Policy Summary - $TenantId"; List = $true; ColumnWidths = 55, 45 }
                if ($Report.ShowTableCaptions) { $RiskPolTableParams['Caption'] = "- $($RiskPolTableParams.Name)" }
                $RiskPolicySumObj | Table @RiskPolTableParams
                #endregion

                #region Risky Users
                Write-Host "    - Retrieving risky users..."
                try {
                    $RiskyUsers = Invoke-MgGraphRequest -Method GET `
                        -Uri 'https://graph.microsoft.com/v1.0/identityProtection/riskyUsers?$top=999&$orderby=riskLastUpdatedDateTime desc' `
                        -ErrorAction Stop

                    $AllRiskyUsers = $RiskyUsers.value
                    while ($RiskyUsers.'@odata.nextLink') {
                        $RiskyUsers = Invoke-MgGraphRequest -Method GET -Uri $RiskyUsers.'@odata.nextLink' -ErrorAction Stop
                        $AllRiskyUsers += $RiskyUsers.value
                    }

                    $HighRisk   = @($AllRiskyUsers | Where-Object { $_.riskLevel -eq 'high' }).Count
                    $MedRisk    = @($AllRiskyUsers | Where-Object { $_.riskLevel -eq 'medium' }).Count
                    $LowRisk    = @($AllRiskyUsers | Where-Object { $_.riskLevel -eq 'low' }).Count
                    $AtRisk     = @($AllRiskyUsers | Where-Object { $_.riskState -in @('atRisk','confirmedCompromised') }).Count
                    $Dismissed  = @($AllRiskyUsers | Where-Object { $_.riskState -eq 'dismissed' }).Count
                    $Remediated = @($AllRiskyUsers | Where-Object { $_.riskState -eq 'remediated' }).Count

                    BlankLine
                    $RiskyUserSumObj = [System.Collections.ArrayList]::new()
                    $riskyUserInObj = [ordered] @{
                        'Total Risky Users'           = @($AllRiskyUsers).Count
                        'High Risk'                   = $HighRisk
                        'Medium Risk'                 = $MedRisk
                        'Low Risk'                    = $LowRisk
                        'Currently At Risk'           = $AtRisk
                        'Confirmed Compromised'       = @($AllRiskyUsers | Where-Object { $_.riskState -eq 'confirmedCompromised' }).Count
                        'Remediated'                  = $Remediated
                        'Dismissed'                   = $Dismissed
                    }
                    $RiskyUserSumObj.Add([pscustomobject]$riskyUserInObj) | Out-Null
                    $null = (& {
                        if ($HealthCheck.EntraID.MFA) {
                            $null = ($RiskyUserSumObj | Where-Object { [int]$_.'High Risk' -gt 0 }             | Set-Style -Style Critical | Out-Null)
                            $null = ($RiskyUserSumObj | Where-Object { [int]$_.'Confirmed Compromised' -gt 0 } | Set-Style -Style Critical | Out-Null)
                            $null = ($RiskyUserSumObj | Where-Object { [int]$_.'Medium Risk' -gt 0 }           | Set-Style -Style Warning  | Out-Null)
                        }
                    })
                    $RiskyUserSumTableParams = @{ Name = "Risky User Summary - $TenantId"; List = $true; ColumnWidths = 55, 45 }
                    if ($Report.ShowTableCaptions) { $RiskyUserSumTableParams['Caption'] = "- $($RiskyUserSumTableParams.Name)" }
                    $RiskyUserSumObj | Table @RiskyUserSumTableParams

                    # Per-user risky detail at InfoLevel 2
                    if ($InfoLevel.IdentityProtection -ge 2 -and $AtRisk -gt 0) {
                        $ActiveRiskyUsers = @($AllRiskyUsers | Where-Object { $_.riskState -in @('atRisk','confirmedCompromised') } | Select-Object -First 50)
                        if ($ActiveRiskyUsers.Count -gt 0) {
                            Section -Style Heading3 'Active Risky Users' {
                                Paragraph "The following $($ActiveRiskyUsers.Count) user(s) are currently at risk or confirmed compromised in tenant $TenantId. Investigate and remediate immediately."
                                BlankLine
                                $RiskyUserDetailObj = [System.Collections.ArrayList]::new()
                                foreach ($RU in ($ActiveRiskyUsers | Sort-Object riskLevel)) {
                                    $ruInObj = [ordered] @{
                                        'Display Name'   = $RU.userDisplayName
                                        'UPN'            = $RU.userPrincipalName
                                        'Risk Level'     = $RU.riskLevel
                                        'Risk State'     = $RU.riskState
                                        'Risk Detail'    = if ($RU.riskDetail) { $RU.riskDetail } else { '--' }
                                        'Last Updated'   = if ($RU.riskLastUpdatedDateTime) { ([datetime]$RU.riskLastUpdatedDateTime).ToString('yyyy-MM-dd HH:mm') } else { '--' }
                                    }
                                    $RiskyUserDetailObj.Add([pscustomobject]$ruInObj) | Out-Null
                                }
                                $null = (& {
                                    if ($HealthCheck.EntraID.MFA) {
                                        $null = ($RiskyUserDetailObj | Where-Object { $_.'Risk Level' -eq 'high' -or $_.'Risk State' -eq 'confirmedCompromised' } | Set-Style -Style Critical | Out-Null)
                                        $null = ($RiskyUserDetailObj | Where-Object { $_.'Risk Level' -eq 'medium' } | Set-Style -Style Warning | Out-Null)
                                    }
                                })
                                $RiskyDetailTableParams = @{ Name = "Active Risky Users - $TenantId"; List = $false; ColumnWidths = 16, 22, 10, 14, 20, 18 }
                                if ($Report.ShowTableCaptions) { $RiskyDetailTableParams['Caption'] = "- $($RiskyDetailTableParams.Name)" }
                                $RiskyUserDetailObj | Table @RiskyDetailTableParams
                                $null = ($script:ExcelSheets['Risky Users'] = $RiskyUserDetailObj)
                            }
                        }
                    }
                    $null = ($script:ExcelSheets['Risk Summary'] = $RiskyUserSumObj)
                } catch {
                    Write-AbrSectionError -Section 'Risky Users' -Message "Identity Protection data requires IdentityRiskyUser.Read.All scope or Entra ID P2 licence. Error: $($_.Exception.Message)"
                }
                #endregion

                #region Risk-Based CA Policy Detail
                if ($SignInRiskPolicies.Count -gt 0 -or $UserRiskPolicies.Count -gt 0) {
                    BlankLine
                    $AllRiskPolicies = @($SignInRiskPolicies) + @($UserRiskPolicies) | Select-Object -Unique Id, DisplayName, State, Conditions, GrantControls
                    $RiskCAObj = [System.Collections.ArrayList]::new()
                    foreach ($P in ($AllRiskPolicies | Sort-Object DisplayName)) {
                        $rcaInObj = [ordered] @{
                            'Policy Name'        = $P.DisplayName
                            'State'              = $P.State
                            'Sign-In Risk Levels'= if ($P.Conditions.SignInRiskLevels) { $P.Conditions.SignInRiskLevels -join ', ' } else { '--' }
                            'User Risk Levels'   = if ($P.Conditions.UserRiskLevels) { $P.Conditions.UserRiskLevels -join ', ' } else { '--' }
                            'Grant Controls'     = if ($P.GrantControls.BuiltInControls) { $P.GrantControls.BuiltInControls -join ', ' } else { '--' }
                        }
                        $RiskCAObj.Add([pscustomobject]$rcaInObj) | Out-Null
                    }
                    $RiskCATableParams = @{ Name = "Risk-Based CA Policies - $TenantId"; List = $false; ColumnWidths = 26, 12, 18, 18, 26 }
                    if ($Report.ShowTableCaptions) { $RiskCATableParams['Caption'] = "- $($RiskCATableParams.Name)" }
                    $RiskCAObj | Table @RiskCATableParams
                    $null = ($script:ExcelSheets['Risk CA Policies'] = $RiskCAObj)
                }
                #endregion

                #region ACSC E8 + CIS Identity Protection Assessment
                BlankLine
                if ($script:IncludeACSCe8) {
                    Paragraph "ACSC Essential Eight Maturity Level Assessment -- Identity Protection:"
                    BlankLine
                    $E8IPChecks = @(
                        [pscustomobject]@{ 'ML'='ML2'; 'Control'='Sign-in risk policy enforced via CA';   'Status'=if($SignInRiskPolicies.Count -gt 0){'[OK]'}else{'[FAIL]'}; 'Detail'="$($SignInRiskPolicies.Count) enforced CA policy/policies use sign-in risk conditions. Risk-based CA blocks or challenges sign-ins from unfamiliar locations, anonymous IPs, and malware-linked IPs." }
                        [pscustomobject]@{ 'ML'='ML2'; 'Control'='User risk policy enforced via CA';     'Status'=if($UserRiskPolicies.Count -gt 0){'[OK]'}else{'[FAIL]'}; 'Detail'="$($UserRiskPolicies.Count) enforced CA policy/policies use user risk conditions. User risk policy blocks or requires password change for accounts showing signs of compromise." }
                        [pscustomobject]@{ 'ML'='ML3'; 'Control'='High-risk sign-ins blocked/challenged';'Status'=if($SignInRiskPolicies | Where-Object { $_.Conditions.SignInRiskLevels -contains 'high' }){'[OK]'}else{'[WARN]'}; 'Detail'='Verify that at least one enforced CA policy targets high sign-in risk with block or MFA grant control.' }
                        [pscustomobject]@{ 'ML'='ML3'; 'Control'='High-risk users require password reset';'Status'=if($UserRiskPolicies | Where-Object { $_.Conditions.UserRiskLevels -contains 'high' }){'[OK]'}else{'[WARN]'}; 'Detail'='Verify that at least one enforced CA policy targets high user risk requiring password change.' }
                    )
                    New-AbrE8AssessmentTable -Checks $E8IPChecks -Name 'Identity Protection' -TenantId $TenantId
                    $null = ($script:ExcelSheets['E8 Identity Protection'] = $E8IPChecks)
                }
                if ($script:IncludeCISBaseline) {
                    BlankLine
                    Paragraph "CIS Microsoft 365 Foundations Benchmark Assessment -- Identity Protection:"
                    BlankLine
                    $CISIPChecks = @(
                        [pscustomobject]@{ 'CISControl'='1.2.1'; 'Level'='L2'; 'Status'=if($SignInRiskPolicies.Count -gt 0){'[OK]'}else{'[FAIL]'}; 'Detail'="Ensure sign-in risk policy is enabled via Conditional Access. $($SignInRiskPolicies.Count) risk-based sign-in policy/policies enforced." }
                        [pscustomobject]@{ 'CISControl'='1.2.2'; 'Level'='L2'; 'Status'=if($UserRiskPolicies.Count -gt 0){'[OK]'}else{'[FAIL]'}; 'Detail'="Ensure user risk policy is enabled via Conditional Access. $($UserRiskPolicies.Count) risk-based user policy/policies enforced." }
                        [pscustomobject]@{ 'CISControl'='1.2.3'; 'Level'='L2'; 'Status'=if($AtRisk -eq 0){'[OK]'}elseif($AtRisk -le 5){'[WARN]'}else{'[FAIL]'}; 'Detail'="Ensure risky users are investigated and remediated promptly. $AtRisk user(s) currently at risk or confirmed compromised." }
                    )
                    New-AbrCISAssessmentTable -Checks $CISIPChecks -Name 'Identity Protection' -TenantId $TenantId
                    $null = ($script:ExcelSheets['CIS Identity Protection'] = $CISIPChecks)
                }
                #endregion

            } catch {
                Write-AbrSectionError -Section 'Identity Protection' -Message "$($_.Exception.Message)"
            }
        } # end Section Identity Protection
    }

    end { Show-AbrDebugExecutionTime -End -TitleMessage 'Identity Protection' }
}
