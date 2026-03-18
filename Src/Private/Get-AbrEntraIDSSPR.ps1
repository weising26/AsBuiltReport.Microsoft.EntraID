function Get-AbrEntraIDSSPR {
    [CmdletBinding()]
    param ([Parameter(Position=0,Mandatory)][string]$TenantId)

    begin {
        Write-PScriboMessage "Collecting SSPR configuration for tenant $TenantId."
        Show-AbrDebugExecutionTime -Start -TitleMessage 'SSPR'
    }

    process {
        Section -Style Heading2 'Self-Service Password Reset (SSPR)' {
            Paragraph "The following section documents the Self-Service Password Reset configuration and registration status for tenant $TenantId. SSPR reduces helpdesk burden and is required for user risk remediation workflows in Identity Protection."
            BlankLine

            try {
                Write-Host "    - Retrieving SSPR configuration..."

                # SSPR policy is part of Authentication Methods Policy
                $SSPRPolicy = Invoke-MgGraphRequest -Method GET `
                    -Uri 'https://graph.microsoft.com/v1.0/policies/authenticationMethodsPolicy' `
                    -ErrorAction SilentlyContinue

                # Get SSPR enabled state from directory settings
                $DirSettings = Invoke-MgGraphRequest -Method GET `
                    -Uri 'https://graph.microsoft.com/v1.0/settings' `
                    -ErrorAction SilentlyContinue

                # Get SSPR registration from credential registration details
                $SSPRRegDetails = Invoke-MgGraphRequest -Method GET `
                    -Uri "https://graph.microsoft.com/v1.0/reports/credentialUserRegistrationDetails?`$top=999" `
                    -ErrorAction SilentlyContinue

                $AllSSPRReg = if ($SSPRRegDetails -and $SSPRRegDetails.value) { $SSPRRegDetails.value } else { @() }
                while ($SSPRRegDetails.'@odata.nextLink') {
                    $SSPRRegDetails = Invoke-MgGraphRequest -Method GET -Uri $SSPRRegDetails.'@odata.nextLink' -ErrorAction Stop
                    $AllSSPRReg += $SSPRRegDetails.value
                }

                $TotalUsers      = @($AllSSPRReg).Count
                $SSPREnabled     = @($AllSSPRReg | Where-Object { $_.isSsprEnabled }).Count
                $SSPRRegistered  = @($AllSSPRReg | Where-Object { $_.isSsprRegistered }).Count
                $SSPRCapable     = @($AllSSPRReg | Where-Object { $_.isSsprCapable }).Count
                $SSPRPct         = if ($TotalUsers -gt 0) { [math]::Round(($SSPRRegistered / $TotalUsers) * 100, 0) } else { 0 }

                $SSPRSumObj = [System.Collections.ArrayList]::new()
                $ssprInObj = [ordered] @{
                    'Total Users Assessed'          = $TotalUsers
                    'SSPR Enabled (Licensed)'       = $SSPREnabled
                    'SSPR Registered'               = $SSPRRegistered
                    'SSPR Capable (Enabled+Reg)'    = $SSPRCapable
                    'SSPR Registration %'           = "$SSPRPct%"
                    'Not SSPR Registered'           = ($TotalUsers - $SSPRRegistered)
                }
                $SSPRSumObj.Add([pscustomobject]$ssprInObj) | Out-Null
                $null = (& {
                    if ($HealthCheck.EntraID.MFA) {
                        if ($SSPRPct -lt 50) { $null = ($SSPRSumObj | Set-Style -Style Critical | Out-Null) }
                        elseif ($SSPRPct -lt 80) { $null = ($SSPRSumObj | Set-Style -Style Warning  | Out-Null) }
                    }
                })
                $SSPRSumTableParams = @{ Name = "SSPR Registration Summary - $TenantId"; List = $true; ColumnWidths = 55, 45 }
                if ($Report.ShowTableCaptions) { $SSPRSumTableParams['Caption'] = "- $($SSPRSumTableParams.Name)" }
                $SSPRSumObj | Table @SSPRSumTableParams
                $null = ($script:ExcelSheets['SSPR Summary'] = $SSPRSumObj)

                # SSPR method configuration from Authentication Methods Policy
                if ($SSPRPolicy -and $SSPRPolicy.authenticationMethodConfigurations) {
                    BlankLine
                    $SSPRMethodObj = [System.Collections.ArrayList]::new()
                    $SSPRMethods = @('email','mobilePhone','officePhone','securityQuestion','microsoftAuthenticatorPush','softwareOath')
                    foreach ($Config in ($SSPRPolicy.authenticationMethodConfigurations | Where-Object { $_.id -in $SSPRMethods })) {
                        $smInObj = [ordered] @{
                            'Method'  = $Config.id
                            'State'   = $Config.state
                        }
                        $SSPRMethodObj.Add([pscustomobject]$smInObj) | Out-Null
                    }
                    if ($SSPRMethodObj.Count -gt 0) {
                        $SSPRMethTableParams = @{ Name = "SSPR Available Methods - $TenantId"; List = $false; ColumnWidths = 60, 40 }
                        if ($Report.ShowTableCaptions) { $SSPRMethTableParams['Caption'] = "- $($SSPRMethTableParams.Name)" }
                        $SSPRMethodObj | Table @SSPRMethTableParams
                    }
                }

                #region ACSC E8 + CIS SSPR Assessment
                BlankLine
                if ($script:IncludeACSCe8) {
                    Paragraph "ACSC Essential Eight Maturity Level Assessment -- SSPR:"
                    BlankLine
                    $E8SSPRChecks = @(
                        [pscustomobject]@{ 'ML'='ML2'; 'Control'='SSPR enabled for users';                  'Status'=if($SSPREnabled -gt 0){'[OK]'}else{'[WARN]'}; 'Detail'="$SSPREnabled user(s) have SSPR enabled. SSPR allows users to reset passwords without helpdesk, and is required for Identity Protection user risk remediation." }
                        [pscustomobject]@{ 'ML'='ML2'; 'Control'='SSPR registration rate >= 80%';           'Status'=if($SSPRPct -ge 80){'[OK]'}elseif($SSPRPct -ge 50){'[WARN]'}else{'[FAIL]'}; 'Detail'="$SSPRRegistered of $TotalUsers users ($SSPRPct%) have registered for SSPR. Target: 80%+ registration." }
                        [pscustomobject]@{ 'ML'='ML2'; 'Control'='SSPR uses strong authentication methods'; 'Status'='[INFO]'; 'Detail'='Verify SSPR does not allow weak methods (security questions, SMS only). Authenticator app or email+phone combination is recommended.' }
                        [pscustomobject]@{ 'ML'='ML3'; 'Control'='SSPR registration enforced via CA';       'Status'='[INFO]'; 'Detail'='Verify a Conditional Access policy enforces SSPR registration at sign-in for all users (combined security info registration).' }
                    )
                    $E8SSPRChecks = $E8SSPRChecks | Where-Object { $_ -is [pscustomobject] }
                    New-AbrE8AssessmentTable -Checks $E8SSPRChecks -Name 'SSPR' -TenantId $TenantId
                    $null = ($script:ExcelSheets['E8 SSPR'] = $E8SSPRChecks)
                }
                if ($script:IncludeCISBaseline) {
                    BlankLine
                    Paragraph "CIS Microsoft 365 Foundations Benchmark Assessment -- SSPR:"
                    BlankLine
                    $CISSSPRChecks = @(
                        [pscustomobject]@{ 'CISControl'='1.3.1'; 'Level'='L1'; 'Status'=if($SSPREnabled -gt 0){'[OK]'}else{'[WARN]'}; 'Detail'="Ensure Self-Service Password Reset is enabled. $SSPREnabled user(s) have SSPR enabled." }
                        [pscustomobject]@{ 'CISControl'='1.3.2'; 'Level'='L1'; 'Status'=if($SSPRPct -ge 80){'[OK]'}elseif($SSPRPct -ge 50){'[WARN]'}else{'[FAIL]'}; 'Detail'="Ensure users are registered for SSPR. $SSPRRegistered of $TotalUsers ($SSPRPct%) registered." }
                        [pscustomobject]@{ 'CISControl'='1.3.3'; 'Level'='L2'; 'Status'='[INFO]'; 'Detail'='Ensure SSPR does not allow SMS as the only authentication method. Use Authenticator app or email+phone combination.' }
                    )
                    New-AbrCISAssessmentTable -Checks $CISSSPRChecks -Name 'SSPR' -TenantId $TenantId
                    $null = ($script:ExcelSheets['CIS SSPR'] = $CISSSPRChecks)
                }
                #endregion

            } catch {
                Write-AbrSectionError -Section 'SSPR' -Message "$($_.Exception.Message)"
            }
        } # end Section SSPR
    }

    end { Show-AbrDebugExecutionTime -End -TitleMessage 'SSPR' }
}
