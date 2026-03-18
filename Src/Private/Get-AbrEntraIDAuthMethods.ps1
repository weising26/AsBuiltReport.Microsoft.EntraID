function Get-AbrEntraIDAuthMethods {
    <#
    .SYNOPSIS
    Documents the Entra ID Authentication Methods Policy configuration.
    .DESCRIPTION
        Collects and reports on:
          - Authentication Methods Policy overview (which methods are enabled tenant-wide)
          - Per-method configuration detail (target groups, restrictions, settings)
          - Per-user registered authentication methods
          - Temporary Access Pass (TAP) policy
          - FIDO2 security key policy
          - Microsoft Authenticator policy (number matching, additional context)
          - Password policy (smart lockout)
    .NOTES
        Version:        0.1.0
        Author:         Pai Wei Sing
    #>
    [CmdletBinding()]
    param (
        [Parameter(Position = 0, Mandatory)]
        [string]$TenantId
    )

    begin {
        Write-PScriboMessage -Message "Collecting Entra ID Authentication Methods for tenant $TenantId." 
        Show-AbrDebugExecutionTime -Start -TitleMessage 'Authentication Methods'
    }

    process {
        #region Authentication Methods
        Section -Style Heading2 'Authentication Methods' {
            Paragraph "The following section documents the Authentication Methods Policy configured in tenant $TenantId."
            BlankLine

            #region Authentication Methods Policy -- method enablement overview
            try {
                Write-Host "    - Retrieving Authentication Methods Policy..."
                $AuthPolicy = Get-MgPolicyAuthenticationMethodPolicy -ErrorAction Stop

                if ($AuthPolicy -and $AuthPolicy.AuthenticationMethodConfigurations) {

                    $PolicyObj = [System.Collections.ArrayList]::new()
                    foreach ($Method in ($AuthPolicy.AuthenticationMethodConfigurations | Sort-Object Id)) {
                        $State = $Method.State
                        $MethodName = switch ($Method.Id) {
                            'microsoftAuthenticator'      { 'Microsoft Authenticator'       }
                            'sms'                         { 'SMS (Text Message)'            }
                            'temporaryAccessPass'         { 'Temporary Access Pass (TAP)'   }
                            'fido2'                       { 'FIDO2 Security Keys'           }
                            'x509Certificate'             { 'Certificate-Based Auth (CBA)'  }
                            'softwareOath'                { 'Software OATH Tokens'          }
                            'voice'                       { 'Voice Call'                    }
                            'email'                       { 'Email OTP'                     }
                            'hardwareOath'                { 'Hardware OATH Tokens'          }
                            default                       { $Method.Id                      }
                        }

                        # Determine target scope
                        $IncludeTargets = if ($Method.AdditionalProperties.includeTargets) {
                            $TargetList = $Method.AdditionalProperties.includeTargets
                            if ($TargetList | Where-Object { $_.id -eq 'all_users' }) { 'All Users' }
                            else { "$(@($TargetList).Count) group(s)" }
                        } else { 'N/A' }

                        $policyInObj = [ordered] @{
                            'Authentication Method'  = $MethodName
                            'State'                  = $State
                            'Scope / Targets'        = $IncludeTargets
                        }
                        $PolicyObj.Add([pscustomobject]$policyInObj) | Out-Null
                    }

                    $null = (& {
                        if ($HealthCheck.EntraID.MFA) {
                            $null = ($PolicyObj | Where-Object { $_.State -eq 'enabled' -and $_.'Authentication Method' -in @('SMS (Text Message)', 'Voice Call') } | Set-Style -Style Warning | Out-Null)
                            $null = ($PolicyObj | Where-Object { $_.State -eq 'disabled' -and $_.'Authentication Method' -in @('Microsoft Authenticator', 'FIDO2 Security Keys') } | Set-Style -Style Warning | Out-Null)
                        }
                    })

                    $PolicyTableParams = @{ Name = "Authentication Methods Policy - $TenantId"; List = $false; ColumnWidths = 40, 30, 30 }
                    if ($Report.ShowTableCaptions) { $PolicyTableParams['Caption'] = "- $($PolicyTableParams.Name)" }
                    $PolicyObj | Table @PolicyTableParams

                    # Store for Excel export
                    $null = ($script:ExcelSheets['Auth Methods Policy'] = $PolicyObj)
                }
            } catch {
                Write-AbrSectionError -Section 'Authentication Methods Policy' -Message "$($_.Exception.Message)" 
                Paragraph "Authentication Methods Policy could not be retrieved. Ensure Policy.Read.All permission is granted."
            }
            #endregion

            #region Microsoft Authenticator Detail
            if ($InfoLevel.AuthenticationMethods -ge 2) {
                try {
                    $AuthenticatorPolicy = Get-MgPolicyAuthenticationMethodPolicyAuthenticationMethodConfiguration `
                        -AuthenticationMethodConfigurationId 'microsoftAuthenticator' `
                        -ErrorAction SilentlyContinue

                    if ($AuthenticatorPolicy) {
                        Section -Style Heading3 'Microsoft Authenticator Configuration' {
                            Paragraph "Detailed configuration of the Microsoft Authenticator method in tenant $TenantId."
                            BlankLine

                            $AuthApp = $AuthenticatorPolicy.AdditionalProperties
                            $AuthObj = [System.Collections.ArrayList]::new()
                            $authInObj = [ordered] @{
                                'State'                          = $AuthenticatorPolicy.State
                                'Number Matching'                = if ($AuthApp.featureSettings.numberMatchingRequiredState.state) { $AuthApp.featureSettings.numberMatchingRequiredState.state } else { 'Not Configured' }
                                'Show App Name (Additional Context)'    = if ($AuthApp.featureSettings.displayAppInformationRequiredState.state) { $AuthApp.featureSettings.displayAppInformationRequiredState.state } else { 'Not Configured' }
                                'Show Geographic Location'       = if ($AuthApp.featureSettings.displayLocationInformationRequiredState.state) { $AuthApp.featureSettings.displayLocationInformationRequiredState.state } else { 'Not Configured' }
                            }
                            $AuthObj.Add([pscustomobject]$authInObj) | Out-Null
                    $null = (& {
                        if ($HealthCheck.EntraID.MFA) {
                        $null = ($AuthObj | Where-Object { $_.'Number Matching' -in @('disabled', 'Not Configured') } | Set-Style -Style Warning | Out-Null)
                        }
                    })

                            $AuthTableParams = @{ Name = "Microsoft Authenticator Settings - $TenantId"; List = $true; ColumnWidths = 55, 45 }
                    if ($Report.ShowTableCaptions) { $AuthTableParams['Caption'] = "- $($AuthTableParams.Name)" }
                            $AuthObj | Table @AuthTableParams
                        }
                    }
                } catch {
                    Write-AbrSectionError -Section 'Authenticator Policy Detail' -Message "$($_.Exception.Message)" 
                }

                #region FIDO2 Detail
                try {
                    $Fido2Policy = Get-MgPolicyAuthenticationMethodPolicyAuthenticationMethodConfiguration `
                        -AuthenticationMethodConfigurationId 'fido2' `
                        -ErrorAction SilentlyContinue

                    if ($Fido2Policy) {
                        Section -Style Heading3 'FIDO2 Security Key Configuration' {
                            Paragraph "Detailed configuration of FIDO2 security keys in tenant $TenantId."
                            BlankLine

                            $Fido2Props = $Fido2Policy.AdditionalProperties
                            $Fido2Obj   = [System.Collections.ArrayList]::new()
                            $fido2InObj = [ordered] @{
                                'State'                               = $Fido2Policy.State
                                'Self-Service Setup Allowed'          = if ($null -ne $Fido2Props.isSelfServiceRegistrationAllowed)    { $Fido2Props.isSelfServiceRegistrationAllowed }    else { '--' }
                                'Enforce Attestation'                 = if ($null -ne $Fido2Props.isAttestationEnforced)               { $Fido2Props.isAttestationEnforced }               else { '--' }
                                'Key Restriction Enforced'            = if ($null -ne $Fido2Props.keyRestrictions.isEnforced)          { $Fido2Props.keyRestrictions.isEnforced }          else { '--' }
                                'Restriction Enforcement Type'        = if ($Fido2Props.keyRestrictions.enforcementType)               { $Fido2Props.keyRestrictions.enforcementType }     else { 'N/A' }
                                'Allowed / Blocked AAGUIDs'          = if ($Fido2Props.keyRestrictions.aaGuids)                        { ($Fido2Props.keyRestrictions.aaGuids -join ', ') } else { 'None' }
                            }
                            $Fido2Obj.Add([pscustomobject](ConvertTo-HashToYN $fido2InObj)) | Out-Null

                            $Fido2TableParams = @{ Name = "FIDO2 Policy Settings - $TenantId"; List = $true; ColumnWidths = 55, 45 }
                    if ($Report.ShowTableCaptions) { $Fido2TableParams['Caption'] = "- $($Fido2TableParams.Name)" }
                            $Fido2Obj | Table @Fido2TableParams
                        }
                    }
                } catch {
                    Write-AbrSectionError -Section 'FIDO2 Policy Detail' -Message "$($_.Exception.Message)" 
                }
                #endregion

                #region Temporary Access Pass Detail
                try {
                    $TapPolicy = Get-MgPolicyAuthenticationMethodPolicyAuthenticationMethodConfiguration `
                        -AuthenticationMethodConfigurationId 'temporaryAccessPass' `
                        -ErrorAction SilentlyContinue

                    if ($TapPolicy) {
                        Section -Style Heading3 'Temporary Access Pass (TAP) Configuration' {
                            Paragraph "Configuration of Temporary Access Pass in tenant $TenantId."
                            BlankLine

                            $TapProps = $TapPolicy.AdditionalProperties
                            $TapObj   = [System.Collections.ArrayList]::new()
                            $tapInObj = [ordered] @{
                                'State'                          = $TapPolicy.State
                                'Default Lifetime (minutes)'     = if ($TapProps.defaultLifetimeInMinutes) { $TapProps.defaultLifetimeInMinutes } else { '--' }
                                'Minimum Lifetime (minutes)'     = if ($TapProps.minimumLifetimeInMinutes) { $TapProps.minimumLifetimeInMinutes } else { '--' }
                                'Maximum Lifetime (minutes)'     = if ($TapProps.maximumLifetimeInMinutes) { $TapProps.maximumLifetimeInMinutes } else { '--' }
                                'Default One-Time Use'           = if ($null -ne $TapProps.isUsableOnce) { $TapProps.isUsableOnce } else { '--' }
                            }
                            $TapObj.Add([pscustomobject](ConvertTo-HashToYN $tapInObj)) | Out-Null

                            $TapTableParams = @{ Name = "TAP Policy Settings - $TenantId"; List = $true; ColumnWidths = 55, 45 }
                    if ($Report.ShowTableCaptions) { $TapTableParams['Caption'] = "- $($TapTableParams.Name)" }
                            $TapObj | Table @TapTableParams
                        }
                    }
                } catch {
                    Write-AbrSectionError -Section 'TAP Policy Detail' -Message "$($_.Exception.Message)" 
                }
                #endregion
            }
            #endregion

            #region Per-User Registered Authentication Methods
            if ($InfoLevel.AuthenticationMethods -ge 2) {
                try {
                    Write-Host "    - Retrieving per-user registered authentication methods (may take time for large tenants)..."
                    $AllUsers = Get-MgUser -All -Property Id,DisplayName,UserPrincipalName,UserType,AccountEnabled -ErrorAction Stop |
                        Where-Object { $_.UserType -eq 'Member' -and $_.AccountEnabled -eq $true }

                    $UserMethodObj = [System.Collections.ArrayList]::new()

                    foreach ($User in ($AllUsers | Sort-Object DisplayName)) {
                        try {
                            $UserMethods = Get-MgUserAuthenticationMethod -UserId $User.Id -ErrorAction SilentlyContinue
                            $MethodNames = [System.Collections.ArrayList]::new()

                            foreach ($Method in $UserMethods) {
                                $OdataType = $Method.AdditionalProperties['@odata.type']
                                $FriendlyName = switch ($OdataType) {
                                    '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod' { 'Microsoft Authenticator' }
                                    '#microsoft.graph.phoneAuthenticationMethod'                 { 'Phone (SMS/Voice)'      }
                                    '#microsoft.graph.fido2AuthenticationMethod'                 { 'FIDO2 Security Key'      }
                                    '#microsoft.graph.passwordAuthenticationMethod'              { 'Password'               }
                                    '#microsoft.graph.softwareOathAuthenticationMethod'          { 'Software OATH Token'    }
                                    '#microsoft.graph.temporaryAccessPassAuthenticationMethod'   { 'Temporary Access Pass'  }
                                    '#microsoft.graph.windowsHelloForBusinessAuthenticationMethod' { 'Windows Hello for Business' }
                                    '#microsoft.graph.emailAuthenticationMethod'                 { 'Email OTP'              }
                                    default                                                       { $OdataType               }
                                }
                                $null = $MethodNames.Add($FriendlyName)
                            }

                            # Remove 'Password' from method list for cleaner output -- it's always present
                            $MfaMethods = $MethodNames | Where-Object { $_ -ne 'Password' }

                            $userMethodInObj = [ordered] @{
                                'Display Name'          = $User.DisplayName
                                'UPN'                   = $User.UserPrincipalName
                                'Registered Methods'    = if ($MfaMethods) { ($MfaMethods | Select-Object -Unique) -join ', ' } else { 'None' }
                                'Method Count'          = @($MfaMethods | Select-Object -Unique).Count
                                'Has MFA Method'        = ($MfaMethods -and @($MfaMethods | Select-Object -Unique).Count -gt 0)
                            }
                            $UserMethodObj.Add([pscustomobject](ConvertTo-HashToYN $userMethodInObj)) | Out-Null

                        } catch {
                            Write-PScriboMessage -IsWarning -Message "Auth methods for '$($User.DisplayName)': $($_.Exception.Message)" 
                        }
                    }

                    if ($UserMethodObj.Count -gt 0) {
                        Section -Style Heading3 'Registered Authentication Methods per User' {
                            Paragraph "The following table lists the authentication methods registered by each enabled member user in tenant $TenantId."
                            BlankLine

                            $null = (& {
                                if ($HealthCheck.EntraID.MFA) {
                                    $null = ($UserMethodObj | Where-Object { $_.'Has MFA Method' -eq 'No' } | Set-Style -Style Critical | Out-Null)
                                    $null = ($UserMethodObj | Where-Object { $_.'Method Count' -eq '1' }    | Set-Style -Style Warning  | Out-Null)
                                }
                            })

                            $UserMethodTableParams = @{ Name = "Per-User Authentication Methods - $TenantId"; List = $false; ColumnWidths = 22, 32, 30, 10, 6 }
                    if ($Report.ShowTableCaptions) { $UserMethodTableParams['Caption'] = "- $($UserMethodTableParams.Name)" }
                            $UserMethodObj | Table @UserMethodTableParams

                            # Store for Excel export
                            $null = ($script:ExcelSheets['Per-User Auth Methods'] = $UserMethodObj)
                        }
                    }
                } catch {
                    Write-AbrSectionError -Section 'Per-User Authentication Methods' -Message "$($_.Exception.Message)" 
                }
            }
            #endregion

            #region ACSC E8 Authentication Methods Assessment
            BlankLine
            Paragraph "ACSC Essential Eight Maturity Level Assessment -- Authentication Methods:"
            BlankLine
            try {
                # Use $PolicyObj already built above (method enablement table)
                $WeakMethods  = @('SMS (Text Message)', 'Voice Call', 'Email OTP')
                $StrongMethods = @('Microsoft Authenticator', 'FIDO2 Security Keys', 'Certificate-Based Authentication', 'Windows Hello for Business', 'Temporary Access Pass')
                $PhishResist  = @('FIDO2 Security Keys', 'Certificate-Based Authentication', 'Windows Hello for Business')

                $WeakEnabled     = if ($PolicyObj) { @($PolicyObj | Where-Object { $WeakMethods   -contains $_.'Authentication Method' -and $_.State -eq 'Enabled' }).Count  } else { 0 }
                $StrongEnabled   = if ($PolicyObj) { @($PolicyObj | Where-Object { $StrongMethods -contains $_.'Authentication Method' -and $_.State -eq 'Enabled' }).Count  } else { 0 }
                $PhishEnabled    = if ($PolicyObj) { @($PolicyObj | Where-Object { $PhishResist   -contains $_.'Authentication Method' -and $_.State -eq 'Enabled' }).Count  } else { 0 }
                $AuthAppEnabled  = if ($PolicyObj) { @($PolicyObj | Where-Object { $_.'Authentication Method' -eq 'Microsoft Authenticator' -and $_.State -eq 'Enabled' }).Count -gt 0 } else { $false }

                $E8AuthChecks = @(
                    [pscustomobject]@{
                        'ML'     = 'ML1'
                        'Control'= 'At least one strong MFA method enabled'
                        'Status' = if ($StrongEnabled -gt 0) { '[OK]' } else { '[FAIL]' }
                        'Detail' = if ($StrongEnabled -gt 0) { "$StrongEnabled strong authentication method(s) enabled (Authenticator, FIDO2, CBA, WHfB, TAP)." } else { 'No strong authentication methods are enabled -- users cannot register MFA.' }
                    }
                    [pscustomobject]@{
                        'ML'     = 'ML1'
                        'Control'= 'Microsoft Authenticator enabled'
                        'Status' = if ($AuthAppEnabled) { '[OK]' } else { '[WARN]' }
                        'Detail' = if ($AuthAppEnabled) { 'Microsoft Authenticator is enabled.' } else { 'Microsoft Authenticator is not enabled -- recommended as baseline MFA method.' }
                    }
                    [pscustomobject]@{
                        'ML'     = 'ML2'
                        'Control'= 'Weak methods disabled (SMS/Voice/Email OTP)'
                        'Status' = if ($WeakEnabled -eq 0) { '[OK]' } else { '[FAIL]' }
                        'Detail' = if ($WeakEnabled -eq 0) { 'No weak authentication methods (SMS, Voice, Email OTP) are enabled.' } else { "$WeakEnabled weak method(s) still enabled. SMS and Voice OTP are phishable -- disable immediately and migrate users to Authenticator or FIDO2." }
                    }
                    [pscustomobject]@{
                        'ML'     = 'ML2'
                        'Control'= 'Number Matching enabled for Authenticator'
                        'Status' = '[INFO]'
                        'Detail' = 'Verify Number Matching is Enabled in Authenticator configuration (prevents MFA fatigue/push-bombing attacks). See Microsoft Authenticator Configuration section.'
                    }
                    [pscustomobject]@{
                        'ML'     = 'ML3'
                        'Control'= 'Phishing-resistant method enabled (FIDO2/CBA/WHfB)'
                        'Status' = if ($PhishEnabled -gt 0) { '[OK]' } else { '[FAIL]' }
                        'Detail' = if ($PhishEnabled -gt 0) { "$PhishEnabled phishing-resistant method(s) enabled (FIDO2, CBA, or Windows Hello for Business)." } else { 'No phishing-resistant authentication methods are enabled. ACSC ML3 requires phishing-resistant MFA for all users.' }
                    }
                    [pscustomobject]@{
                        'ML'     = 'ML3'
                        'Control'= 'Phishing-resistant MFA enforced via CA Auth Strength'
                        'Status' = '[INFO]'
                        'Detail' = 'Verify a Conditional Access policy uses Authentication Strength set to Phishing-resistant MFA for all users and admin roles'
                    }
                )
                New-AbrE8AssessmentTable -Checks $E8AuthChecks -Name 'Authentication Methods' -TenantId $TenantId
                $null = ($script:ExcelSheets['E8 Auth Methods'] = $E8AuthChecks)
            } catch {
                Write-AbrSectionError -Section 'E8 Auth Methods Assessment' -Message "$($_.Exception.Message)"
            }
            #endregion

            #region CIS Baseline Authentication Methods Assessment
            if ($script:IncludeCISBaseline) {
                BlankLine
                Paragraph "CIS Microsoft 365 Foundations Benchmark Assessment -- Authentication Methods:"
                BlankLine
                try {
                    $CISAuthChecks = @(
                        [pscustomobject]@{
                            'CISControl' = '1.1.4'
                            'Level'      = 'L1'
                            'Status'     = if ($WeakEnabled -eq 0) { '[OK]' } else { '[FAIL]' }
                            'Detail'     = "Ensure that SMS and Voice call authentication methods are disabled. $WeakEnabled weak method(s) currently enabled. SMS and voice OTP are susceptible to SIM-swapping and interception."
                        }
                        [pscustomobject]@{
                            'CISControl' = '1.1.5'
                            'Level'      = 'L1'
                            'Status'     = if ($AuthAppEnabled) { '[OK]' } else { '[WARN]' }
                            'Detail'     = "Ensure Microsoft Authenticator is enabled as the primary MFA method. $(if($AuthAppEnabled){'Microsoft Authenticator is enabled.'} else {'Microsoft Authenticator is not enabled.'})"
                        }
                        [pscustomobject]@{
                            'CISControl' = '1.1.6'
                            'Level'      = 'L2'
                            'Status'     = '[INFO]'
                            'Detail'     = "Ensure that Number Matching is enabled for Microsoft Authenticator push notifications (mitigates MFA fatigue attacks). Check Authenticator configuration section above."
                        }
                        [pscustomobject]@{
                            'CISControl' = '1.1.7'
                            'Level'      = 'L2'
                            'Status'     = if ($PhishEnabled -gt 0) { '[OK]' } else { '[FAIL]' }
                            'Detail'     = "Ensure FIDO2 security keys or Certificate-Based Authentication is enabled for phishing-resistant sign-in. $PhishEnabled phishing-resistant method(s) currently enabled."
                        }
                    )
                    New-AbrCISAssessmentTable -Checks $CISAuthChecks -Name 'Authentication Methods' -TenantId $TenantId
                    $null = ($script:ExcelSheets['CIS Auth Methods'] = $CISAuthChecks)
                } catch {
                    Write-AbrSectionError -Section 'CIS Auth Methods Assessment' -Message "$($_.Exception.Message)"
                }
            }
            #endregion

        } # end Section Authentication Methods
        #endregion
    }

    end {
        Show-AbrDebugExecutionTime -End -TitleMessage 'Authentication Methods'
    }
}
