function Get-AbrEntraIDSecurityPosture {
    <#
    .SYNOPSIS
    Documents and advises on the Entra ID security posture -- covering passwordless
    readiness, phishing-resistant MFA coverage, legacy authentication exposure,
    Trusted IP / App Password risk, Continuous Access Evaluation (CAE), token
    protection, and break-glass account status.

    .DESCRIPTION
        This section produces an opinionated advisory output, similar to the
        Wannon Region Water CA Review style, covering:

          1. Passwordless Readiness
             - Which authentication methods are enabled that qualify as passwordless
             - Which users have registered a passwordless method (FIDO2 / WHfB / CBA)
             - Overall passwordless coverage percentage

          2. Phishing-Resistant MFA Assessment
             - FIDO2, CBA, Windows Hello for Business = phishing-resistant
             - Microsoft Authenticator (push/OTP only) = phishable
             - SMS, Voice, Email OTP = weak / insecure
             - Per-method status with risk rating

          3. Legacy Authentication Exposure
             - Is a CA policy blocking legacy auth? (and is it enforced, not report-only)

          4. Trusted IPs / App Passwords (Legacy Per-User MFA)
             - Are trusted IPs still configured? (MFA bypass risk)
             - Are App Passwords still enabled?

          5. MFA Gap -- Users Without ANY MFA
             - Count + list of enabled member users with no MFA method registered

          6. Conditional Access Coverage Gaps
             - Are there users not covered by any CA policy?
             - Are test/report-only policies present?
             - Is there a policy enforcing MFA for admins?
             - Is there a policy requiring device compliance?

          7. Break-Glass Account Status
             - Are any accounts excluded from ALL CA policies?

          8. Continuous Access Evaluation (CAE)
             - Is CAE enabled?

          9. Token Protection
             - Is a token protection CA policy configured?

         10. Session Controls
             - Admin session frequency -- is it >4h? (risk)
             - Are persistent browser sessions blocked on unmanaged devices?

    .NOTES
        Version:        0.1.20
        Author:         Pai Wei Sing
    #>
    [CmdletBinding()]
    param (
        [Parameter(Position = 0, Mandatory)]
        [string]$TenantId
    )

    begin {
        Write-PScriboMessage -Message "Collecting Entra ID Security Posture for tenant $TenantId." 
        Show-AbrDebugExecutionTime -Start -TitleMessage 'Security Posture'
    }

    process {
        Section -Style Heading1 'Security Posture & Advisory' {
            Paragraph "The following section provides an advisory assessment of the Entra ID security posture for tenant $TenantId, covering passwordless readiness, phishing-resistant MFA, legacy authentication exposure, and Conditional Access coverage gaps."
            BlankLine

            #region Security Posture Radar Charts
            $null = (& {
                try {
                    if (Get-Command New-AbrSecurityPostureRadar -ErrorAction SilentlyContinue) {
                        if ($script:IncludeACSCe8 -and $script:E8AllChecks -and $script:E8AllChecks.Count -gt 0) {
                            $e8RadarB64 = New-AbrSecurityPostureRadar `
                                -Checks    $script:E8AllChecks `
                                -Framework 'E8' `
                                -Title     "ACSC E8 Security Posture -- $TenantId"
                            if ($e8RadarB64) {
                                Paragraph 'ACSC Essential Eight -- Security Posture Overview'
                                BlankLine
                                Image -Text 'ACSC E8 Security Posture Radar' -Base64 $e8RadarB64 -Percent 75 -Align Center
                                BlankLine
                            }
                        }
                        if ($script:IncludeCISBaseline -and $script:CISAllChecks -and $script:CISAllChecks.Count -gt 0) {
                            $cisRadarB64 = New-AbrSecurityPostureRadar `
                                -Checks    $script:CISAllChecks `
                                -Framework 'CIS' `
                                -Title     "CIS M365 Security Posture -- $TenantId"
                            if ($cisRadarB64) {
                                Paragraph 'CIS Microsoft 365 Foundations -- Security Posture Overview'
                                BlankLine
                                Image -Text 'CIS M365 Security Posture Radar' -Base64 $cisRadarB64 -Percent 75 -Align Center
                                BlankLine
                            }
                        }
                    }
                } catch {
                    Write-AbrDebugLog "Security posture radar chart failed: $($_.Exception.Message)" 'WARN' 'CHART'
                }
            })
            #endregion

            #------------------------------------------------------------------#
            #  1. Authentication Method Strength Classification                #
            #------------------------------------------------------------------#
            Section -Style Heading2 'Authentication Method Strength Classification' {
                Paragraph "Authentication methods are classified below by security strength. Phishing-resistant methods (FIDO2, CBA, Windows Hello for Business) provide the highest assurance. SMS, Voice, and Email OTP are considered weak and should be disabled."
                BlankLine

                try {
                    $AuthPolicy = Get-MgPolicyAuthenticationMethodPolicy -ErrorAction Stop
                    $Configs    = $AuthPolicy.AuthenticationMethodConfigurations

                    $StrengthObj = [System.Collections.ArrayList]::new()

                    $MethodMeta = @(
                        @{ Id = 'fido2';                    Name = 'FIDO2 Security Keys';              Strength = 'Phishing-Resistant [OK]'; Recommended = 'Yes'; RiskIfEnabled = 'None'                                       }
                        @{ Id = 'x509Certificate';          Name = 'Certificate-Based Auth (CBA)';     Strength = 'Phishing-Resistant [OK]'; Recommended = 'Yes'; RiskIfEnabled = 'None'                                       }
                        @{ Id = 'windowsHelloForBusiness';  Name = 'Windows Hello for Business';       Strength = 'Phishing-Resistant [OK]'; Recommended = 'Yes'; RiskIfEnabled = 'None'                                       }
                        @{ Id = 'microsoftAuthenticator';   Name = 'Microsoft Authenticator';          Strength = 'Strong (Passwordless capable) [OK]'; Recommended = 'Yes'; RiskIfEnabled = 'MFA fatigue if push-only'       }
                        @{ Id = 'temporaryAccessPass';      Name = 'Temporary Access Pass (TAP)';      Strength = 'Moderate [!]'; Recommended = 'Admin/Helpdesk only'; RiskIfEnabled = 'Misuse if not scoped correctly'        }
                        @{ Id = 'softwareOath';             Name = 'Software OATH Tokens (TOTP)';      Strength = 'Moderate [!]'; Recommended = 'Acceptable fallback'; RiskIfEnabled = 'Phishable'                             }
                        @{ Id = 'hardwareOath';             Name = 'Hardware OATH Tokens';             Strength = 'Moderate [!]'; Recommended = 'Niche use'; RiskIfEnabled = 'Phishable, device loss'                         }
                        @{ Id = 'sms';                      Name = 'SMS (Text Message)';               Strength = 'Weak [FAIL]';     Recommended = 'No -- disable'; RiskIfEnabled = 'SIM-swap, phishable'                        }
                        @{ Id = 'voice';                    Name = 'Voice Call';                       Strength = 'Weak [FAIL]';     Recommended = 'No -- disable'; RiskIfEnabled = 'Easily spoofed, phishable'                   }
                        @{ Id = 'email';                    Name = 'Email OTP';                        Strength = 'Weak [FAIL]';     Recommended = 'No -- disable'; RiskIfEnabled = 'Phishable, low assurance'                    }
                        @{ Id = 'qrCodePin';                Name = 'QR Code + PIN';                    Strength = 'Moderate [!]'; Recommended = 'Frontline workers only'; RiskIfEnabled = 'QR theft'                          }
                    )

                    foreach ($Meta in $MethodMeta) {
                        $Config = $Configs | Where-Object { $_.Id -eq $Meta.Id }
                        $State  = if ($Config) { $Config.State } else { 'notConfigured' }

                        $StateDisplay = switch ($State) {
                            'enabled'     { 'Enabled'         }
                            'disabled'    { 'Disabled'        }
                            default       { 'Not Configured'  }
                        }

                        $strInObj = [ordered] @{
                            'Authentication Method'    = $Meta.Name
                            'Strength / Classification'= $Meta.Strength
                            'Current State'            = $StateDisplay
                            'Recommended'              = $Meta.Recommended
                            'Risk if Enabled'          = $Meta.RiskIfEnabled
                        }
                        $StrengthObj.Add([pscustomobject]$strInObj) | Out-Null
                    }

                    $null = (& {
                        if ($HealthCheck.EntraID.MFA) {
                            # Flag weak methods that are enabled
                            $null = ($StrengthObj | Where-Object { $_.'Strength / Classification' -like '*Weak*' -and $_.'Current State' -eq 'Enabled' }        | Set-Style -Style Critical | Out-Null)
                            # Flag strong phishing-resistant methods that are disabled
                            $null = ($StrengthObj | Where-Object { $_.'Strength / Classification' -like '*Phishing-Resistant*' -and $_.'Current State' -ne 'Enabled' } | Set-Style -Style Warning  | Out-Null)
                            # Flag Authenticator disabled
                            $null = ($StrengthObj | Where-Object { $_.'Authentication Method' -eq 'Microsoft Authenticator' -and $_.'Current State' -ne 'Enabled' } | Set-Style -Style Warning  | Out-Null)
                        }
                    })

                    $StrTableParams = @{ Name = "Authentication Method Strength - $TenantId"; List = $false; ColumnWidths = 24, 24, 14, 20, 18 }
                    if ($Report.ShowTableCaptions) { $StrTableParams['Caption'] = "- $($StrTableParams.Name)" }
                    $StrengthObj | Table @StrTableParams

                    # Store for Excel export
                    $null = ($script:ExcelSheets['Auth Method Strength'] = $StrengthObj)

                } catch {
                    Write-AbrSectionError -Section 'Auth Method Strength Classification' -Message "$($_.Exception.Message)" 
                }
            }
            #endregion

            #------------------------------------------------------------------#
            #  2. Passwordless Readiness                                       #
            #------------------------------------------------------------------#
            Section -Style Heading2 'Passwordless Readiness' {
                Paragraph "Passwordless authentication eliminates the use of passwords entirely, replacing them with phishing-resistant factors such as FIDO2 security keys, Windows Hello for Business, or the Microsoft Authenticator app in passwordless phone sign-in mode. The following assesses the current passwordless deployment status in tenant $TenantId."
                BlankLine

                try {
                    $AuthPolicy  = Get-MgPolicyAuthenticationMethodPolicy -ErrorAction Stop
                    $Configs     = $AuthPolicy.AuthenticationMethodConfigurations

                    $PasswordlessMethods = @('fido2', 'microsoftAuthenticator', 'x509Certificate')
                    $PLEnabled = $PasswordlessMethods | ForEach-Object {
                        $C = $Configs | Where-Object { $_.Id -eq $_ }
                        if ($C -and $C.State -eq 'enabled') { $_ }
                    }

                    $FIDO2Enabled = ($Configs | Where-Object { $_.Id -eq 'fido2' -and $_.State -eq 'enabled' }) -ne $null
                    $AuthAppEnabled = ($Configs | Where-Object { $_.Id -eq 'microsoftAuthenticator' -and $_.State -eq 'enabled' }) -ne $null
                    $CBAEnabled = ($Configs | Where-Object { $_.Id -eq 'x509Certificate' -and $_.State -eq 'enabled' }) -ne $null

                    # Check if Microsoft Authenticator is configured for passwordless phone sign-in
                    $AuthAppPasswordless = $false
                    try {
                        $AuthAppConfig = Get-MgPolicyAuthenticationMethodPolicyAuthenticationMethodConfiguration `
                            -AuthenticationMethodConfigurationId 'microsoftAuthenticator' -ErrorAction SilentlyContinue
                        $AAProps = $AuthAppConfig.AdditionalProperties
                        $AuthAppPasswordless = ($AAProps.featureSettings.displayAppInformationRequiredState.state -eq 'enabled' -or
                                               $AAProps.isSoftwareOathEnabled -eq $false)
                    } catch { }

                    $PLObj = [System.Collections.ArrayList]::new()
                    $plInObj = [ordered] @{
                        'FIDO2 Security Keys Enabled'                              = if ($FIDO2Enabled) { 'Yes' } else { 'No' }
                        'Microsoft Authenticator Enabled'                          = if ($AuthAppEnabled) { 'Yes' } else { 'No' }
                        'Authenticator -- Passwordless Phone Sign-in Configured'    = if ($AuthAppPasswordless) { 'Yes' } else { 'No' }
                        'Certificate-Based Authentication (CBA) Enabled'           = if ($CBAEnabled) { 'Yes' } else { 'No' }
                        'Overall Passwordless Status'                              = if ($PLEnabled.Count -ge 1) {
                                                                                       "Partial ($($PLEnabled.Count)/3 passwordless methods enabled)"
                                                                                     } else { 'Not Deployed [FAIL]' }
                    }
                    $PLObj.Add([pscustomobject](ConvertTo-HashToYN $plInObj)) | Out-Null

                    $null = (& {
                        if ($HealthCheck.EntraID.MFA) {
                            $null = ($PLObj | Where-Object { $_.'Overall Passwordless Status' -like '*Not Deployed*' } | Set-Style -Style Critical | Out-Null)
                            $null = ($PLObj | Where-Object { $_.'Overall Passwordless Status' -like '*Partial*' }      | Set-Style -Style Warning  | Out-Null)
                            $null = ($PLObj | Where-Object { $_.'FIDO2 Security Keys Enabled' -eq 'No' }               | Set-Style -Style Warning  | Out-Null)
                            $null = ($PLObj | Where-Object { $_.'Microsoft Authenticator Enabled' -eq 'No' }           | Set-Style -Style Warning  | Out-Null)
                        }
                    })

                    $PLTableParams = @{ Name = "Passwordless Readiness - $TenantId"; List = $true; ColumnWidths = 65, 35 }
                    if ($Report.ShowTableCaptions) { $PLTableParams['Caption'] = "- $($PLTableParams.Name)" }
                    $PLObj | Table @PLTableParams

                    # Per-user passwordless registration
                    try {
                        Write-Host "    - Checking per-user passwordless method registration..."
                        # Use REST API directly - Get-MgReportCredentialUserRegistrationDetail requires PS7
                        $RegResponse = Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails?$top=999' -ErrorAction SilentlyContinue
                        $RegDetailsRaw = if ($RegResponse) { $RegResponse.value } else { @() }
                        while ($RegResponse -and $RegResponse.'@odata.nextLink') {
                            $RegResponse = Invoke-MgGraphRequest -Method GET -Uri $RegResponse.'@odata.nextLink' -ErrorAction SilentlyContinue
                            if ($RegResponse) { $RegDetailsRaw += $RegResponse.value }
                        }
                        $RegDetails = $RegDetailsRaw | ForEach-Object {
                            [PSCustomObject]@{
                                UserDisplayName  = $_.userDisplayName
                                UserPrincipalName= $_.userPrincipalName
                                IsMfaRegistered  = $_.isMfaRegistered
                                IsMfaCapable     = $_.isMfaCapable
                                IsSsprEnabled    = $_.isSsprEnabled
                                IsSsprRegistered = $_.isSsprRegistered
                                AuthMethods      = $_.authMethods
                            }
                        }

                        if ($RegDetails) {
                            # Users with at least one phishing-resistant method (FIDO2, CBA, WHfB)
                            $PLMethods = @('fido2', 'windowsHelloForBusiness', 'x509Certificate', 'passKeyDeviceBound', 'passKeyDeviceBoundAuthenticator')

                            $PLUsersObj = [System.Collections.ArrayList]::new()
                            foreach ($Reg in ($RegDetails | Sort-Object UserDisplayName)) {
                                $UserMethods  = if ($Reg.AuthMethods) { @($Reg.AuthMethods) } else { @() }
                                $HasPLMethod  = ($UserMethods | Where-Object { $PLMethods -contains $_ }).Count -gt 0
                                $PLMethodList = ($UserMethods | Where-Object { $PLMethods -contains $_ }) -join ', '

                                $plUserInObj = [ordered] @{
                                    'Display Name'                = $Reg.UserDisplayName
                                    'UPN'                         = $Reg.UserPrincipalName
                                    'MFA Registered'              = if ($Reg.IsMfaRegistered) { 'Yes' } else { 'No' }
                                    'Phishing-Resistant Method'   = if ($HasPLMethod) { $PLMethodList } else { 'None [FAIL]' }
                                    'Passwordless Capable'        = if ($HasPLMethod) { 'Yes' } else { 'No' }
                                    'All Registered Methods'      = if ($UserMethods) { $UserMethods -join ', ' } else { 'None' }
                                }
                                $PLUsersObj.Add([pscustomobject](ConvertTo-HashToYN $plUserInObj)) | Out-Null
                            }

                            $PLCoverage  = @($PLUsersObj | Where-Object { $_.'Passwordless Capable' -eq 'Yes' }).Count
                            $TotalUsers  = @($PLUsersObj).Count
                            $PLPct       = if ($TotalUsers -gt 0) { [math]::Round(($PLCoverage / $TotalUsers) * 100, 1) } else { 0 }

                            Paragraph "Phishing-resistant method coverage: $PLCoverage of $TotalUsers users ($PLPct%). Users without a phishing-resistant method are highlighted below."
                            BlankLine

                            $null = (& {
                                if ($HealthCheck.EntraID.MFA) {
                                    $null = ($PLUsersObj | Where-Object { $_.'Passwordless Capable' -eq 'No' } | Set-Style -Style Warning | Out-Null)
                                    $null = ($PLUsersObj | Where-Object { $_.'MFA Registered' -eq 'No' }       | Set-Style -Style Critical | Out-Null)
                                }
                            })

                            $PLUserTableParams = @{ Name = "Per-User Passwordless Registration - $TenantId"; List = $false; ColumnWidths = 18, 24, 10, 18, 12, 18 }
                    if ($Report.ShowTableCaptions) { $PLUserTableParams['Caption'] = "- $($PLUserTableParams.Name)" }
                            $PLUsersObj | Table @PLUserTableParams

                            # Store for Excel export
                            $null = ($script:ExcelSheets['Passwordless per User'] = $PLUsersObj)
                        }
                    } catch {
                        Write-AbrSectionError -Section 'Per-user passwordless registration' -Message "Passwordless registration data unavailable. Requires Reports.Read.All scope. Error: $($_.Exception.Message)"
                    }

                } catch {
                    Write-AbrSectionError -Section 'Passwordless Readiness' -Message "$($_.Exception.Message)" 
                }
            }
            #endregion

            #------------------------------------------------------------------#
            #  3. Legacy Authentication Exposure                               #
            #------------------------------------------------------------------#
            Section -Style Heading2 'Legacy Authentication Exposure' {
                Paragraph "Legacy authentication protocols (SMTP AUTH, IMAP, POP3, Exchange ActiveSync for legacy clients, MAPI over HTTP for older clients) do not support modern MFA and are a primary vector for password spray and brute-force attacks. A Conditional Access policy that BLOCKS legacy authentication (enforced, not report-only) is required."
                BlankLine

                try {
                    $CAPolicies = Get-MgIdentityConditionalAccessPolicy -All -ErrorAction Stop

                    # Find policies targeting legacy auth client app types
                    $LegacyBlockPolicies = $CAPolicies | Where-Object {
                        $ClientApps = $_.Conditions.ClientAppTypes
                        ($ClientApps -contains 'exchangeActiveSync' -or
                         $ClientApps -contains 'other') -and
                        $_.GrantControls.BuiltInControls -contains 'block'
                    }

                    $LegacyEnforced  = @($LegacyBlockPolicies | Where-Object { $_.State -eq 'enabled' }).Count
                    $LegacyReportOnly= @($LegacyBlockPolicies | Where-Object { $_.State -eq 'enabledForReportingButNotEnforced' }).Count

                    $LegacyObj = [System.Collections.ArrayList]::new()
                    $legInObj = [ordered] @{
                        'Legacy Auth Block Policy Found'          = if ($LegacyBlockPolicies.Count -gt 0) { 'Yes' } else { 'No' }
                        'Enforced Policies (Block Legacy Auth)'   = $LegacyEnforced
                        'Report-Only (Not Enforced)'              = $LegacyReportOnly
                        'Assessment'                              = if ($LegacyEnforced -gt 0) {
                                                                      '[OK] Legacy authentication is actively blocked.'
                                                                    } elseif ($LegacyReportOnly -gt 0) {
                                                                      '[!] Block policy exists but is in Report-Only mode -- NOT enforced. Attackers can still use legacy auth.'
                                                                    } else {
                                                                      '[FAIL] No legacy authentication block policy found. High risk of password spray / brute force attacks via IMAP, POP, SMTP AUTH.'
                                                                    }
                    }
                    $LegacyObj.Add([pscustomobject](ConvertTo-HashToYN $legInObj)) | Out-Null

                    $null = (& {
                        if ($HealthCheck.EntraID.MFA) {
                            $null = ($LegacyObj | Where-Object { $_.'Enforced Policies (Block Legacy Auth)' -eq '0' -and $_.'Report-Only (Not Enforced)' -eq '0' } | Set-Style -Style Critical | Out-Null)
                            $null = ($LegacyObj | Where-Object { $_.'Report-Only (Not Enforced)' -gt '0' -and $_.'Enforced Policies (Block Legacy Auth)' -eq '0' }   | Set-Style -Style Warning  | Out-Null)
                        }
                    })

                    $LegacyTableParams = @{ Name = "Legacy Authentication Exposure - $TenantId"; List = $true; ColumnWidths = 55, 45 }
                    if ($Report.ShowTableCaptions) { $LegacyTableParams['Caption'] = "- $($LegacyTableParams.Name)" }
                    $LegacyObj | Table @LegacyTableParams

                    # List matching policies
                    if ($LegacyBlockPolicies) {
                        $LegPolicyObj = [System.Collections.ArrayList]::new()
                        foreach ($P in $LegacyBlockPolicies) {
                            $lpInObj = [ordered] @{
                                'Policy Name'    = $P.DisplayName
                                'State'          = switch ($P.State) {
                                    'enabled'                             { 'Enabled [OK]' }
                                    'enabledForReportingButNotEnforced'   { 'Report-Only [!]' }
                                    'disabled'                            { 'Disabled [FAIL]' }
                                    default                               { $P.State }
                                }
                                'Client App Types' = ($P.Conditions.ClientAppTypes -join ', ')
                                'Grant'            = ($P.GrantControls.BuiltInControls -join ', ')
                            }
                            $LegPolicyObj.Add([pscustomobject]$lpInObj) | Out-Null
                        }
                        $LegPTableParams = @{ Name = "Legacy Auth Block Policies - $TenantId"; List = $false; ColumnWidths = 36, 18, 26, 20 }
                    if ($Report.ShowTableCaptions) { $LegPTableParams['Caption'] = "- $($LegPTableParams.Name)" }
                        $LegPolicyObj | Table @LegPTableParams
                    }

                } catch {
                    Write-AbrSectionError -Section 'Legacy Authentication Exposure' -Message "$($_.Exception.Message)" 
                }
            }
            #endregion

            #------------------------------------------------------------------#
            #  4. Trusted IPs & App Passwords (Legacy Per-User MFA Risks)      #
            #------------------------------------------------------------------#
            Section -Style Heading2 'Trusted IPs and App Passwords' {
                Paragraph "Trusted IPs and App Passwords are legacy constructs from the per-user MFA era. Trusted IPs allow users to bypass MFA entirely when connecting from those IP ranges -- if an attacker gains corporate network or VPN access they will skip MFA. App Passwords bypass Conditional Access controls completely. Both should be removed and replaced with Conditional Access Named Locations."
                BlankLine

                # Report what we know from CA policies (Named Locations used vs Trusted IPs)
                # Note: Legacy Trusted IPs (from the per-user MFA portal) cannot be read via Graph API v1.0.
                # Detection is based on CA policy references to the 'AllTrusted' built-in location only.
                try {
                    $CAPolicies = Get-MgIdentityConditionalAccessPolicy -All -ErrorAction Stop

                    # Any policy referencing AllTrusted as a location exclusion indicates Trusted IPs still in use
                    $TrustedIPUsage = $CAPolicies | Where-Object {
                        $_.Conditions.Locations.ExcludeLocations -contains 'AllTrusted' -or
                        $_.Conditions.Locations.IncludeLocations -contains 'AllTrusted'
                    }

                    $TrustedIPObj = [System.Collections.ArrayList]::new()
                    $trustedInObj = [ordered] @{
                        'CA Policies Referencing Trusted IPs (AllTrusted)'  = @($TrustedIPUsage).Count
                        'Policies Using Trusted IP Location Exclusions'     = if ($TrustedIPUsage) { ($TrustedIPUsage.DisplayName -join ', ') } else { 'None detected via CA' }
                        'Recommendation'                                    = if ($TrustedIPUsage.Count -gt 0) {
                                                                                '[!] Trusted IP exclusions detected in CA policies. Migrate to Named Locations and remove legacy Trusted IPs from the per-user MFA portal.'
                                                                              } else {
                                                                                '[OK] No Trusted IP exclusions detected in CA policies. Verify in the legacy MFA portal that no Trusted IPs remain.'
                                                                              }
                        'App Passwords Assessment'                          = 'Verify in legacy MFA portal (https://account.activedirectory.windowsazure.com/usermanagement/mfasettings.aspx) that App Passwords are disabled.'
                    }
                    $TrustedIPObj.Add([pscustomobject]$trustedInObj) | Out-Null
                    $null = (& {
                        if ($HealthCheck.EntraID.MFA) {
                        $null = ($TrustedIPObj | Where-Object { [int]$_.'CA Policies Referencing Trusted IPs (AllTrusted)' -gt 0 } | Set-Style -Style Warning | Out-Null)
                        }
                    })

                    $TrustedTableParams = @{ Name = "Trusted IPs and App Passwords - $TenantId"; List = $true; ColumnWidths = 55, 45 }
                    if ($Report.ShowTableCaptions) { $TrustedTableParams['Caption'] = "- $($TrustedTableParams.Name)" }
                    $TrustedIPObj | Table @TrustedTableParams

                } catch {
                    Write-AbrSectionError -Section 'Trusted IPs Assessment' -Message "$($_.Exception.Message)" 
                }
            }
            #endregion

            #------------------------------------------------------------------#
            #  5. Break-Glass Account Assessment                               #
            #------------------------------------------------------------------#
            Section -Style Heading2 'Break-Glass (Emergency Access) Accounts' {
                Paragraph "Break-glass accounts are emergency administrator accounts that must be excluded from all Conditional Access policies. Without them, a misconfigured CA policy can lock all administrators out of the tenant. Best practice is to have at least two break-glass accounts that are cloud-only, have strong randomly generated passwords, are not assigned licences (no email), are monitored via sign-in alerts, and are excluded from ALL CA policies."
                BlankLine

                try {
                    $CAPolicies = Get-MgIdentityConditionalAccessPolicy -All `
                        -Property Id,DisplayName,State,Conditions -ErrorAction Stop

                    # Collect all principals explicitly excluded from ALL CA policies
                    $AllExcludedUsers = @{}
                    foreach ($Policy in ($CAPolicies | Where-Object { $_.State -eq 'enabled' })) {
                        $ExclUsers = $Policy.Conditions.Users.ExcludeUsers
                        foreach ($UserId in $ExclUsers) {
                            if (-not $AllExcludedUsers.ContainsKey($UserId)) {
                                $AllExcludedUsers[$UserId] = [System.Collections.ArrayList]::new()
                            }
                            $null = $AllExcludedUsers[$UserId].Add($Policy.DisplayName)
                        }
                    }

                    # Users excluded from ALL enabled CA policies = break-glass candidates
                    $TotalEnabledPolicies = @($CAPolicies | Where-Object { $_.State -eq 'enabled' }).Count
                    $BreakGlassCandidates = $AllExcludedUsers.GetEnumerator() |
                        Where-Object { $_.Value.Count -eq $TotalEnabledPolicies }

                    $BGObj = [System.Collections.ArrayList]::new()

                    if ($BreakGlassCandidates) {
                        foreach ($BG in $BreakGlassCandidates) {
                            try {
                                $UserDetail = Get-MgUser -UserId $BG.Key -Property DisplayName,UserPrincipalName,AccountEnabled,AssignedLicenses -ErrorAction SilentlyContinue
                                $bgInObj = [ordered] @{
                                    'Display Name'              = if ($UserDetail) { $UserDetail.DisplayName } else { $BG.Key }
                                    'UPN'                       = if ($UserDetail) { $UserDetail.UserPrincipalName } else { '--' }
                                    'Account Enabled'           = if ($UserDetail) { $UserDetail.AccountEnabled } else { '--' }
                                    'Licensed (should be No)'   = if ($UserDetail) { ($UserDetail.AssignedLicenses.Count -gt 0) } else { '--' }
                                    'Excluded From Policies'    = $BG.Value.Count
                                }
                                $BGObj.Add([pscustomobject](ConvertTo-HashToYN $bgInObj)) | Out-Null
                            } catch {
                                Write-AbrSectionError -Section 'Break-glass user lookup' -Message "$($_.Exception.Message)" 
                            }
                        }
                    $null = (& {
                        if ($HealthCheck.EntraID.MFA) {
                        $null = ($BGObj | Where-Object { $_.'Licensed (should be No)' -eq 'Yes' } | Set-Style -Style Warning | Out-Null)
                        }
                    })

                        $BGTableParams = @{ Name = "Break-Glass Candidates - $TenantId"; List = $false; ColumnWidths = 22, 30, 14, 18, 16 }
                    if ($Report.ShowTableCaptions) { $BGTableParams['Caption'] = "- $($BGTableParams.Name)" }
                        $BGObj | Table @BGTableParams

                        Paragraph "Recommendation: Confirm these accounts are intentional break-glass accounts. Ensure they have strong, randomly generated passwords stored in a secure vault (not in a password manager), are monitored via Microsoft Sentinel or Entra sign-in alerts, and do not have email licences assigned."

                        # Store for Excel export
                        $null = ($script:ExcelSheets['Break-Glass Accounts'] = $BGObj)

                    } else {
                        $NoBGObj = [System.Collections.ArrayList]::new()
                        $noBgInObj = [ordered] @{
                            'Break-Glass Accounts Detected' = $false
                            'Risk'                          = 'CRITICAL -- No accounts are excluded from all CA policies. A CA misconfiguration could lock all administrators out of the tenant.'
                            'Recommendation'                = 'Create at least two emergency admin accounts (e.g. breakglass-admin1@domain.com), exclude them from ALL CA policies, store credentials in a secure vault, and configure sign-in alerts.'
                        }
                        $NoBGObj.Add([pscustomobject](ConvertTo-HashToYN $noBgInObj)) | Out-Null

                        $null = (& {if ($HealthCheck.EntraID.MFA) {
                            $null = ($NoBGObj | Set-Style -Style Critical | Out-Null)
                        }})

                        $NoBGTableParams = @{ Name = "Break-Glass Assessment - $TenantId"; List = $true; ColumnWidths = 35, 65 }
                    if ($Report.ShowTableCaptions) { $NoBGTableParams['Caption'] = "- $($NoBGTableParams.Name)" }
                        $NoBGObj | Table @NoBGTableParams
                    }
                } catch {
                    Write-AbrSectionError -Section 'Break-Glass Assessment' -Message "$($_.Exception.Message)" 
                }
            }
            #endregion

            #------------------------------------------------------------------#
            #  6. Conditional Access Coverage Assessment                       #
            #------------------------------------------------------------------#
            Section -Style Heading2 'Conditional Access Coverage Assessment' {
                Paragraph "The following table assesses the overall Conditional Access policy coverage across key control areas for tenant $TenantId."
                BlankLine

                try {
                    $CAPolicies = Get-MgIdentityConditionalAccessPolicy -All -ErrorAction Stop
                    $Enabled    = $CAPolicies | Where-Object { $_.State -eq 'enabled' }
                    $ReportOnly = $CAPolicies | Where-Object { $_.State -eq 'enabledForReportingButNotEnforced' }

                    # Check: Is MFA required for all users?
                    $MFAAllUsers = $Enabled | Where-Object {
                        $_.Conditions.Users.IncludeUsers -contains 'All' -and
                        $_.GrantControls.BuiltInControls -contains 'mfa'
                    }

                    # Check: Is MFA required for admins/privileged roles?
                    $MFAAdmins = $Enabled | Where-Object {
                        $_.Conditions.Users.IncludeRoles -and
                        $_.GrantControls.BuiltInControls -contains 'mfa'
                    }

                    # Check: Is device compliance required?
                    $DevCompliance = $Enabled | Where-Object {
                        $_.GrantControls.BuiltInControls -contains 'compliantDevice'
                    }

                    # Check: Is there a risk-based CA policy?
                    $RiskBased = $Enabled | Where-Object {
                        $_.Conditions.SignInRiskLevels -or $_.Conditions.UserRiskLevels
                    }

                    # Check: Is CAE configured? (look for custom controls or session policies)
                    $CAESession = $Enabled | Where-Object {
                        $_.SessionControls -and
                        ($_.SessionControls.ContinuousAccessEvaluation -ne $null -or
                         $_.SessionControls.SignInFrequency -ne $null)
                    }

                    # Check: Admin session frequency <= 4h?
                    $AdminSessionShort = $Enabled | Where-Object {
                        $_.Conditions.Users.IncludeRoles -and
                        $_.SessionControls.SignInFrequency -and
                        $_.SessionControls.SignInFrequency.Type -eq 'hours' -and
                        $_.SessionControls.SignInFrequency.Value -le 4
                    }

                    # Check: Persistent browser sessions blocked on unmanaged?
                    $PersistentBlocked = $Enabled | Where-Object {
                        $_.SessionControls.PersistentBrowser -and
                        $_.SessionControls.PersistentBrowser.Mode -eq 'never'
                    }

                    # Check: Passwordless / phishing-resistant MFA enforced for admins?
                    $PhishResistantAdmins = $Enabled | Where-Object {
                        $_.Conditions.Users.IncludeRoles -and
                        ($_.GrantControls.AuthenticationStrength -ne $null -or
                         $_.GrantControls.BuiltInControls -contains 'compliantDevice')
                    }

                    $CoverageObj = [System.Collections.ArrayList]::new()
                    $coverageData = @(
                        @{ Control = 'MFA required for All Users';                            Status = ($MFAAllUsers.Count -gt 0);        Risk = 'HIGH -- Users can sign in without MFA'                                        }
                        @{ Control = 'MFA required for Admin / Privileged Roles';             Status = ($MFAAdmins.Count -gt 0);          Risk = 'HIGH -- Admins unprotected by MFA'                                            }
                        @{ Control = 'Phishing-Resistant MFA for Admins (FIDO2/CBA/WHfB)';   Status = ($PhishResistantAdmins.Count -gt 0); Risk = 'HIGH -- Admin accounts phishable'                                           }
                        @{ Control = 'Device Compliance Required';                            Status = ($DevCompliance.Count -gt 0);      Risk = 'MEDIUM -- Unmanaged devices can access resources'                             }
                        @{ Control = 'Legacy Authentication Blocked (enforced)';              Status = ($Enabled | Where-Object { $_.Conditions.ClientAppTypes -contains 'exchangeActiveSync' -and $_.GrantControls.BuiltInControls -contains 'block' }).Count -gt 0; Risk = 'HIGH -- Password spray risk via legacy protocols' }
                        @{ Control = 'Risk-Based CA Policies (sign-in/user risk)';            Status = ($RiskBased.Count -gt 0);          Risk = 'MEDIUM -- Risky sign-ins not dynamically challenged'                         }
                        @{ Control = 'Admin Session Lifetime <= 4h';                          Status = ($AdminSessionShort.Count -gt 0);  Risk = 'MEDIUM -- Long-lived admin tokens increase attack window'                     }
                        @{ Control = 'Persistent Browser Sessions Blocked (unmanaged)';       Status = ($PersistentBlocked.Count -gt 0);  Risk = 'MEDIUM -- Token persistence across browser sessions'                         }
                        @{ Control = 'Session Controls Configured (CAE/Frequency)';           Status = ($CAESession.Count -gt 0);         Risk = 'MEDIUM -- Stolen tokens not revoked promptly'                                 }
                        @{ Control = 'Report-Only Policies Present (review needed)';          Status = ($ReportOnly.Count -eq 0);         Risk = if ($ReportOnly.Count -gt 0) { "[!] $($ReportOnly.Count) policies in report-only -- not enforced" } else { 'N/A' } }
                    )

                    foreach ($C in $coverageData) {
                        $covInObj = [ordered] @{
                            'Control Area'      = $C.Control
                            'Status'            = if ($C.Status) { '[OK] Covered' } else { '[FAIL] Gap' }
                            'Risk if Not Covered' = if (-not $C.Status) { $C.Risk } else { 'N/A' }
                        }
                        $CoverageObj.Add([pscustomobject]$covInObj) | Out-Null
                    }

                    $null = (& {
                        if ($HealthCheck.EntraID.ConditionalAccess) {
                            $null = ($CoverageObj | Where-Object { $_.'Status' -eq '[FAIL] Gap' -and $_.'Risk if Not Covered' -like 'HIGH*' }   | Set-Style -Style Critical | Out-Null)
                            $null = ($CoverageObj | Where-Object { $_.'Status' -eq '[FAIL] Gap' -and $_.'Risk if Not Covered' -like 'MEDIUM*' } | Set-Style -Style Warning  | Out-Null)
                        }
                    })

                    $CovTableParams = @{ Name = "CA Coverage Assessment - $TenantId"; List = $false; ColumnWidths = 42, 14, 44 }
                    if ($Report.ShowTableCaptions) { $CovTableParams['Caption'] = "- $($CovTableParams.Name)" }
                    $CoverageObj | Table @CovTableParams

                    # Store for Excel export
                    $null = ($script:ExcelSheets['CA Coverage Assessment'] = $CoverageObj)

                } catch {
                    Write-AbrSectionError -Section 'CA Coverage Assessment' -Message "$($_.Exception.Message)" 
                }
            }
            #endregion

            #------------------------------------------------------------------#
            #  7. Continuous Access Evaluation (CAE) Advisory                  #
            #------------------------------------------------------------------#
            Section -Style Heading2 'Continuous Access Evaluation (CAE)' {
                Paragraph "Continuous Access Evaluation (CAE) allows token revocation in near real time when a user is disabled, their password is reset, their IP changes, or a risky sign-in is detected -- rather than waiting for the standard 60-minute token lifetime to expire. CAE is supported by Exchange Online, SharePoint Online, OneDrive for Business, Teams (partial), and Microsoft Graph."
                BlankLine

                try {
                    $CAEObj = [System.Collections.ArrayList]::new()
                    $caeInObj = [ordered] @{
                        'CAE Enforcement'             = 'Enabled by default for supported services in Entra ID tenants. No CA policy is required to activate CAE -- it is on by default for supported workloads.'
                        'Supported Services'          = 'Exchange Online [OK] | SharePoint Online [OK] | OneDrive for Business [OK] | Teams [!] (partial) | Office Web Apps [FAIL]'
                        'CAE + CA Policy Recommended' = 'Configure Sign-In Frequency in CA policies (8-12h for users, 1-4h for admins) to complement CAE with explicit session controls.'
                        'Recommendation'              = 'Verify CAE is not explicitly disabled. Add Sign-In Frequency CA policies for admin roles (1-4h) and all users (8-12h). Block persistent browser sessions on unmanaged devices.'
                    }
                    $CAEObj.Add([pscustomobject]$caeInObj) | Out-Null

                    $CAETableParams = @{ Name = "CAE Advisory - $TenantId"; List = $true; ColumnWidths = 35, 65 }
                        if ($Report.ShowTableCaptions) { $CAETableParams['Caption'] = "- $($CAETableParams.Name)" }
                    $CAEObj | Table @CAETableParams

                    # CAE Service Support Matrix
                    $CAEMatrixObj = [System.Collections.ArrayList]::new()
                    $caeMatrix = @(
                        @{ App = 'Outlook / Exchange Online'; Web = '[OK]'; Win32 = '[OK]'; iOS = '[OK]'; Android = '[OK]'; Mac = '[OK]' }
                        @{ App = 'OneDrive';                  Web = '[OK]'; Win32 = '[OK]'; iOS = '[OK]'; Android = '[OK]'; Mac = '[OK]' }
                        @{ App = 'SharePoint Online';         Web = '[OK]'; Win32 = '[FAIL]'; iOS = '[OK]'; Android = '[OK]'; Mac = '[FAIL]' }
                        @{ App = 'Teams';                     Web = '[!]'; Win32 = '[!]'; iOS = '[!]'; Android = '[!]'; Mac = '[!]' }
                        @{ App = 'Office Apps';               Web = '[FAIL]'; Win32 = '[OK]'; iOS = '[OK]'; Android = '[OK]'; Mac = '[OK]' }
                    )
                    foreach ($R in $caeMatrix) {
                        $matrixInObj = [ordered] @{
                            'Workload'  = $R.App
                            'Web'       = $R.Web
                            'Win32'     = $R.Win32
                            'iOS'       = $R.iOS
                            'Android'   = $R.Android
                            'Mac'       = $R.Mac
                        }
                        $CAEMatrixObj.Add([pscustomobject]$matrixInObj) | Out-Null
                    }

                    $CAEMatrixTableParams = @{ Name = "CAE Service Support Matrix - $TenantId"; List = $false; ColumnWidths = 34, 13, 13, 13, 13, 14 }
                        if ($Report.ShowTableCaptions) { $CAEMatrixTableParams['Caption'] = "- $($CAEMatrixTableParams.Name)" }
                    $CAEMatrixObj | Table @CAEMatrixTableParams
                } catch {
                    Write-AbrSectionError -Section 'CAE Advisory' -Message "$($_.Exception.Message)"
                }
            }
            #endregion

            #------------------------------------------------------------------#
            #  8. Token Protection Advisory                                     #
            #------------------------------------------------------------------#
            Section -Style Heading2 'Token Protection' {
                Paragraph "Token Protection binds access tokens and refresh tokens to the device TPM, preventing token replay attacks where a stolen token is replayed on a different device. It is currently available for Windows 10/11 native clients (e.g. Teams, OneDrive, Exchange PowerShell). macOS and iOS support is in preview."
                BlankLine

                try {
                    $CAPolicies = Get-MgIdentityConditionalAccessPolicy -All -ErrorAction Stop

                    # Fix #4 -- Token Protection detection uses the correct sessionControls.tokenProtection
                    # property (AdditionalProperties key) or explicit display name conventions.
                    # SignInFrequency is unrelated to token protection and has been removed from this check.
                    $TokenProtPolicies = $CAPolicies | Where-Object {
                        (
                            # Correct API property: sessionControls.tokenProtection (Graph returns in AdditionalProperties)
                            ($_.SessionControls -and
                             $_.SessionControls.AdditionalProperties -and
                             $_.SessionControls.AdditionalProperties.Keys -contains 'tokenProtection')
                        ) -or (
                            # Fallback: naming convention detection for tenants using standard naming
                            $_.DisplayName -like '*token*protection*' -or
                            $_.DisplayName -like '*token*binding*' -or
                            $_.DisplayName -like '*Token Protection*'
                        )
                    }

                    $TPObj = [System.Collections.ArrayList]::new()
                    $tpInObj = [ordered] @{
                        'Token Protection CA Policies Found'    = @($TokenProtPolicies).Count
                        'Matching Policy Names'                 = if ($TokenProtPolicies) { ($TokenProtPolicies.DisplayName -join ', ') } else { 'None detected' }
                        'Supported Platforms'                   = '[OK] Windows 10/11 | [!] macOS/iOS (Preview) | [FAIL] Other platforms not supported'
                        'Supported Apps'                        = 'Teams, OneDrive, Power BI, Exchange PowerShell (native Windows clients only)'
                        'Unsupported Scenarios'                 = 'Browser sessions, perpetual Office clients, SharePoint PowerShell, Power Automate hosted machines, Azure Virtual Desktop, Windows Autopilot self-deploy'
                        'Recommendation'                        = if (@($TokenProtPolicies).Count -gt 0) {
                                                                    '[OK] Token Protection policy detected. Validate scope covers admin and privileged roles on Windows clients. Roll out in report-only mode first then enforce.'
                                                                  } else {
                                                                    '[!] No explicit Token Protection CA policy detected. Consider implementing for admin roles and high-privileged users on Windows devices to neutralize token replay attacks.'
                                                                  }
                    }
                    $TPObj.Add([pscustomobject]$tpInObj) | Out-Null
                    $null = (& {if ($HealthCheck.EntraID.ConditionalAccess) {
                    $null = ($TPObj | Where-Object { $_.'Token Protection CA Policies Found' -eq '0' } | Set-Style -Style Warning | Out-Null)
                    }})

                    $TPTableParams = @{ Name = "Token Protection Advisory - $TenantId"; List = $true; ColumnWidths = 40, 60 }
                    if ($Report.ShowTableCaptions) { $TPTableParams['Caption'] = "- $($TPTableParams.Name)" }
                    $TPObj | Table @TPTableParams

                } catch {
                    Write-AbrSectionError -Section 'Token Protection Advisory' -Message "$($_.Exception.Message)" 
                }
            }
            #endregion

        } # end Section Security Posture
    }

    end {
        Show-AbrDebugExecutionTime -End -TitleMessage 'Security Posture'
    }
}
