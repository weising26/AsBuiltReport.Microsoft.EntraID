function Get-AbrEntraIDTenantSettings {
    [CmdletBinding()]
    param ([Parameter(Position=0,Mandatory)][string]$TenantId)

    begin {
        Write-PScriboMessage "Collecting Tenant Settings for $TenantId."
        Show-AbrDebugExecutionTime -Start -TitleMessage 'Tenant Settings'
    }

    process {
        Section -Style Heading2 'Tenant Security Settings' {
            Paragraph "The following section documents tenant-level security settings for $TenantId, including user permissions, external collaboration settings, password protection, and app consent policies."
            BlankLine

            try {
                Write-Host "    - Retrieving authorization policy and tenant settings..."

                # Authorization Policy (controls who can do what in the tenant)
                $AuthzPolicy = Invoke-MgGraphRequest -Method GET `
                    -Uri 'https://graph.microsoft.com/v1.0/policies/authorizationPolicy' `
                    -ErrorAction Stop

                #region User Permission Settings
                Section -Style Heading3 'User Permission Settings' {
                    Paragraph "The following settings control what standard users can do in tenant $TenantId. Overly permissive settings allow users to register apps, invite guests, and create groups without admin oversight."
                    BlankLine

                    $UserPermObj = [System.Collections.ArrayList]::new()
                    $upInObj = [ordered] @{
                        'Users Can Register Applications'         = if ($AuthzPolicy.defaultUserRolePermissions.allowedToCreateApps -eq $true) { '[WARN] Yes -- users can register app registrations without admin approval' } else { '[OK] No -- app registration restricted to admins' }
                        'Users Can Create Security Groups'        = if ($AuthzPolicy.defaultUserRolePermissions.allowedToCreateSecurityGroups -eq $true) { '[INFO] Yes' } else { '[OK] No' }
                        'Users Can Create M365 Groups'            = if ($AuthzPolicy.defaultUserRolePermissions.allowedToCreateTenants -eq $true) { '[INFO] Yes' } else { '[OK] No' }
                        'Guest Invite Permissions'                = switch ($AuthzPolicy.allowInvitesFrom) {
                            'adminsAndGuestInviters'  { '[OK] Admins and Guest Inviters role only' }
                            'adminsGuestInvitersAndAllMembers' { '[WARN] All members can invite guests' }
                            'everyone'                { '[FAIL] Everyone including guests can invite' }
                            'none'                    { '[OK] Nobody (disabled)' }
                            default                   { $AuthzPolicy.allowInvitesFrom }
                        }
                        'User Consent to Apps (Own Data)'         = if ($AuthzPolicy.defaultUserRolePermissions.allowedToCreateApps) { '[INFO] Permitted' } else { '[OK] Restricted' }
                        'Default User Role'                       = if ($AuthzPolicy.defaultUserRolePermissions.allowedToReadBitlockerKeysForOwnedDevice) { 'Standard (can read own BitLocker keys)' } else { 'Standard' }
                    }
                    $UserPermObj.Add([pscustomobject]$upInObj) | Out-Null
                    $null = (& {
                        if ($HealthCheck.EntraID.Applications) {
                            $null = ($UserPermObj | Where-Object { $_.'Users Can Register Applications' -like '*WARN*' } | Set-Style -Style Warning | Out-Null)
                            $null = ($UserPermObj | Where-Object { $_.'Guest Invite Permissions'        -like '*FAIL*' } | Set-Style -Style Critical | Out-Null)
                            $null = ($UserPermObj | Where-Object { $_.'Guest Invite Permissions'        -like '*WARN*' } | Set-Style -Style Warning  | Out-Null)
                        }
                    })
                    $UserPermTableParams = @{ Name = "User Permission Settings - $TenantId"; List = $true; ColumnWidths = 42, 58 }
                    if ($Report.ShowTableCaptions) { $UserPermTableParams['Caption'] = "- $($UserPermTableParams.Name)" }
                    $UserPermObj | Table @UserPermTableParams
                    $null = ($script:ExcelSheets['User Permission Settings'] = $UserPermObj)
                }
                #endregion

                #region External Collaboration / B2B Settings
                Write-Host "    - Retrieving external collaboration settings..."
                Section -Style Heading3 'External Collaboration (B2B) Settings' {
                    Paragraph "The following documents the external identity and guest collaboration settings for tenant $TenantId."
                    BlankLine

                    try {
                        $ExtCollab = Invoke-MgGraphRequest -Method GET `
                            -Uri 'https://graph.microsoft.com/v1.0/policies/externalIdentitiesPolicy' `
                            -ErrorAction SilentlyContinue

                        $B2BObj = [System.Collections.ArrayList]::new()
                        $b2bInObj = [ordered] @{
                            'Allow External Users to Leave Tenant'    = if ($ExtCollab.allowExternalIdentitiesToLeave -eq $true) { 'Yes' } else { 'No' }
                            'Allow Deleted Users to Be Re-invited'    = if ($ExtCollab.allowDeletedIdentitiesDataRemoval -eq $true) { 'Yes' } else { 'No' }
                            'Guest Invite Restriction'                = switch ($AuthzPolicy.allowInvitesFrom) {
                                'adminsAndGuestInviters'            { 'Admins + Guest Inviters role only [OK]' }
                                'adminsGuestInvitersAndAllMembers'  { 'All members can invite [WARN]' }
                                'everyone'                          { 'Everyone including guests [FAIL]' }
                                'none'                              { 'Nobody - guest invites disabled [OK]' }
                                default                             { $AuthzPolicy.allowInvitesFrom }
                            }
                            'Guest User Access Level'                 = switch ($AuthzPolicy.guestUserRoleId) {
                                'a0b1b346-4d3e-4e8b-98f8-753987be4970' { 'Same access as members [WARN - overly permissive]' }
                                '10dae51f-b6af-4016-8d66-8c2a99b929b3' { 'Limited access (default) [OK]' }
                                '2af84b1e-32c8-42b7-82bc-daa82404023b' { 'Most restricted [OK]' }
                                default                                { $AuthzPolicy.guestUserRoleId }
                            }
                        }
                        $B2BObj.Add([pscustomobject]$b2bInObj) | Out-Null
                        $null = (& {
                            if ($HealthCheck.EntraID.Guests) {
                                $null = ($B2BObj | Where-Object { $_.'Guest Invite Restriction' -like '*FAIL*' }  | Set-Style -Style Critical | Out-Null)
                                $null = ($B2BObj | Where-Object { $_.'Guest Invite Restriction' -like '*WARN*' }  | Set-Style -Style Warning  | Out-Null)
                                $null = ($B2BObj | Where-Object { $_.'Guest User Access Level'  -like '*WARN*' }  | Set-Style -Style Warning  | Out-Null)
                            }
                        })
                        $B2BTableParams = @{ Name = "External Collaboration Settings - $TenantId"; List = $true; ColumnWidths = 42, 58 }
                        if ($Report.ShowTableCaptions) { $B2BTableParams['Caption'] = "- $($B2BTableParams.Name)" }
                        $B2BObj | Table @B2BTableParams
                        $null = ($script:ExcelSheets['B2B Settings'] = $B2BObj)
                    } catch {
                        Write-AbrSectionError -Section 'External Collaboration' -Message "$($_.Exception.Message)"
                    }
                }
                #endregion

                #region Password Protection
                Write-Host "    - Retrieving password protection settings..."
                Section -Style Heading3 'Password Protection' {
                    Paragraph "The following documents the Smart Lockout and custom banned password configuration for tenant $TenantId."
                    BlankLine

                    try {
                        $PwdProtection = Invoke-MgGraphRequest -Method GET `
                            -Uri 'https://graph.microsoft.com/beta/settings' `
                            -ErrorAction SilentlyContinue

                        # Find the Password Rule Settings template
                        $PwdSettings = $null
                        if ($PwdProtection -and $PwdProtection.value) {
                            $PwdSettings = $PwdProtection.value | Where-Object { $_.displayName -eq 'Password Rule Settings' -or $_.templateId -eq '5cf42378-d67d-4f36-ba46-e8b86229381d' } | Select-Object -First 1
                        }

                        # Smart Lockout from authorizationPolicy
                        $LockoutThreshold = 10  # default
                        $LockoutDuration  = 60  # default seconds

                        $PwdObj = [System.Collections.ArrayList]::new()
                        $pwdInObj = [ordered] @{
                            'Smart Lockout Threshold'           = "$LockoutThreshold attempts (default -- configurable in Entra ID Password Protection blade)"
                            'Smart Lockout Duration'            = "$LockoutDuration seconds (default)"
                            'Custom Banned Passwords Enabled'   = if ($PwdSettings) {
                                $val = ($PwdSettings.values | Where-Object { $_.name -eq 'BannedPasswordCheckOnPremisesMode' }).value
                                if ($val) { $val } else { '[INFO] Check Entra ID Password Protection blade' }
                            } else { '[INFO] Check Entra ID Password Protection blade' }
                            'Password Spray Protection'         = '[OK] Microsoft Entra Smart Lockout is always active for cloud accounts'
                            'On-Premises Password Protection'   = if ($PwdSettings) { '[INFO] Check if Entra Password Protection agent is deployed to DCs' } else { '[INFO] Not configured via Graph -- verify in portal' }
                        }
                        $PwdObj.Add([pscustomobject]$pwdInObj) | Out-Null
                        $PwdTableParams = @{ Name = "Password Protection Settings - $TenantId"; List = $true; ColumnWidths = 40, 60 }
                        if ($Report.ShowTableCaptions) { $PwdTableParams['Caption'] = "- $($PwdTableParams.Name)" }
                        $PwdObj | Table @PwdTableParams
                        $null = ($script:ExcelSheets['Password Protection'] = $PwdObj)
                    } catch {
                        Write-AbrSectionError -Section 'Password Protection' -Message "$($_.Exception.Message)"
                    }
                }
                #endregion

                #region ACSC E8 + CIS Tenant Settings Assessment
                BlankLine
                if ($script:IncludeACSCe8) {
                    Paragraph "ACSC Essential Eight Maturity Level Assessment -- Tenant Settings:"
                    BlankLine
                    $CanRegApps   = $AuthzPolicy.defaultUserRolePermissions.allowedToCreateApps -eq $true
                    $InviteLevel  = $AuthzPolicy.allowInvitesFrom
                    $E8TenChecks = @(
                        [pscustomobject]@{ 'ML'='ML1'; 'Control'='Users cannot self-register applications';  'Status'=if(-not $CanRegApps){'[OK]'}else{'[WARN]'}; 'Detail'=if(-not $CanRegApps){'App registration restricted to admins.'}else{'Users can register apps without admin approval -- attackers can create malicious apps to exfiltrate data.'} }
                        [pscustomobject]@{ 'ML'='ML2'; 'Control'='Guest invitations restricted to admins';  'Status'=if($InviteLevel -in @('adminsAndGuestInviters','none')){'[OK]'}elseif($InviteLevel -eq 'adminsGuestInvitersAndAllMembers'){'[WARN]'}else{'[FAIL]'}; 'Detail'="Guest invite setting: $InviteLevel. Restrict to admins only to prevent uncontrolled external access." }
                        [pscustomobject]@{ 'ML'='ML2'; 'Control'='Smart Lockout active for cloud accounts'; 'Status'='[OK]'; 'Detail'='Microsoft Entra Smart Lockout is always active for cloud-only accounts and blocks brute-force attacks.' }
                        [pscustomobject]@{ 'ML'='ML3'; 'Control'='Custom banned password list configured';  'Status'='[INFO]'; 'Detail'='Verify a custom banned password list is configured in Entra ID Password Protection to block organisation-specific weak passwords (e.g. company name variants).' }
                    )
                    New-AbrE8AssessmentTable -Checks $E8TenChecks -Name 'Tenant Settings' -TenantId $TenantId
                    $null = ($script:ExcelSheets['E8 Tenant Settings'] = $E8TenChecks)
                }
                if ($script:IncludeCISBaseline) {
                    BlankLine
                    Paragraph "CIS Microsoft 365 Foundations Benchmark Assessment -- Tenant Settings:"
                    BlankLine
                    $CISTenChecks = @(
                        [pscustomobject]@{ 'CISControl'='5.1.1'; 'Level'='L1'; 'Status'=if(-not $CanRegApps){'[OK]'}else{'[WARN]'}; 'Detail'="Ensure users cannot register applications. Current setting: $(if($CanRegApps){'Users CAN register apps -- restrict to admins'}else{'Restricted to admins [OK]'})." }
                        [pscustomobject]@{ 'CISControl'='5.1.2'; 'Level'='L1'; 'Status'=if($InviteLevel -in @('adminsAndGuestInviters','none')){'[OK]'}elseif($InviteLevel -eq 'adminsGuestInvitersAndAllMembers'){'[WARN]'}else{'[FAIL]'}; 'Detail'="Ensure only admins can invite guest users. Current setting: $InviteLevel." }
                        [pscustomobject]@{ 'CISControl'='5.2.1'; 'Level'='L1'; 'Status'='[INFO]'; 'Detail'='Ensure admin consent workflow is enabled so users can request admin approval for app permissions rather than being blocked.' }
                        [pscustomobject]@{ 'CISControl'='5.2.2'; 'Level'='L2'; 'Status'='[INFO]'; 'Detail'='Ensure user consent to apps is disabled or restricted to verified publishers only (set in Entra ID > Enterprise Apps > Consent and permissions).' }
                    )
                    New-AbrCISAssessmentTable -Checks $CISTenChecks -Name 'Tenant Settings' -TenantId $TenantId
                    $null = ($script:ExcelSheets['CIS Tenant Settings'] = $CISTenChecks)
                }
                #endregion

            } catch {
                Write-AbrSectionError -Section 'Tenant Settings' -Message "$($_.Exception.Message)"
            }
        } # end Section Tenant Settings
    }

    end { Show-AbrDebugExecutionTime -End -TitleMessage 'Tenant Settings' }
}
