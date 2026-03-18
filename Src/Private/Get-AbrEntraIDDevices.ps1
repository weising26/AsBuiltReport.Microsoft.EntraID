function Get-AbrEntraIDDevices {
    <#
    .SYNOPSIS
    Documents Entra ID registered and joined devices.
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
        Write-PScriboMessage -Message "Collecting Entra ID Devices for tenant $TenantId." 
        Show-AbrDebugExecutionTime -Start -TitleMessage 'Devices'
    }

    process {
        #region Devices
        # Section{} created unconditionally so catch{} always writes inside it
        Section -Style Heading2 'Devices' {
            Paragraph "The following section documents the devices registered or joined to tenant $TenantId."
            BlankLine

            try {
                Write-Host "    - Retrieving devices..."
                $Devices = Get-MgDevice -All `
                    -Property Id,DisplayName,OperatingSystem,OperatingSystemVersion,TrustType,IsCompliant,IsManaged,ApproximateLastSignInDateTime,RegisteredDateTime,AccountEnabled `
                    -ErrorAction Stop

                if ($Devices) {
                    #region Device Summary
                    $AADJoined     = @($Devices | Where-Object { $_.TrustType -eq 'AzureAd' }).Count
                    $HybridJoined  = @($Devices | Where-Object { $_.TrustType -eq 'ServerAd' }).Count
                    $Registered    = @($Devices | Where-Object { $_.TrustType -eq 'Workplace' }).Count
                    $Compliant     = @($Devices | Where-Object { $_.IsCompliant }).Count
                    $Managed       = @($Devices | Where-Object { $_.IsManaged }).Count
                    $Enabled       = @($Devices | Where-Object { $_.AccountEnabled }).Count
                    $Stale90       = @($Devices | Where-Object {
                        $_.ApproximateLastSignInDateTime -and
                        ((Get-Date) - $_.ApproximateLastSignInDateTime).Days -gt 90
                    }).Count

                    $DevSumObj = [System.Collections.ArrayList]::new()
                    $devSumInObj = [ordered] @{
                        'Total Devices'                 = @($Devices).Count
                        'Entra ID Joined'               = $AADJoined
                        'Hybrid Azure AD Joined'        = $HybridJoined
                        'Workplace Registered'          = $Registered
                        'Compliant Devices'             = $Compliant
                        'Managed Devices'               = $Managed
                        'Enabled Devices'               = $Enabled
                        'Stale (>90 days no sign-in)'   = $Stale90
                    }
                    $DevSumObj.Add([pscustomobject]$devSumInObj) | Out-Null

                    $null = (& {
                        if ($HealthCheck.EntraID.Devices) {
                            $null = ($DevSumObj | Where-Object { [int]$_.'Stale (>90 days no sign-in)' -gt 0 } | Set-Style -Style Warning | Out-Null)
                            $null = ($DevSumObj | Where-Object { [int]$_.'Compliant Devices' -lt [int]$_.Enabled }  | Set-Style -Style Warning | Out-Null)
                        }
                    })

                    $DevSumTableParams = @{ Name = "Device Summary - $TenantId"; List = $true; ColumnWidths = 55, 45 }
                    if ($Report.ShowTableCaptions) { $DevSumTableParams['Caption'] = "- $($DevSumTableParams.Name)" }
                    $DevSumObj | Table @DevSumTableParams
                    #endregion

                    #region Device Inventory Table (InfoLevel 2: per-device detail)
                    if ($InfoLevel.Devices -ge 2) {
                    $DevObj = [System.Collections.ArrayList]::new()
                    foreach ($Device in ($Devices | Sort-Object DisplayName)) {
                        $JoinType = switch ($Device.TrustType) {
                            'AzureAd'    { 'Entra ID Joined'       }
                            'ServerAd'   { 'Hybrid AAD Joined'      }
                            'Workplace'  { 'Workplace Registered'   }
                            default      { $Device.TrustType        }
                        }

                        $LastSignIn = if ($Device.ApproximateLastSignInDateTime) {
                            $DaysAgo = ((Get-Date) - $Device.ApproximateLastSignInDateTime).Days
                            "$($Device.ApproximateLastSignInDateTime.ToString('yyyy-MM-dd')) ($DaysAgo days ago)"
                        } else { 'Never / Unknown' }

                        $devInObj = [ordered] @{
                            'Device Name'       = $Device.DisplayName
                            'OS'                = $Device.OperatingSystem
                            'OS Version'        = $Device.OperatingSystemVersion
                            'Join Type'         = $JoinType
                            'Compliant'         = if ($Device.IsCompliant) { 'Yes' } else { 'No' }
                            'Managed'           = if ($Device.IsManaged) { 'Yes' } else { 'No' }
                            'Enabled'           = if ($Device.AccountEnabled) { 'Yes' } else { 'No' }
                            'Last Sign-In'      = $LastSignIn
                            'Registered'        = if ($Device.RegisteredDateTime) { ($Device.RegisteredDateTime).ToString('yyyy-MM-dd') } else { '--' }
                        }
                        $DevObj.Add([pscustomobject](ConvertTo-HashToYN $devInObj)) | Out-Null
                    }

                    $null = (& {
                        if ($HealthCheck.EntraID.Devices) {
                            $null = ($DevObj | Where-Object { $_.'Compliant' -eq 'No' -and $_.'Enabled' -eq 'Yes' } | Set-Style -Style Warning  | Out-Null)
                            $null = ($DevObj | Where-Object { $_.'Enabled' -eq 'No' }                               | Set-Style -Style Critical | Out-Null)
                            $null = ($DevObj | Where-Object { $_.'Last Sign-In' -like '*Unknown*' }                 | Set-Style -Style Warning  | Out-Null)
                        }
                    })

                    $DevTableParams = @{ Name = "Device Inventory - $TenantId"; List = $false; ColumnWidths = 16, 9, 9, 14, 7, 7, 7, 20, 11 }
                    if ($Report.ShowTableCaptions) { $DevTableParams['Caption'] = "- $($DevTableParams.Name)" }
                    $DevObj | Table @DevTableParams

                    $null = ($script:ExcelSheets['Devices'] = $DevObj)
                    } # end InfoLevel.Devices -ge 2

                    #region ACSC E8 Devices Assessment
                    BlankLine
                    Paragraph "ACSC Essential Eight Maturity Level Assessment -- Device Management:"
                    BlankLine
                    try {
                        $TotalDev     = @($Devices).Count
                        $ManagedCount = @($Devices | Where-Object { $_.IsManaged }).Count
                        $CompliantCnt = @($Devices | Where-Object { $_.IsCompliant }).Count
                        $EnabledCnt   = @($Devices | Where-Object { $_.AccountEnabled }).Count
                        $Stale90Cnt   = @($Devices | Where-Object {
                            $_.ApproximateLastSignInDateTime -and ((Get-Date) - $_.ApproximateLastSignInDateTime).Days -gt 90
                        }).Count
                        $Stale45Cnt   = @($Devices | Where-Object {
                            $_.ApproximateLastSignInDateTime -and ((Get-Date) - $_.ApproximateLastSignInDateTime).Days -gt 45
                        }).Count
                        $ManagedPct   = if ($TotalDev -gt 0) { [math]::Round(($ManagedCount / $TotalDev) * 100, 0) } else { 0 }
                        $CompliantPct = if ($TotalDev -gt 0) { [math]::Round(($CompliantCnt / $TotalDev) * 100, 0) } else { 0 }

                        $E8DevChecks = @(
                            [pscustomobject]@{
                                'ML'     = 'ML1'
                                'Control'= 'Devices enrolled in management (MDM)'
                                'Status' = if ($ManagedPct -ge 80) { '[OK]' } elseif ($ManagedPct -ge 50) { '[WARN]' } else { '[FAIL]' }
                                'Detail' = "$ManagedCount of $TotalDev devices ($ManagedPct%) are managed. ACSC ML1 requires all devices to be enrolled in a Mobile Device Management solution (Intune)."
                            }
                            [pscustomobject]@{
                                'ML'     = 'ML1'
                                'Control'= 'Stale devices removed (>90 days inactive)'
                                'Status' = if ($Stale90Cnt -eq 0) { '[OK]' } elseif ($Stale90Cnt -le 3) { '[WARN]' } else { '[FAIL]' }
                                'Detail' = "$Stale90Cnt device(s) have not signed in for >90 days. Stale devices should be disabled and removed to prevent orphaned access."
                            }
                            [pscustomobject]@{
                                'ML'     = 'ML2'
                                'Control'= 'Devices compliant with security policies'
                                'Status' = if ($CompliantPct -ge 80) { '[OK]' } elseif ($CompliantPct -ge 50) { '[WARN]' } else { '[FAIL]' }
                                'Detail' = "$CompliantCnt of $TotalDev devices ($CompliantPct%) are compliant. Non-compliant devices should be blocked from accessing corporate resources via Conditional Access."
                            }
                            [pscustomobject]@{
                                'ML'     = 'ML2'
                                'Control'= 'Stale devices removed (>45 days inactive)'
                                'Status' = if ($Stale45Cnt -eq 0) { '[OK]' } elseif ($Stale45Cnt -le 5) { '[WARN]' } else { '[FAIL]' }
                                'Detail' = "$Stale45Cnt device(s) inactive >45 days. ACSC ML2 recommends removing devices unused for 45+ days."
                            }
                            [pscustomobject]@{
                                'ML'     = 'ML3'
                                'Control'= 'Compliant-device required via Conditional Access'
                                'Status' = '[INFO]'
                                'Detail' = 'Verify a Conditional Access policy requires device compliance (compliantDevice grant control) for all users and all cloud apps'
                            }
                            [pscustomobject]@{
                                'ML'     = 'ML3'
                                'Control'= 'All devices managed and compliant (100%)'
                                'Status' = if ($ManagedPct -eq 100 -and $CompliantPct -eq 100) { '[OK]' } elseif ($ManagedPct -ge 90 -and $CompliantPct -ge 90) { '[WARN]' } else { '[FAIL]' }
                                'Detail' = "Managed: $ManagedPct% | Compliant: $CompliantPct%. ACSC ML3 requires all devices to be managed and compliant before access is permitted."
                            }
                        )
                        New-AbrE8AssessmentTable -Checks $E8DevChecks -Name 'Device Management' -TenantId $TenantId
                        $null = ($script:ExcelSheets['E8 Device Assessment'] = $E8DevChecks)

                        if ($script:IncludeCISBaseline) {
                            BlankLine
                            Paragraph "CIS Microsoft 365 Foundations Benchmark Assessment -- Device Management:"
                            BlankLine
                            $CISDevChecks = @(
                                [pscustomobject]@{ 'CISControl' = '2.1.1'; 'Level' = 'L1'; 'Status' = if ($ManagedPct -ge 80) {'[OK]'} elseif ($ManagedPct -ge 50) {'[WARN]'} else {'[FAIL]'}; 'Detail' = "Ensure mobile devices require management enrollment. $ManagedCount of $TotalDev devices ($ManagedPct%) are managed via Intune/MDM." }
                                [pscustomobject]@{ 'CISControl' = '2.1.2'; 'Level' = 'L1'; 'Status' = if ($CompliantPct -ge 80) {'[OK]'} elseif ($CompliantPct -ge 50) {'[WARN]'} else {'[FAIL]'}; 'Detail' = "Ensure device compliance policies are configured. $CompliantCnt of $TotalDev devices ($CompliantPct%) are compliant with Intune policies." }
                                [pscustomobject]@{ 'CISControl' = '2.1.3'; 'Level' = 'L2'; 'Status' = if ($Stale90Cnt -eq 0) {'[OK]'} elseif ($Stale90Cnt -le 3) {'[WARN]'} else {'[FAIL]'}; 'Detail' = "Ensure stale devices (inactive >90 days) are removed from Entra ID. $Stale90Cnt device(s) have not signed in for >90 days." }
                                [pscustomobject]@{ 'CISControl' = '2.1.4'; 'Level' = 'L2'; 'Status' = '[INFO]'; 'Detail' = "Ensure Conditional Access requires device compliance before granting access to cloud apps. Verify in Conditional Access section." }
                            )
                            New-AbrCISAssessmentTable -Checks $CISDevChecks -Name 'Device Management' -TenantId $TenantId
                            $null = ($script:ExcelSheets['CIS Device Assessment'] = $CISDevChecks)
                        }
                    } catch {
                        Write-AbrSectionError -Section 'E8 Devices Assessment' -Message "$($_.Exception.Message)"
                    }
                    #endregion
                } else {
                    Paragraph "No devices were found in tenant $TenantId."
                }
            } catch {
                Write-AbrSectionError -Section 'Devices section' -Message "$($_.Exception.Message)"
            }
        } # end Section Devices
        #endregion
    }

    end {
        Show-AbrDebugExecutionTime -End -TitleMessage 'Devices'
    }
}
