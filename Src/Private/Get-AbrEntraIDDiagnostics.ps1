function Get-AbrEntraIDDiagnostics {
    [CmdletBinding()]
    param ([Parameter(Position=0,Mandatory)][string]$TenantId)

    begin {
        Write-PScriboMessage "Collecting Diagnostic Settings for tenant $TenantId."
        Show-AbrDebugExecutionTime -Start -TitleMessage 'Diagnostics'
    }

    process {
        Section -Style Heading2 'Diagnostic Settings & Audit Logging' {
            Paragraph "The following section documents whether Entra ID sign-in logs and audit logs are being exported to a SIEM or Log Analytics workspace for tenant $TenantId. Log export is critical for security monitoring, incident response, and compliance."
            BlankLine

            try {
                Write-Host "    - Retrieving diagnostic settings..."

                # Diagnostic settings are available via Azure Monitor REST API
                # The Graph API doesn't expose this directly -- use beta endpoint
                $DiagResp = Invoke-MgGraphRequest -Method GET `
                    -Uri "https://management.azure.com/providers/microsoft.aadiam/diagnosticSettings?api-version=2017-04-01-preview" `
                    -ErrorAction SilentlyContinue

                if ($DiagResp -and $DiagResp.value -and @($DiagResp.value).Count -gt 0) {
                    $DiagSettings = $DiagResp.value
                    $DiagObj = [System.Collections.ArrayList]::new()
                    foreach ($DS in $DiagSettings) {
                        $Destinations = @()
                        if ($DS.properties.workspaceId)      { $Destinations += 'Log Analytics' }
                        if ($DS.properties.storageAccountId) { $Destinations += 'Storage Account' }
                        if ($DS.properties.eventHubName)     { $Destinations += 'Event Hub' }

                        $EnabledLogs = @($DS.properties.logs | Where-Object { $_.enabled }).Count

                        $dsInObj = [ordered] @{
                            'Setting Name'   = $DS.name
                            'Destinations'   = if ($Destinations) { $Destinations -join ', ' } else { 'None configured' }
                            'Enabled Logs'   = $EnabledLogs
                            'Sign-In Logs'   = if ($DS.properties.logs | Where-Object { $_.category -eq 'SignInLogs' -and $_.enabled }) { '[OK] Enabled' } else { '[FAIL] Disabled' }
                            'Audit Logs'     = if ($DS.properties.logs | Where-Object { $_.category -eq 'AuditLogs' -and $_.enabled })  { '[OK] Enabled' } else { '[FAIL] Disabled' }
                            'NonInteractive Sign-Ins' = if ($DS.properties.logs | Where-Object { $_.category -eq 'NonInteractiveUserSignInLogs' -and $_.enabled }) { '[OK] Enabled' } else { '[WARN] Disabled' }
                            'Service Principal Sign-Ins' = if ($DS.properties.logs | Where-Object { $_.category -eq 'ServicePrincipalSignInLogs' -and $_.enabled }) { '[OK] Enabled' } else { '[WARN] Disabled' }
                        }
                        $DiagObj.Add([pscustomobject]$dsInObj) | Out-Null
                    }
                    $null = (& {
                        if ($HealthCheck.EntraID.ConditionalAccess) {
                            $null = ($DiagObj | Where-Object { $_.'Sign-In Logs' -like '*FAIL*' } | Set-Style -Style Critical | Out-Null)
                            $null = ($DiagObj | Where-Object { $_.'Audit Logs'   -like '*FAIL*' } | Set-Style -Style Critical | Out-Null)
                            $null = ($DiagObj | Where-Object { $_.'NonInteractive Sign-Ins' -like '*WARN*' } | Set-Style -Style Warning | Out-Null)
                        }
                    })
                    $DiagTableParams = @{ Name = "Diagnostic Settings - $TenantId"; List = $false; ColumnWidths = 16, 14, 8, 12, 10, 18, 18 }
                    if ($Report.ShowTableCaptions) { $DiagTableParams['Caption'] = "- $($DiagTableParams.Name)" }
                    $DiagObj | Table @DiagTableParams
                    $null = ($script:ExcelSheets['Diagnostic Settings'] = $DiagObj)
                } else {
                    $NoDiagObj = [System.Collections.ArrayList]::new()
                    $noDiagInObj = [ordered] @{
                        'Diagnostic Settings Configured' = '[FAIL] No'
                        'Sign-In Logs Export'            = '[FAIL] Not configured'
                        'Audit Logs Export'              = '[FAIL] Not configured'
                        'Recommendation'                 = 'Configure Diagnostic Settings to export SignInLogs, AuditLogs, NonInteractiveUserSignInLogs, and ServicePrincipalSignInLogs to a Log Analytics workspace or SIEM (Microsoft Sentinel, Splunk, etc.)'
                    }
                    $NoDiagObj.Add([pscustomobject]$noDiagInObj) | Out-Null
                    $null = (& { if ($HealthCheck.EntraID.ConditionalAccess) { $null = ($NoDiagObj | Set-Style -Style Critical | Out-Null) }})
                    $NoDiagTableParams = @{ Name = "Diagnostic Settings - $TenantId"; List = $true; ColumnWidths = 35, 65 }
                    if ($Report.ShowTableCaptions) { $NoDiagTableParams['Caption'] = "- $($NoDiagTableParams.Name)" }
                    $NoDiagObj | Table @NoDiagTableParams
                    $null = ($script:ExcelSheets['Diagnostic Settings'] = $NoDiagObj)
                }

                #region ACSC E8 + CIS Diagnostics Assessment
                BlankLine
                $HasDiag = ($DiagResp -and $DiagResp.value -and @($DiagResp.value).Count -gt 0)
                $SignInExported = $HasDiag -and ($DiagResp.value.properties.logs | Where-Object { $_.category -eq 'SignInLogs' -and $_.enabled })
                $AuditExported  = $HasDiag -and ($DiagResp.value.properties.logs | Where-Object { $_.category -eq 'AuditLogs'  -and $_.enabled })

                if ($script:IncludeACSCe8) {
                    Paragraph "ACSC Essential Eight Maturity Level Assessment -- Audit Logging:"
                    BlankLine
                    $E8DiagChecks = @(
                        [pscustomobject]@{ 'ML'='ML1'; 'Control'='Sign-in logs exported to SIEM/storage';  'Status'=if($SignInExported){'[OK]'}else{'[FAIL]'}; 'Detail'=if($SignInExported){'Sign-in logs are being exported.'}else{'Sign-in logs are NOT exported. Without log export, failed sign-in attempts, impossible travel, and credential attacks cannot be detected.'} }
                        [pscustomobject]@{ 'ML'='ML1'; 'Control'='Audit logs exported to SIEM/storage';    'Status'=if($AuditExported){'[OK]'}else{'[FAIL]'}; 'Detail'=if($AuditExported){'Audit logs are being exported.'}else{'Audit logs are NOT exported. Without audit logs, admin actions, role changes, and policy modifications cannot be reviewed.'} }
                        [pscustomobject]@{ 'ML'='ML2'; 'Control'='Non-interactive and SP logs exported';   'Status'='[INFO]'; 'Detail'='Verify NonInteractiveUserSignInLogs and ServicePrincipalSignInLogs are also exported -- these capture service account and app authentication events.' }
                        [pscustomobject]@{ 'ML'='ML3'; 'Control'='Logs retained for 12+ months';           'Status'='[INFO]'; 'Detail'='Verify log retention in the destination (Log Analytics workspace or storage account) is set to at least 12 months for audit/compliance purposes.' }
                    )
                    New-AbrE8AssessmentTable -Checks $E8DiagChecks -Name 'Diagnostic Settings' -TenantId $TenantId
                    $null = ($script:ExcelSheets['E8 Diagnostics'] = $E8DiagChecks)
                }
                if ($script:IncludeCISBaseline) {
                    BlankLine
                    Paragraph "CIS Microsoft 365 Foundations Benchmark Assessment -- Diagnostic Settings:"
                    BlankLine
                    $CISDiagChecks = @(
                        [pscustomobject]@{ 'CISControl'='6.1.1'; 'Level'='L1'; 'Status'=if($SignInExported){'[OK]'}else{'[FAIL]'}; 'Detail'="Ensure Microsoft Entra ID sign-in activity logs are sent to a SIEM or Log Analytics. $(if(-not $SignInExported){'Not currently configured.'})" }
                        [pscustomobject]@{ 'CISControl'='6.1.2'; 'Level'='L1'; 'Status'=if($AuditExported){'[OK]'}else{'[FAIL]'}; 'Detail'="Ensure Microsoft Entra ID audit logs are exported. $(if(-not $AuditExported){'Not currently configured.'})" }
                        [pscustomobject]@{ 'CISControl'='6.1.3'; 'Level'='L2'; 'Status'='[INFO]'; 'Detail'='Ensure log retention is at least 90 days in the destination workspace (CIS recommends 90 days minimum, ACSC recommends 12 months).' }
                    )
                    New-AbrCISAssessmentTable -Checks $CISDiagChecks -Name 'Diagnostic Settings' -TenantId $TenantId
                    $null = ($script:ExcelSheets['CIS Diagnostics'] = $CISDiagChecks)
                }
                #endregion

            } catch {
                Write-AbrSectionError -Section 'Diagnostic Settings' -Message "Diagnostic Settings require Azure Monitor API access. This may require an additional Azure RBAC role (Monitoring Reader) on the subscription. Error: $($_.Exception.Message)"
            }
        } # end Section Diagnostics
    }

    end { Show-AbrDebugExecutionTime -End -TitleMessage 'Diagnostics' }
}
