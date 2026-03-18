function Get-AbrEntraIDTenantOverview {
    <#
    .SYNOPSIS
    Documents the Microsoft Entra ID tenant overview and licensing summary.
    .DESCRIPTION
        Collects and reports on:
          - Tenant identity (name, ID, domains)
          - SKU / license summary
          - Security defaults status
          - Password policy configuration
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
        Write-PScriboMessage -Message "Collecting Entra ID Tenant Overview for $TenantId." 
        Show-AbrDebugExecutionTime -Start -TitleMessage 'Tenant Overview'
    }

    process {
        #region Tenant Overview
        # IMPORTANT: Section{} is always created first so any catch{} error paragraph
        # is written INSIDE the section -- never to the document root (which crashes PScribo).
        Section -Style Heading1 'Tenant Overview' {
            Paragraph "The following section provides a summary of the Microsoft Entra ID tenant configuration for $TenantId."
            BlankLine

            try {
                # Use direct REST to avoid MissingApiVersionParameter on Graph SDK v2.28
                $OrgResp = Invoke-MgGraphRequest -Method GET `
                    -Uri 'https://graph.microsoft.com/v1.0/organization?$select=id,displayName,verifiedDomains,countryLetterCode,preferredLanguage,createdDateTime,tenantType' `
                    -ErrorAction Stop
                $Org = if ($OrgResp.value) { $OrgResp.value[0] } else { $OrgResp }

                #region Tenant Details
                $TenantObj = [System.Collections.ArrayList]::new()
                $DefaultDomain = ($Org.verifiedDomains | Where-Object { $_.IsDefault }).Name
                $Domains       = ($Org.verifiedDomains | ForEach-Object { $_.Name }) -join ', '

                $tenantInObj = [ordered] @{
                    'Tenant Name'          = $Org.displayName
                    'Tenant ID'            = $Org.id
                    'Default Domain'       = $DefaultDomain
                    'Verified Domains'     = $Domains
                    'Country / Region'     = if ($Org.countryLetterCode) { $Org.countryLetterCode } else { '--' }
                    'Preferred Language'   = if ($Org.preferredLanguage)  { $Org.preferredLanguage  } else { '--' }
                    'Created Date'         = if ($Org.createdDateTime)    { ($Org.createdDateTime).ToString('yyyy-MM-dd') } else { '--' }
                    'Tenant Type'          = if ($Org.tenantType)         { $Org.tenantType         } else { 'AAD' }
                }
                $TenantObj.Add([pscustomobject](ConvertTo-HashToYN $tenantInObj)) | Out-Null

                $TableParams = @{ Name = "Tenant Details - $TenantId"; List = $true; ColumnWidths = 40, 60 }
                    if ($Report.ShowTableCaptions) { $TableParams['Caption'] = "- $($TableParams.Name)" }
                $TenantObj | Table @TableParams
                #endregion

                #region Security Defaults
                try {
                    $SecDefaults = Get-MgPolicyIdentitySecurityDefaultEnforcementPolicy -ErrorAction SilentlyContinue
                    if ($SecDefaults) {
                        $SecObj = [System.Collections.ArrayList]::new()
                        $secInObj = [ordered] @{
                            'Security Defaults Enabled' = $SecDefaults.IsEnabled
                        }
                        $SecObj.Add([pscustomobject](ConvertTo-HashToYN $secInObj)) | Out-Null
                    $null = (& {
                        if ($HealthCheck.EntraID.ConditionalAccess) {
                            $null = ($SecObj | Where-Object { $_.'Security Defaults Enabled' -eq 'Yes' } | Set-Style -Style Warning | Out-Null)
                        }
                    })
                        $SecTableParams = @{ Name = "Security Defaults - $TenantId"; List = $true; ColumnWidths = 60, 40 }
                    if ($Report.ShowTableCaptions) { $SecTableParams['Caption'] = "- $($SecTableParams.Name)" }
                        $SecObj | Table @SecTableParams
                    }
                } catch {
                    Write-AbrSectionError -Section 'Security Defaults' -Message "$($_.Exception.Message)"
                }
                #endregion

                #region License / SKU Summary
                try {
                    $Skus = Get-MgSubscribedSku -ErrorAction SilentlyContinue
                    if ($Skus) {
                        $SkuObj = [System.Collections.ArrayList]::new()
                        foreach ($Sku in ($Skus | Sort-Object SkuPartNumber)) {
                            $skuInObj = [ordered] @{
                                'SKU / License'    = $Sku.SkuPartNumber
                                'Total Units'      = $Sku.PrepaidUnits.Enabled
                                'Assigned Units'   = $Sku.ConsumedUnits
                                'Available Units'  = ($Sku.PrepaidUnits.Enabled - $Sku.ConsumedUnits)
                                'Suspended Units'  = $Sku.PrepaidUnits.Suspended
                                'Warning Units'    = $Sku.PrepaidUnits.Warning
                            }
                            $SkuObj.Add([pscustomobject]$skuInObj) | Out-Null
                        }
                    $null = (& {if ($HealthCheck.EntraID.MFA) {
                    $null = ($SkuObj | Where-Object { $_.'Available Units' -le 0 } | Set-Style -Style Warning | Out-Null)
                    }})
                        $SkuTableParams = @{ Name = "License Summary - $TenantId"; List = $false; ColumnWidths = 30, 14, 14, 14, 14, 14 }
                    if ($Report.ShowTableCaptions) { $SkuTableParams['Caption'] = "- $($SkuTableParams.Name)" }
                        $SkuObj | Table @SkuTableParams
                        $null = ($script:ExcelSheets['License Summary'] = $SkuObj)
                    }
                } catch {
                    Write-AbrSectionError -Section 'License SKU retrieval' -Message "$($_.Exception.Message)"
                }
                #endregion

            } catch {
                Write-AbrSectionError -Section 'Tenant Overview' -Message "$($_.Exception.Message)"
            }
        } # end Section Tenant Overview
        #endregion
    }

    end {
        Show-AbrDebugExecutionTime -End -TitleMessage 'Tenant Overview'
    }
}
