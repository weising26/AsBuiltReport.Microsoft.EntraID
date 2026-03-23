# AsBuiltReport.Microsoft.EntraID

[![PowerShell Gallery Version](https://img.shields.io/powershellgallery/v/AsBuiltReport.Microsoft.EntraID.svg)](https://www.powershellgallery.com/packages/AsBuiltReport.Microsoft.EntraID/)

An [AsBuiltReport](https://github.com/AsBuiltReport/AsBuiltReport.Core) module to document the configuration of **Microsoft Entra ID** (formerly Azure Active Directory) in Word, HTML, and Text formats — including an automatic **Excel workbook export** for MFA, authentication methods, users, roles, devices, and more.

---

## What is Covered (InfoLevel Mapping)

The report uses `InfoLevel` to control the depth of information collected per section:

- **0** = Excluded  
- **1** = Summary  
- **2** = Detailed  

| Section | InfoLevel 0 | InfoLevel 1 (Summary) | InfoLevel 2 (Detailed) |
|---|---|---|---|
| **Tenant Overview** | Excluded | Tenant details, licences | — |
| **Users** | Excluded | Statistics summary | Per-user table, guest details |
| **Groups** | Excluded | Group summary | Dynamic group rules |
| **MFA** | Excluded | Registration summary | Per-user MFA, no-MFA users, legacy MFA state |
| **Authentication Methods** | Excluded | Policy overview | Authenticator, FIDO2, TAP, per-user methods |
| **Conditional Access** | Excluded | Policy summary | Per-policy detail sections |
| **Directory Roles** | Excluded | Assignments summary, GA detail | PIM eligible assignments |
| **App Registrations** | Excluded | App registrations table | — |
| **Enterprise Applications** | Excluded | Service principals table | OAuth2 grants, app role assignments |
| **Devices** | Excluded | Device summary | Full device inventory |

### Excel Export

After every run the module automatically exports an `.xlsx` workbook with individual sheets for:
- All Users
- Guest Users
- MFA Registration
- Users Without MFA
- Per-User Auth Methods
- Auth Methods Policy
- Conditional Access
- Named Locations
- Role Assignments
- Global Admins
- PIM Eligible
- Groups
- App Registrations
- Enterprise Apps
- Devices
- License Summary

> Requires the `ImportExcel` module. If not installed the module falls back to CSV export.

---

## Requirements

| Requirement | Version |
|---|---|
| PowerShell | 5.1 or 7.x |
| AsBuiltReport.Core | ≥ 1.4.0 |
| Microsoft.Graph | ≥ 2.0.0 |
| ImportExcel | ≥ 7.0.0 (optional, for Excel export) |

### Required Entra ID Permissions (any one of)

- Global Administrator
- Global Reader
- Security Reader + Reports Reader

### Required Microsoft Graph Scopes

```
Organization.Read.All
Directory.Read.All
User.Read.All
Group.Read.All
Application.Read.All
Policy.Read.All
RoleManagement.Read.Directory
AuditLog.Read.All
UserAuthenticationMethod.Read.All
Device.Read.All
Reports.Read.All
```

---

## Quick Start

### Step 1 — Install the module

```powershell
Install-Module -Name AsBuiltReport.Microsoft.EntraID -Force
```

> This also installs `AsBuiltReport.Core`, `Microsoft.Graph`, and optionally `ImportExcel`.

---

### Step 2 — Generate the JSON config

```powershell
New-AsBuiltReportConfig -Report Microsoft.EntraID -FolderPath "C:\Reports"
```

This creates `C:\Reports\AsBuiltReport.Microsoft.EntraID.json`.

---

### Step 3 — Edit the JSON config

Open `C:\Reports\AsBuiltReport.Microsoft.EntraID.json` in Notepad or VS Code. The key settings to change:

```json
"Options": {
    "UserPrincipalName": "admin@yourtenant.onmicrosoft.com",
    "KeepSession": false,
    "ComplianceFrameworks": {
        "ACSCe8": true,
        "CISBaseline": true
    }
},
"InfoLevel": {
    "Users": 2,
    "MFA": 2,
    "AuthenticationMethods": 2,
    "ConditionalAccess": 2,
    "Roles": 2,
    "Applications": 1,
    "Devices": 2
}
```

| Setting | Description |
|---|---|
| `UserPrincipalName` | Your M365 admin UPN — required |
| `KeepSession` | Set `true` when testing to skip re-authentication on every run |
| `ACSCe8` | Set `false` to exclude the ACSC Essential Eight assessment tables |
| `CISBaseline` | Set `false` to exclude the CIS Benchmark assessment tables |
| `InfoLevel` value `0` | Skip the section entirely |
| `InfoLevel` value `1` | Summary tables only |
| `InfoLevel` value `2` | Full detail including per-user / per-device rows |

---

### Step 4 — Run the report

```powershell
$Cred = Get-Credential   # enter your M365 admin UPN and password

New-AsBuiltReport -Report Microsoft.EntraID `
    -Target 'yourtenant.onmicrosoft.com' `
    -OutputFolderPath 'C:\Reports' `
    -Credential $Cred `
    -Format Word `
    -EnableHealthCheck `
    -ReportConfigFilePath "C:\Reports\AsBuiltReport.Microsoft.EntraID.json"
```

---

### Step 5 — Get the report

Open `C:\Reports` in File Explorer. You will find:

| File | Description |
|---|---|
| `*.docx` | Word report with tables, charts, and health check colour coding |
| `*.xlsx` | Excel workbook with one sheet per data set (MFA, Users, Devices, etc.) |
| `EntraID_Transcript_*.log` | Full console transcript for troubleshooting |

---

## Advanced Usage

### HTML output

```powershell
New-AsBuiltReport -Report Microsoft.EntraID `
    -Target 'contoso.onmicrosoft.com' `
    -OutputFolderPath 'C:\Reports' `
    -Format Html `
    -ReportConfigFilePath 'C:\Reports\AsBuiltReport.Microsoft.EntraID.json'
```

### Multiple tenants in one run

```powershell
New-AsBuiltReport -Report Microsoft.EntraID `
    -Target 'contoso.onmicrosoft.com', 'fabrikam.onmicrosoft.com' `
    -OutputFolderPath 'C:\Reports' `
    -Format Html, Word `
    -ReportConfigFilePath 'C:\Reports\AsBuiltReport.Microsoft.EntraID.json'
```

### Development / local module path

If running from a cloned or local folder rather than the Gallery version:

```powershell
$customPath = "C:\MyModules"
if ($env:PSModulePath -notlike "*$customPath*") {
    $env:PSModulePath += ";$customPath"
}
```

---

## Installation (manual / offline)

```powershell
# Install dependencies individually
Install-Module AsBuiltReport.Core -Force
Install-Module Microsoft.Graph     -Force
Install-Module ImportExcel         -Force   # optional — needed for Excel export

# Or use the bundled helper script
.\Install.ps1
```

---

## Report Configuration Reference

Edit `AsBuiltReport.Microsoft.EntraID.json` to control:

- `Options.UserPrincipalName` — admin UPN to connect with
- `Options.KeepSession` — reuse an existing Graph session between runs
- `Options.ComplianceFrameworks.ACSCe8` — toggle ACSC Essential Eight tables
- `Options.ComplianceFrameworks.CISBaseline` — toggle CIS Benchmark tables
- `InfoLevel.*` — `0` = Disabled, `1` = Summary, `2` = Detailed
- `HealthCheck.EntraID.*` — enable/disable colour coding per section

---

## Health Check Colour Coding

| Colour | Meaning |
|---|---|
| 🔴 Red (Critical) | Immediate action required (e.g. users without MFA, expired app secrets, disabled accounts with roles) |
| 🟡 Yellow (Warning) | Review recommended (e.g. report-only CA policies, legacy MFA methods enabled, stale devices) |

---

## Author

**Pai Wei Sing** — Logicalis Australia  
GitHub: [paiwsing](https://github.com/weising26)

---

## License

MIT — see [LICENSE](LICENSE)
