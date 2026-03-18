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

## Installation

```powershell
# Install all dependencies
.\Install.ps1

# Or install manually
Install-Module AsBuiltReport.Core -Force
Install-Module Microsoft.Graph     -Force
Install-Module ImportExcel         -Force
```
---

### Temporary Module Path (Optional)

If running the module from a local or development folder, copy your path and add it to the PowerShell module path:

```powershell
$customPath = "C:\Reports\AsBuilt"

if ($env:PSModulePath -notlike "*$customPath*") {
    $env:PSModulePath += ";$customPath"
}
```

## Usage


### Basic Report (HTML)

```powershell
New-AsBuiltReport -Report Microsoft.EntraID `
    -Target 'contoso.onmicrosoft.com' `
    -OutputFolderPath 'C:\Reports' `
    -Format Html `
    -ReportConfigFilePath '.\AsBuiltReport.Microsoft.EntraID.json'
```

### Full Word Report with HealthCheck

```powershell
New-AsBuiltReport -Report Microsoft.EntraID `
    -Target 'contoso.onmicrosoft.com' `
    -OutputFolderPath 'C:\Reports' `
    -Format Word `
    -EnableHealthCheck `
    -ReportConfigFilePath '.\AsBuiltReport.Microsoft.EntraID.json'
```

### Multiple Tenants

```powershell
New-AsBuiltReport -Report Microsoft.EntraID `
    -Target 'contoso.onmicrosoft.com', 'fabrikam.onmicrosoft.com' `
    -OutputFolderPath 'C:\Reports' `
    -Format Html, Word
```

---

## Report Configuration

Edit `AsBuiltReport.Microsoft.EntraID.json` to control:

- `Options.UserPrincipalName` — admin UPN to connect with
- `InfoLevel.*` — `0` = Disabled, `1` = Summary, `2` = Detailed
- `HealthCheck.EntraID.*` — enable/disable HealthCheck colour coding per section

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
