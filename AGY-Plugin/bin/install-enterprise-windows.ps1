[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$AuthMode = "",
    [string]$WifProvider = "",
    [string]$NandiWifProvider = "",
    [string]$ProjectId = "",
    [string]$ProjectNumber = "",
    [string]$IdpTokenExecutable = "",
    [string]$IdpTokenFile = "",
    [string]$EntraTenantId = "",
    [string]$EntraClientId = "",

    [string]$Location = "asia-south1",
    [string]$TemplateId = "Nandi-compliance-template",
    [ValidateSet("fsi-model-armor-guard", "fsi-unified-guard", "fsi-pii-guard")]
    [string]$GuardProfile = "fsi-model-armor-guard",
    [string]$CustomCaPemPath = "",
    [string]$WorkloadAudience = "",
    [string]$ServiceAccountEmail = "",
    [string]$CertThumbprint = "",
    [string]$MachineCertPath = "",
    [string]$MachineKeyPath = "",
    [string]$PythonPath = "",
    [ValidateRange(15, 720)]
    [int]$TokenSessionMinutes = 60,
    [ValidateRange(5, 360)]
    [int]$RefreshIntervalMinutes = 25,
    [switch]$EnableGranularGeminiAcls,
    [switch]$DisableMarketplace,
    [switch]$SkipAdminSettings,
    [Alias("h", "?")]
    [switch]$Help
)

$ErrorActionPreference = "Stop"

# Isolate Nandi's installer and .venv from inherited corporate PYTHONHOME / PYTHONPATH
# variables (which otherwise cause CPython to fail with "Could not find platform
# independent libraries <prefix>" or import ABI mismatches).
foreach ($PyEnvVar in @("PYTHONHOME", "PYTHONPATH")) {
    $PyEnvVal = [Environment]::GetEnvironmentVariable($PyEnvVar)
    if (-not [string]::IsNullOrWhiteSpace($PyEnvVal)) {
        Write-Host "  [Note] Ignoring inherited $PyEnvVar='$PyEnvVal' during Nandi setup to keep .venv isolated."
        Remove-Item -Path "Env:\$PyEnvVar" -ErrorAction SilentlyContinue
    }
}

function Show-Usage {
    Write-Host @"
Usage: .\install-enterprise-windows.ps1 -AuthMode <WorkforceOIDC|WorkloadX509|GoogleOAuth> -ProjectId <PROJECT_ID> [OPTIONS]

Required for all modes:
  -AuthMode            WorkforceOIDC (Arch 1), WorkloadX509 (Arch 2), or GoogleOAuth (Native Google ADC)
  -ProjectId           GCP Project ID

Additional required parameters by mode:
  WorkforceOIDC:       -WifProvider locations/global/workforcePools/<POOL>/providers/<PROVIDER>
                       -ProjectNumber <NUMERIC_PROJECT_NUMBER>
                       and ONE token source:
                         -EntraTenantId <TID> -EntraClientId <CID> (Recommended: Windows WAM)
                         -IdpTokenExecutable <CMD>                 (Custom IdP helper)
                         -IdpTokenFile <PATH>                      (Pilot static JWT file)
  WorkloadX509:        -WorkloadAudience //iam.googleapis.com/projects/<NUM>/locations/global/workloadIdentityPools/<POOL>/providers/<PROV>
                       (optional: -WifProvider if using federated Antigravity login; omit for native Google OAuth login)
                       (optional: -ServiceAccountEmail <SA_EMAIL> for Option 2A; omit for Option 2B)
  GoogleOAuth:         (no -WifProvider needed; uses standard gcloud ADC at %APPDATA%\gcloud\application_default_credentials.json)

Optional flags:
  -Location            Model Armor region (default: asia-south1)
  -TemplateId          Model Armor template ID (default: Nandi-compliance-template)
  -NandiWifProvider    Optional OIDC Workforce Provider for Nandi token exchange (defaults to -WifProvider; use when -WifProvider is SAML)
  -CustomCaPemPath     Manual corporate Root CA PEM file (default: auto-export Windows Root store)
  -PythonPath          Explicit path to machine-wide 64-bit python.exe
  -TokenSessionMinutes     Workforce Pool --session-duration in minutes (15-720, default: 60; WorkloadX509 max: 60)
  -RefreshIntervalMinutes  Background token refresh interval in minutes (default: 25; max 45 for 60m pools, <= session/2 for >60m)
  -EnableGranularGeminiAcls   Lock %USERPROFILE%\.gemini\config\hooks.json read-only
  -DisableMarketplace  Disable Antigravity Plugins and Marketplace (enabled by default)
  -SkipAdminSettings   Do not create or modify C:\ProgramData\Antigravity\admin_settings.json (validate read-only)
  -Help, -h, -?        Show this help message
"@
}

if ($Help) {
    Show-Usage
    exit 0
}

$IsInteractive = [Environment]::UserInteractive -and (-not ([Environment]::GetCommandLineArgs() -match '(?i)^-NonI'))
$WifProviderRegex = '^(//iam\.googleapis\.com/)?locations/[^/]+/workforcePools/[^/]+/providers/[^/]+$'
$WorkloadAudienceRegex = '^(//iam\.googleapis\.com/)?projects/\d+/locations/global/workloadIdentityPools/[^/]+/providers/[^/]+$'

function Read-RequiredParam {
    param(
        [string]$PromptLabel,
        [string]$ExampleHint,
        [string]$ValidationRegex = "",
        [string]$ValidationError = "",
        [string[]]$AllowedValues = @()
    )
    while ($true) {
        Write-Host ""
        Write-Host "$PromptLabel" -ForegroundColor Cyan
        if ($ExampleHint) { Write-Host "  Example: $ExampleHint" -ForegroundColor DarkGray }
        $Val = (Read-Host "  Value").Trim()
        if ([string]::IsNullOrWhiteSpace($Val) -or ($Val -eq "YOUR_GCP_PROJECT_ID")) {
            Write-Host "  [!] A non-empty value is required." -ForegroundColor Yellow
            continue
        }
        if ($AllowedValues.Count -gt 0) {
            $Matched = $AllowedValues | Where-Object { $_.Equals($Val, [System.StringComparison]::OrdinalIgnoreCase) }
            if (-not $Matched) {
                Write-Host "  [!] Expected one of: $($AllowedValues -join ', ')." -ForegroundColor Yellow
                continue
            }
            return ([string]@($Matched)[0])
        }
        if ($ValidationRegex -and ($Val -notmatch $ValidationRegex)) {
            Write-Host "  [!] $ValidationError" -ForegroundColor Yellow
            continue
        }
        return $Val
    }
}

$MissingErrors = New-Object System.Collections.Generic.List[string]
if ([string]::IsNullOrWhiteSpace($AuthMode) -or ($AuthMode -notin @("WorkforceOIDC", "WorkloadX509", "GoogleOAuth"))) {
    if ($IsInteractive -and [string]::IsNullOrWhiteSpace($AuthMode)) {
        $AuthMode = Read-RequiredParam -PromptLabel "Select AuthMode (WorkforceOIDC, WorkloadX509, or GoogleOAuth)" -ExampleHint "WorkforceOIDC" -AllowedValues @("WorkforceOIDC", "WorkloadX509", "GoogleOAuth")
    } else {
        $MissingErrors.Add("-AuthMode is required and must be 'WorkforceOIDC', 'WorkloadX509', or 'GoogleOAuth'.")
    }
}
if ($AuthMode -eq "WorkforceOIDC") {
    if ([string]::IsNullOrWhiteSpace($WifProvider) -or ($WifProvider -notmatch $WifProviderRegex)) {
        if ($IsInteractive -and [string]::IsNullOrWhiteSpace($WifProvider)) {
            $WifProvider = Read-RequiredParam -PromptLabel "Enter Workforce Identity Provider (-WifProvider)" -ExampleHint "locations/global/workforcePools/my-pool/providers/my-provider" -ValidationRegex $WifProviderRegex -ValidationError "Expected format: locations/<loc>/workforcePools/<pool>/providers/<provider>"
        } else {
            $MissingErrors.Add("-WifProvider is required for AuthMode=WorkforceOIDC (expected: locations/<loc>/workforcePools/<pool>/providers/<provider>).")
        }
    }
} elseif ((-not [string]::IsNullOrWhiteSpace($WifProvider)) -and ($WifProvider -notmatch $WifProviderRegex)) {
    $MissingErrors.Add("Invalid -WifProvider '$WifProvider' (expected: locations/<loc>/workforcePools/<pool>/providers/<provider>).")
}
if ([string]::IsNullOrWhiteSpace($ProjectId) -or ($ProjectId.Trim() -eq "YOUR_GCP_PROJECT_ID")) {
    if ($IsInteractive -and [string]::IsNullOrWhiteSpace($ProjectId)) {
        $ProjectId = Read-RequiredParam -PromptLabel "Enter GCP Project ID (-ProjectId)" -ExampleHint "my-gcp-project-id"
    } else {
        $MissingErrors.Add("-ProjectId is required (non-empty GCP Project ID).")
    }
}
if ($AuthMode -eq "WorkforceOIDC") {
    if ($ProjectNumber -notmatch '^\d+$') {
        if ($IsInteractive -and [string]::IsNullOrWhiteSpace($ProjectNumber)) {
            $ProjectNumber = Read-RequiredParam -PromptLabel "Enter numeric GCP Project Number (-ProjectNumber)" -ExampleHint "123456789012" -ValidationRegex '^\d+$' -ValidationError "ProjectNumber must be numeric digits only."
            if ([string]::IsNullOrWhiteSpace($EntraTenantId) -and [string]::IsNullOrWhiteSpace($EntraClientId) -and [string]::IsNullOrWhiteSpace($IdpTokenFile) -and [string]::IsNullOrWhiteSpace($IdpTokenExecutable)) {
                $OptTenant = (Read-Host "  Entra Tenant ID for Windows WAM (recommended; press Enter to use -IdpTokenFile instead)").Trim()
                if ($OptTenant) {
                    $EntraTenantId = $OptTenant
                    $EntraClientId = Read-RequiredParam -PromptLabel "Enter Entra Application (Client) ID (-EntraClientId)" -ExampleHint "00000000-0000-0000-0000-000000000000" -ValidationRegex '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' -ValidationError "EntraClientId must be a valid GUID."
                } else {
                    $OptFile = (Read-Host "  Pilot -IdpTokenFile path (press Enter if using a customized get-idp-oidc-token.ps1)").Trim()
                    if ($OptFile) { $IdpTokenFile = $OptFile }
                }
            }
        } else {
            $MissingErrors.Add("-ProjectNumber (numeric) is required for AuthMode=WorkforceOIDC.")
        }
    }
} elseif ($AuthMode -eq "WorkloadX509") {
    if ([string]::IsNullOrWhiteSpace($WorkloadAudience) -or ($WorkloadAudience -notmatch $WorkloadAudienceRegex)) {
        if ($IsInteractive -and [string]::IsNullOrWhiteSpace($WorkloadAudience)) {
            $WorkloadAudience = Read-RequiredParam -PromptLabel "Enter Workload Identity Provider Audience (-WorkloadAudience)" -ExampleHint "//iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/my-pool/providers/my-prov" -ValidationRegex $WorkloadAudienceRegex -ValidationError "Expected: //iam.googleapis.com/projects/<NUMBER>/locations/global/workloadIdentityPools/<POOL>/providers/<PROVIDER>"
            if ([string]::IsNullOrWhiteSpace($ServiceAccountEmail)) {
                $OptSa = (Read-Host "  Optional -ServiceAccountEmail for Option 2A (press Enter for Option 2B user cert)").Trim()
                if ($OptSa) { $ServiceAccountEmail = $OptSa }
            }
        } else {
            $MissingErrors.Add("-WorkloadAudience is required for AuthMode=WorkloadX509 (expected: //iam.googleapis.com/projects/<NUM>/locations/global/workloadIdentityPools/<POOL>/providers/<PROV>).")
        }
    }
}
if ($MissingErrors.Count -gt 0) {
    foreach ($ErrLine in $MissingErrors) {
        Write-Host "[ERROR] $ErrLine" -ForegroundColor Red
    }
    Write-Host ""
    Show-Usage
    exit 1
}

$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$BundleDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$InstallRoot = "C:\Program Files\Nandi"
$ProgramDataRoot = "C:\ProgramData\Nandi"
$HelperBinDir = Join-Path $ProgramDataRoot "bin"
$AntigravityDir = "C:\Program Files\Google\Antigravity"
$AntigravityPolicyDir = "C:\ProgramData\Antigravity"
$BundledPythonDir = "C:\Program Files\NandiPython"

function Write-Utf8NoBom {
    param([string]$Path, [string]$Content)
    $Parent = Split-Path -Parent $Path
    if ($Parent -and (-not (Test-Path $Parent))) {
        New-Item -ItemType Directory -Path $Parent -Force | Out-Null
    }
    [System.IO.File]::WriteAllText($Path, $Content, $Utf8NoBom)
}

function Set-MachineEnvSafe {
    param([string]$Name, [string]$Value)
    # Write directly to HKLM instead of [Environment]::SetEnvironmentVariable(..., "Machine"),
    # which calls SendMessageTimeout(..., SMTO_NORMAL) and hangs in Session 0 (SYSTEM).
    $RegPath = "Registry::HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager\Environment"
    Set-ItemProperty -Path $RegPath -Name $Name -Value $Value -Type String
    Set-Item -Path "Env:\$Name" -Value $Value
}

function Invoke-Icacls {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)
    & icacls @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "icacls failed with exit code $LASTEXITCODE for arguments: $($Arguments -join ' ')"
    }
}

function Test-IsReparsePoint {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    $Attrs = [System.IO.File]::GetAttributes($Path)
    return (($Attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Test-IsAdminOwned {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    $Acl = Get-Acl -LiteralPath $Path
    $OwnerSid = $Acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    return ($OwnerSid -in @("S-1-5-18", "S-1-5-32-544"))
}

function Remove-DirectoryTreeSafe {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $Attrs = [System.IO.File]::GetAttributes($Path)
    $IsDir = (($Attrs -band [System.IO.FileAttributes]::Directory) -ne 0)
    $IsReparse = (($Attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
    if ($IsReparse) {
        if ($IsDir) {
            [System.IO.Directory]::Delete($Path, $false)
        } else {
            [System.IO.File]::Delete($Path)
        }
        return
    }
    if (-not $IsDir) {
        if (($Attrs -band [System.IO.FileAttributes]::ReadOnly) -ne 0) {
            [System.IO.File]::SetAttributes($Path, ($Attrs -band (-bnot [System.IO.FileAttributes]::ReadOnly)))
        }
        [System.IO.File]::Delete($Path)
        return
    }
    $DirInfo = New-Object System.IO.DirectoryInfo($Path)
    foreach ($Child in $DirInfo.GetFileSystemInfos()) {
        Remove-DirectoryTreeSafe -Path $Child.FullName
    }
    [System.IO.Directory]::Delete($Path, $false)
}

function Reset-LockedDirectory {
    param([string]$Path, [switch]$SystemOnly)
    Remove-DirectoryTreeSafe -Path $Path
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    Invoke-Icacls -Arguments @($Path, "/setowner", "*S-1-5-32-544")
    if ($SystemOnly) {
        Invoke-Icacls -Arguments @($Path, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
    } else {
        Invoke-Icacls -Arguments @($Path, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX")
    }
}

function Initialize-AntigravityPolicyDir {
    param([Parameter(Mandatory = $true)][string]$Path)
    $SettingsPath = Join-Path $Path "admin_settings.json"
    $TrustedExisting = $false
    if (Test-Path -LiteralPath $Path) {
        $DirAttrs = [System.IO.File]::GetAttributes($Path)
        $DirIsDir = (($DirAttrs -band [System.IO.FileAttributes]::Directory) -ne 0)
        $DirIsReparse = (($DirAttrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
        if ($DirIsDir -and (-not $DirIsReparse) -and (Test-IsAdminOwned -Path $Path)) {
            $SettingsSafe = $true
            if (Test-Path -LiteralPath $SettingsPath) {
                if ((Test-IsReparsePoint -Path $SettingsPath) -or (-not (Test-IsAdminOwned -Path $SettingsPath))) {
                    $SettingsSafe = $false
                }
            }
            if ($SettingsSafe) {
                $TrustedExisting = $true
            }
        }
    }
    if (-not $TrustedExisting) {
        Reset-LockedDirectory -Path $Path
        return
    }
    Invoke-Icacls -Arguments @($Path, "/setowner", "*S-1-5-32-544")
    Invoke-Icacls -Arguments @($Path, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX")
}

function ConvertTo-OrderedHashtable {
    param([object]$InputObject)
    if ($null -eq $InputObject) { return $null }
    if ($InputObject -is [System.Management.Automation.PSCustomObject]) {
        $Map = [ordered]@{}
        foreach ($Prop in $InputObject.PSObject.Properties) {
            $Map[$Prop.Name] = ConvertTo-OrderedHashtable -InputObject $Prop.Value
        }
        return $Map
    }
    if (($InputObject -is [System.Collections.IEnumerable]) -and (-not ($InputObject -is [string]))) {
        $List = @()
        foreach ($Item in $InputObject) {
            $List += ,(ConvertTo-OrderedHashtable -InputObject $Item)
        }
        return ,$List
    }
    return $InputObject
}

function Test-AdminSettingsObject {
    param(
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$Settings,
        [string]$ExpectedWifProvider = "",
        [string]$AuthModeName = "",
        [string]$CustomCaPath = "",
        [switch]$WarnOnWifDrift
    )
    $GatewayEnabled = $false
    if ($Settings.Contains("gateway") -and ($Settings["gateway"] -is [System.Collections.IDictionary])) {
        if ($Settings["gateway"].Contains("enabled") -and [bool]$Settings["gateway"]["enabled"]) {
            $GatewayEnabled = $true
        }
    }
    if ($GatewayEnabled -and ($AuthModeName -eq "WorkforceOIDC")) {
        Write-Warning "admin_settings.json has gateway.enabled=true alongside -AuthMode WorkforceOIDC. Antigravity Enterprise Gateway mode ignores authControls.wifProvider; Nandi standalone hooks still run."
    }
    if ($Settings.Contains("authControls") -and ($Settings["authControls"] -is [System.Collections.IDictionary])) {
        $Auth = $Settings["authControls"]
        $HasProj = $Auth.Contains("gcpProjectId") -and (-not [string]::IsNullOrWhiteSpace([string]$Auth["gcpProjectId"]))
        $HasLoc = $Auth.Contains("gcpLocation") -and (-not [string]::IsNullOrWhiteSpace([string]$Auth["gcpLocation"]))
        $HasLic = $Auth.Contains("licenseType") -and (-not [string]::IsNullOrWhiteSpace([string]$Auth["licenseType"]))
        if (($HasProj -or $HasLoc) -and (-not ($HasProj -and $HasLoc -and $HasLic))) {
            throw "Invalid existing admin_settings.json: authControls.gcpProjectId and authControls.gcpLocation require all three of gcpProjectId, gcpLocation (global|us|eu), and licenseType (enterprise|paygo), otherwise Antigravity fails closed."
        }
        if ($WarnOnWifDrift -and (-not $GatewayEnabled) -and (-not [string]::IsNullOrWhiteSpace($ExpectedWifProvider)) -and $Auth.Contains("wifProvider")) {
            $ExistingWif = ([string]$Auth["wifProvider"]).Trim() -replace '^//iam\.googleapis\.com/', ''
            if (-not [string]::IsNullOrWhiteSpace($ExistingWif) -and ($ExistingWif -ne $ExpectedWifProvider)) {
                Write-Warning "Existing admin_settings.json authControls.wifProvider ('$ExistingWif') differs from -WifProvider ('$ExpectedWifProvider')."
            }
        }
    }
    if ($WarnOnWifDrift -and (-not [string]::IsNullOrWhiteSpace($CustomCaPath))) {
        $HasCa = $Settings.Contains("caCertPath") -and (-not [string]::IsNullOrWhiteSpace([string]$Settings["caCertPath"]))
        if (-not $HasCa) {
            Write-Warning "Existing admin_settings.json has no caCertPath set while -CustomCaPemPath was provided. Ensure your MDM profile sets caCertPath if behind a TLS-inspecting proxy."
        }
    }
}

function Set-YamlQuotedScalar {
    param([string]$YamlText, [string]$Key, [string]$Value)
    $YamlEscaped = ($Value -replace "\\", "\\") -replace '"', '\"'
    $RegexSafe = $YamlEscaped -replace '\$', '$$$$'
    $Pattern = "(?m)^([ \t]*$([regex]::Escape($Key)):[ \t]*).*$"
    if ($YamlText -match $Pattern) {
        return ($YamlText -replace $Pattern, ('${1}"' + $RegexSafe + '"'))
    }
    $AnchorPattern = "(?m)^([ \t]*template_id:[ \t]*.*)$"
    if ($YamlText -match $AnchorPattern) {
        return ($YamlText -replace $AnchorPattern, ('${1}' + "`n  " + $Key + ': "' + $RegexSafe + '"'))
    }
    return $YamlText
}

function Get-RequiredWheelPythonInfo {
    param([string]$WheelDirPath)
    $WhlFiles = Get-ChildItem -Path $WheelDirPath -Filter "*.whl" -File -ErrorAction SilentlyContinue
    foreach ($Whl in $WhlFiles) {
        if ($Whl.Name -match '-cp3(\d+)-cp3\1-') {
            return @{ Minor = "3.$($Matches[1])"; Wheel = $Whl.Name }
        }
    }
    return @{ Minor = ""; Wheel = "" }
}

function Test-SystemPythonX64 {
    param([string]$ExePath, [string]$RequiredMinor = "", [string]$PinningWheel = "")
    if ([string]::IsNullOrWhiteSpace($ExePath) -or (-not (Test-Path $ExePath -PathType Leaf))) {
        return @{ Ok = $false; Reason = "file not found" }
    }
    if ($ExePath -match '\\WindowsApps\\') {
        return @{ Ok = $false; Reason = "rejected Microsoft Store alias (WindowsApps); machine-wide install required" }
    }
    if ($ExePath -match '^[A-Za-z]:\\Users\\') {
        return @{ Ok = $false; Reason = "rejected per-user path (C:\Users\...); machine-wide install required" }
    }
    $PrevEAP = $ErrorActionPreference
    $ProbeOut = @()
    $ProbeExit = 1
    try {
        # In Windows PowerShell 5.1, redirecting stderr (2>$null) under $ErrorActionPreference="Stop"
        # turns any native stderr line (e.g. a broken candidate's "Could not find platform independent
        # libraries <prefix>") into a terminating NativeCommandError before $LASTEXITCODE is checked.
        $ErrorActionPreference = "Continue"
        $ProbeOut = @(& $ExePath -E -c "import struct, sys; print('%d.%d|%d' % (sys.version_info[0], sys.version_info[1], struct.calcsize('P') * 8))" 2>$null)
        $ProbeExit = $LASTEXITCODE
    } catch {
        return @{ Ok = $false; Reason = "failed to execute python probe ($($_.Exception.Message))" }
    } finally {
        $ErrorActionPreference = $PrevEAP
    }
    if (($ProbeExit -ne 0) -or ($ProbeOut.Count -eq 0)) {
        return @{ Ok = $false; Reason = "failed to execute python probe (exit $ProbeExit)" }
    }
    $Parts = ([string]$ProbeOut[0]).Trim().Split('|')
    if ($Parts.Count -ne 2) {
        return @{ Ok = $false; Reason = "unexpected version probe output '$($ProbeOut[0])'" }
    }
    $FoundVer = $Parts[0]
    $Bits = $Parts[1]
    if ($Bits -ne "64") {
        return @{ Ok = $false; Reason = "Python $FoundVer is ${Bits}-bit; 64-bit required" }
    }
    $VerParts = $FoundVer.Split('.')
    $MajorInt = [int]$VerParts[0]
    $MinorInt = [int]$VerParts[1]
    if ($RequiredMinor -match '^3\.(\d+)$') {
        $ReqMinorInt = [int]$Matches[1]
        if (($MajorInt -ne 3) -or ($MinorInt -ne $ReqMinorInt)) {
            $WhyPin = if ($PinningWheel) { " (pinned by wheel $PinningWheel)" } else { "" }
            return @{ Ok = $false; Reason = "Python $FoundVer (64-bit) does not match required Python $RequiredMinor$WhyPin" }
        }
        return @{ Ok = $true; Reason = "Python $FoundVer (64-bit)" }
    }
    if (($MajorInt -lt 3) -or (($MajorInt -eq 3) -and ($MinorInt -lt 9))) {
        return @{ Ok = $false; Reason = "Python $FoundVer (64-bit) is below minimum supported Python 3.9" }
    }
    return @{ Ok = $true; Reason = "Python $FoundVer (64-bit)" }
}

function Resolve-SystemPython {
    param([string]$PreferredPath = "", [string]$RequiredMinor = "", [string]$PinningWheel = "")
    $Candidates = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrWhiteSpace($PreferredPath)) {
        $Candidates.Add($PreferredPath)
    }
    $Candidates.Add((Join-Path $BundledPythonDir "python.exe"))

    $RegBase = "HKLM:\SOFTWARE\Python\PythonCore"
    if (Test-Path $RegBase) {
        $VerKeys = Get-ChildItem -Path $RegBase -ErrorAction SilentlyContinue | Sort-Object Name -Descending
        foreach ($Vk in $VerKeys) {
            $IpKey = Join-Path $Vk.PSPath "InstallPath"
            if (Test-Path $IpKey) {
                $Props = Get-ItemProperty -Path $IpKey -ErrorAction SilentlyContinue
                $Exe = if ($Props.ExecutablePath) { [string]$Props.ExecutablePath }
                       elseif ($Props.'(default)') { Join-Path ([string]$Props.'(default)') "python.exe" }
                       else { "" }
                if ($Exe -and (-not $Candidates.Contains($Exe))) { $Candidates.Add($Exe) }
            }
        }
    }

    foreach ($Dir in (Get-ChildItem -Path "C:\Program Files" -Directory -Filter "Python3*" -ErrorAction SilentlyContinue | Sort-Object Name -Descending)) {
        $Exe = Join-Path $Dir.FullName "python.exe"
        if (-not $Candidates.Contains($Exe)) { $Candidates.Add($Exe) }
    }
    foreach ($Hit in (Get-Command python.exe -All -ErrorAction SilentlyContinue)) {
        if ($Hit.Source -and (-not $Candidates.Contains($Hit.Source))) {
            $Candidates.Add($Hit.Source)
        }
    }
    $Rejections = New-Object System.Collections.Generic.List[string]
    foreach ($Candidate in $Candidates) {
        $Check = Test-SystemPythonX64 -ExePath $Candidate -RequiredMinor $RequiredMinor -PinningWheel $PinningWheel
        if ($Check.Ok) {
            return @{ Path = $Candidate; Info = $Check.Reason; Rejections = $Rejections }
        }
        if (Test-Path $Candidate -PathType Leaf) {
            $Rejections.Add("  - ${Candidate}: $($Check.Reason)")
        } elseif (-not [string]::IsNullOrWhiteSpace($PreferredPath) -and ($Candidate -eq $PreferredPath)) {
            $Rejections.Add("  - ${Candidate}: $($Check.Reason)")
        }
    }
    return @{ Path = ""; Info = ""; Rejections = $Rejections }
}

# Stage 0: Validate bundle contents and channel-specific parameters upfront.
$SrcPlugin = Join-Path $BundleDir "AGY-Plugin"
if (-not (Test-Path $SrcPlugin -PathType Container)) {
    $ParentCandidate = Split-Path -Parent $BundleDir
    if (Test-Path (Join-Path $ParentCandidate "plugin.json") -PathType Leaf) {
        $SrcPlugin = $ParentCandidate
    } else {
        throw "AGY-Plugin folder not found in bundle at $SrcPlugin"
    }
}
$WheelsDir = Join-Path $BundleDir "wheels"
if (-not (Test-Path $WheelsDir -PathType Container)) {
    throw "Offline wheels folder not found in bundle at $WheelsDir"
}
if ($CustomCaPemPath -and (-not (Test-Path $CustomCaPemPath -PathType Leaf))) {
    throw "Specified -CustomCaPemPath not found: $CustomCaPemPath"
}

$ModeSlug = $AuthMode.Trim().ToLowerInvariant()
$SrcChannelModule = Join-Path $SrcPlugin "bin\channels\install-$ModeSlug.ps1"
if (-not (Test-Path $SrcChannelModule -PathType Leaf)) {
    throw "Unsupported or uninstalled -AuthMode '$AuthMode' (missing channel module $SrcChannelModule)."
}
. $SrcChannelModule
$WifProviderName = $WifProvider -replace '^//iam\.googleapis\.com/', ''
if (-not [string]::IsNullOrWhiteSpace($NandiWifProvider)) {
    if ($AuthMode -ne "WorkforceOIDC") {
        throw "-NandiWifProvider is only valid for -AuthMode WorkforceOIDC."
    }
    if ($NandiWifProvider.Trim() -notmatch $WifProviderRegex) {
        throw "Invalid -NandiWifProvider '$NandiWifProvider' (expected: locations/<loc>/workforcePools/<pool>/providers/<provider>)."
    }
    $NandiWifProviderName = $NandiWifProvider.Trim() -replace '^//iam\.googleapis\.com/', ''
} else {
    $NandiWifProviderName = $WifProviderName
}
$TokenFileSetting = Test-ChannelParameters

if ($SkipAdminSettings -and $DisableMarketplace) {
    throw "Cannot combine -SkipAdminSettings with -DisableMarketplace because -DisableMarketplace only modifies admin_settings.json."
}
if (($AuthMode -eq "WorkloadX509") -and (($TokenSessionMinutes -gt 60) -or ($RefreshIntervalMinutes -gt 45))) {
    throw "Invalid refresh/session timing for WorkloadX509: Google STS X.509 mTLS tokens are capped at 60 minutes (max -TokenSessionMinutes 60, max -RefreshIntervalMinutes 45)."
}
$MaxSafeRefresh = if ($TokenSessionMinutes -le 60) {
    [math]::Max(5, $TokenSessionMinutes - 15)
} else {
    [int][math]::Floor($TokenSessionMinutes / 2)
}
if ($RefreshIntervalMinutes -gt $MaxSafeRefresh) {
    throw "Invalid -RefreshIntervalMinutes ($RefreshIntervalMinutes) for -TokenSessionMinutes ($TokenSessionMinutes): must be <= $MaxSafeRefresh minutes to preserve retry margin before expiry."
}
$TokenFileMaxAgeSeconds = [math]::Max(300, ($TokenSessionMinutes - 10) * 60)

# Stage 1: Silent Antigravity (NSIS /S) and 64-bit Python (>= 3.9) verification/installation.
Write-Host "[Stage 1/6] Installing Antigravity and verifying 64-bit Python (>= 3.9)..."
$AgyInstaller = Join-Path $BundleDir "Antigravity-x64.exe"
if (Test-Path $AgyInstaller -PathType Leaf) {
    $AgyProc = Start-Process -FilePath $AgyInstaller -ArgumentList "/S", "/ALLUSERS", "/NORESTART", "/D=$AntigravityDir" -Wait -PassThru
    if ($AgyProc.ExitCode -ne 0) {
        throw "Antigravity NSIS installer failed with exit code $($AgyProc.ExitCode)"
    }
}
$AppUpdateYml = Join-Path $AntigravityDir "resources\app-update.yml"
if (Test-Path $AppUpdateYml -PathType Leaf) {
    Remove-Item -Path $AppUpdateYml -Force
}
$AgyExe = Join-Path $AntigravityDir "Antigravity.exe"
if (Test-Path $AgyExe -PathType Leaf) {
    $WshShell = New-Object -ComObject WScript.Shell
    foreach ($ScDir in @(
        (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs"),
        (Join-Path $env:PUBLIC "Desktop")
    )) {
        if (-not [string]::IsNullOrWhiteSpace($ScDir)) {
            if (-not (Test-Path $ScDir -PathType Container)) {
                New-Item -ItemType Directory -Path $ScDir -Force | Out-Null
            }
            $Lnk = $WshShell.CreateShortcut((Join-Path $ScDir "Antigravity.lnk"))
            $Lnk.TargetPath = $AgyExe
            $Lnk.WorkingDirectory = $AntigravityDir
            $Lnk.IconLocation = "$AgyExe,0"
            $Lnk.Save()
        }
    }
}

$NeedCryptography = (-not [string]::IsNullOrWhiteSpace($MachineCertPath))
$WheelPyInfo = Get-RequiredWheelPythonInfo -WheelDirPath $WheelsDir
$RequiredPyMinor = $WheelPyInfo.Minor
$PinningWheel = $WheelPyInfo.Wheel
$ReqLabel = if ($RequiredPyMinor) { "$RequiredPyMinor (required by $PinningWheel)" } else { ">= 3.9" }
$PyResolution = Resolve-SystemPython -PreferredPath $PythonPath -RequiredMinor $RequiredPyMinor -PinningWheel $PinningWheel
$PythonExe = $PyResolution.Path
$PythonInfo = $PyResolution.Info
if (-not $PythonExe) {
    $PyInstaller = Join-Path $BundleDir "python-amd64.exe"
    if (-not (Test-Path $PyInstaller -PathType Leaf)) {
        $PyMatches = @(Get-ChildItem -Path $BundleDir -Filter "python-*-amd64.exe" -File -ErrorAction SilentlyContinue)
        if ($PyMatches.Count -gt 0) { $PyInstaller = $PyMatches[0].FullName }
    }
    if (-not (Test-Path $PyInstaller -PathType Leaf)) {
        $RejDetail = if ($PyResolution.Rejections.Count -gt 0) {
            "`nChecked Python installations (all incompatible):`n" + ($PyResolution.Rejections -join "`n")
        } else {
            "`nNo machine-wide Python installations were found."
        }
        throw "No compatible 64-bit machine-wide Python $ReqLabel found and no Python installer (python-amd64.exe / python-*-amd64.exe) in $BundleDir.$RejDetail`nFix: rebuild the bundle with 'build-offline-bundle.ps1 -PythonVersion <XY>' to match the laptop's Python, stage a matching python-amd64.exe in the bundle, or pass -PythonPath <path>."
    }
    $PyProc = Start-Process -FilePath $PyInstaller -ArgumentList "/quiet", "InstallAllUsers=1", "PrependPath=0", "Include_test=0", "Include_launcher=0", "InstallLauncherAllUsers=0", "TargetDir=`"$BundledPythonDir`"" -Wait -PassThru
    if ($PyProc.ExitCode -ne 0) {
        throw "Python installer ($PyInstaller) failed with exit code $($PyProc.ExitCode). Inspect %TEMP%\Python*.log or C:\Windows\Temp\Python*.log for details."
    }
    $PythonExe = Join-Path $BundledPythonDir "python.exe"
    $PostCheck = Test-SystemPythonX64 -ExePath $PythonExe -RequiredMinor $RequiredPyMinor -PinningWheel $PinningWheel
    if (-not $PostCheck.Ok) {
        throw "Installed Python at $PythonExe is incompatible ($($PostCheck.Reason)). Expected 64-bit Python $ReqLabel. Rebuild the bundle with matching -PythonVersion and -PythonInstaller."
    }
    $PythonInfo = $PostCheck.Reason
}
Write-Host "  Using $PythonInfo at $PythonExe"

# Stage 2: Anti-squatting directories, plugin staging, and offline .venv.
Write-Host "[Stage 2/6] Staging Nandi plugin and building offline Python .venv..."
foreach ($LockedDir in @(
    $InstallRoot,
    $ProgramDataRoot,
    $HelperBinDir,
    (Join-Path $ProgramDataRoot "cache"),
    (Join-Path $ProgramDataRoot "certs")
)) {
    Reset-LockedDirectory -Path $LockedDir
}
if (-not $SkipAdminSettings) {
    Initialize-AntigravityPolicyDir -Path $AntigravityPolicyDir
}

$DestPlugin = Join-Path $InstallRoot "AGY-Plugin"
Copy-Item -Path $SrcPlugin -Destination $DestPlugin -Recurse -Force

$VenvDir = Join-Path $DestPlugin ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
& $PythonExe -E -m venv --clear $VenvDir
if ($LASTEXITCODE -ne 0) {
    throw "Failed to create Python venv at $VenvDir"
}

$PipPackages = New-Object System.Collections.Generic.List[string]
foreach ($BasePkg in @("google-auth", "requests", "urllib3", "certifi")) {
    $PipPackages.Add($BasePkg)
}
if ($NeedCryptography -and (Get-ChildItem -Path $WheelsDir -Filter "cryptography*" -File -ErrorAction SilentlyContinue)) {
    $PipPackages.Add("cryptography")
}
$NeedEntraWam = (-not [string]::IsNullOrWhiteSpace($EntraTenantId)) -or (-not [string]::IsNullOrWhiteSpace($EntraClientId))
$HasMsalWheels = @(Get-ChildItem -Path $WheelsDir -Filter "msal-*" -File -ErrorAction SilentlyContinue).Count -gt 0
if ($NeedEntraWam -and (-not $HasMsalWheels)) {
    throw "Windows WAM (-EntraTenantId/-EntraClientId) requires msal[broker] wheels in $WheelsDir. Rebuild the bundle with 'build-offline-bundle.ps1'."
}
if ($NeedEntraWam -or $HasMsalWheels) {
    $PipPackages.Add("msal[broker]")
}
& $VenvPython -E -m pip install --no-index --find-links $WheelsDir @($PipPackages.ToArray())
if ($LASTEXITCODE -ne 0) {
    $WheelNames = @(Get-ChildItem -Path $WheelsDir -Filter "*.whl" -File -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) -join ", "
    throw "Offline pip install failed (exit $LASTEXITCODE) using $PythonInfo ($PythonExe) against wheels in ${WheelsDir}: [$WheelNames]. Ensure the bundle was built with 'build-offline-bundle.ps1 -PythonVersion <XY>' matching this Python version."
}

# Stage 3: Dual Corporate Root CA Bundle (Automatic Cert:\LocalMachine\Root or Manual PEM).
Write-Host "[Stage 3/6] Building combined CA bundle for TLS inspection proxy compatibility..."
$CertsDir = Join-Path $ProgramDataRoot "certs"
$CombinedCaPath = Join-Path $CertsDir "combined-ca-bundle.pem"
$RefreshCliPath = Join-Path $DestPlugin "src\cli\refresh_adc_token.py"

$ExtraCaPem = if ($CustomCaPemPath) {
    [System.IO.File]::ReadAllText($CustomCaPemPath, $Utf8NoBom)
} else {
    $PemBlocks = New-Object System.Collections.Generic.List[string]
    foreach ($Cert in (Get-ChildItem -Path "Cert:\LocalMachine\Root" -ErrorAction SilentlyContinue)) {
        $Base64 = [System.Convert]::ToBase64String($Cert.RawData, [System.Base64FormattingOptions]::InsertLineBreaks)
        $PemBlocks.Add("-----BEGIN CERTIFICATE-----`n$Base64`n-----END CERTIFICATE-----")
    }
    ($PemBlocks -join "`n") + "`n"
}

# Avoid piping native python.exe into Select-Object -First 1, which kills python.exe in PS 5.1.
$CertifiLines = @(& $VenvPython -E $RefreshCliPath --print-certifi)
$CertifiExit = $LASTEXITCODE
$CertifiPath = if ($CertifiLines.Count -gt 0) { ([string]$CertifiLines[0]).Trim() } else { "" }
if (($CertifiExit -ne 0) -or [string]::IsNullOrWhiteSpace($CertifiPath) -or (-not (Test-Path $CertifiPath -PathType Leaf))) {
    throw "Failed to resolve certifi CA bundle path from $VenvPython (exit $CertifiExit)"
}
$CertifiPem = [System.IO.File]::ReadAllText($CertifiPath, $Utf8NoBom)
if ([string]::IsNullOrWhiteSpace($CertifiPem)) {
    throw "Resolved certifi CA bundle at $CertifiPath is empty."
}
Write-Utf8NoBom -Path $CombinedCaPath -Content ($CertifiPem.TrimEnd() + "`n`n" + $ExtraCaPem.TrimStart())
Set-MachineEnvSafe -Name "REQUESTS_CA_BUNDLE" -Value $CombinedCaPath
Set-MachineEnvSafe -Name "SSL_CERT_FILE" -Value $CombinedCaPath

# Stage 4: Channel credential artifacts, admin_settings.json, and config.yaml.
Write-Host "[Stage 4/6] Writing locked policy, credential configs, and config.yaml..."
Install-ChannelCredentialArtifacts

$AdminSettingsPath = Join-Path $AntigravityPolicyDir "admin_settings.json"
if ($SkipAdminSettings) {
    if (-not (Test-Path -LiteralPath $AdminSettingsPath)) {
        Write-Warning "Skipping admin_settings.json (-SkipAdminSettings): file not found at $AdminSettingsPath. Ensure your separate MDM profile deploys it before users launch Antigravity."
    } else {
        if ((Test-IsReparsePoint -Path $AntigravityPolicyDir) -or (Test-IsReparsePoint -Path $AdminSettingsPath)) {
            throw "Security check failed (-SkipAdminSettings): $AntigravityPolicyDir or $AdminSettingsPath is a reparse point (symlink/junction)."
        }
        if ((-not (Test-IsAdminOwned -Path $AntigravityPolicyDir)) -or (-not (Test-IsAdminOwned -Path $AdminSettingsPath))) {
            throw "Security check failed (-SkipAdminSettings): $AntigravityPolicyDir and $AdminSettingsPath must be owned by SYSTEM or Administrators."
        }
        $RawExisting = [System.IO.File]::ReadAllText($AdminSettingsPath, $Utf8NoBom).Trim()
        try {
            $ParsedExisting = ConvertTo-OrderedHashtable -InputObject ($RawExisting | ConvertFrom-Json)
        } catch {
            throw "Invalid existing admin_settings.json at $AdminSettingsPath (-SkipAdminSettings): failed to parse JSON ($($_.Exception.Message))."
        }
        if (-not ($ParsedExisting -is [System.Collections.IDictionary])) {
            throw "Invalid existing admin_settings.json at $AdminSettingsPath (-SkipAdminSettings): top-level JSON must be an object."
        }
        Test-AdminSettingsObject -Settings $ParsedExisting -ExpectedWifProvider $WifProviderName -AuthModeName $AuthMode -CustomCaPath $CustomCaPemPath -WarnOnWifDrift
    }
} else {
    $AdminSettings = [ordered]@{}
    if (Test-Path -LiteralPath $AdminSettingsPath -PathType Leaf) {
        $RawExisting = [System.IO.File]::ReadAllText($AdminSettingsPath, $Utf8NoBom).Trim()
        if (-not [string]::IsNullOrWhiteSpace($RawExisting)) {
            try {
                $ParsedExisting = ConvertTo-OrderedHashtable -InputObject ($RawExisting | ConvertFrom-Json)
            } catch {
                throw "Invalid existing admin_settings.json at ${AdminSettingsPath}: failed to parse JSON ($($_.Exception.Message)). Fix or remove it before running the installer."
            }
            if (-not ($ParsedExisting -is [System.Collections.IDictionary])) {
                throw "Invalid existing admin_settings.json at ${AdminSettingsPath}: top-level JSON must be an object."
            }
            $AdminSettings = $ParsedExisting
        }
    }
    Test-AdminSettingsObject -Settings $AdminSettings -ExpectedWifProvider $WifProviderName -AuthModeName $AuthMode -CustomCaPath $CustomCaPemPath

    $KeepExistingCa = $false
    if ($AdminSettings.Contains("caCertPath") -and (-not [string]::IsNullOrWhiteSpace([string]$AdminSettings["caCertPath"]))) {
        $ExistingCaPath = [string]$AdminSettings["caCertPath"]
        if (Test-Path -LiteralPath $ExistingCaPath -PathType Leaf) {
            $KeepExistingCa = $true
        }
    }
    if (-not $KeepExistingCa) {
        $AdminSettings["caCertPath"] = $CombinedCaPath
    }

    if (-not [string]::IsNullOrWhiteSpace($WifProviderName)) {
        if (-not ($AdminSettings.Contains("authControls") -and ($AdminSettings["authControls"] -is [System.Collections.IDictionary]))) {
            $AdminSettings["authControls"] = [ordered]@{}
        }
        $AdminSettings["authControls"]["wifProvider"] = $WifProviderName
        $AdminSettings["authControls"]["disableConsumerLogin"] = $true
    }

    if (-not ($AdminSettings.Contains("pluginControls") -and ($AdminSettings["pluginControls"] -is [System.Collections.IDictionary]))) {
        $AdminSettings["pluginControls"] = [ordered]@{}
    }
    $ExistingPluginsDisabled = $AdminSettings["pluginControls"].Contains("pluginsDisabled") -and [bool]$AdminSettings["pluginControls"]["pluginsDisabled"]
    $ExistingMarketplaceDisabled = $AdminSettings["pluginControls"].Contains("marketplaceDisabled") -and [bool]$AdminSettings["pluginControls"]["marketplaceDisabled"]
    $AdminSettings["pluginControls"]["pluginsDisabled"] = ([bool]$DisableMarketplace) -or $ExistingPluginsDisabled
    $AdminSettings["pluginControls"]["marketplaceDisabled"] = ([bool]$DisableMarketplace) -or $ExistingMarketplaceDisabled

    Write-Utf8NoBom -Path $AdminSettingsPath -Content ($AdminSettings | ConvertTo-Json -Depth 10)
}

$ConfigYamlPath = Join-Path $DestPlugin "config\config.yaml"
if (-not (Test-Path $ConfigYamlPath -PathType Leaf)) {
    throw "config.yaml not found at $ConfigYamlPath"
}
$CfgText = [System.IO.File]::ReadAllText($ConfigYamlPath, $Utf8NoBom)
$ModelArmorEndpoint = if ($Location -eq "global") {
    "modelarmor.googleapis.com"
} else {
    "modelarmor.$Location.rep.googleapis.com"
}
$CfgText = Set-YamlQuotedScalar -YamlText $CfgText -Key "project_id" -Value $ProjectId
$CfgText = Set-YamlQuotedScalar -YamlText $CfgText -Key "location" -Value $Location
$CfgText = Set-YamlQuotedScalar -YamlText $CfgText -Key "template_id" -Value $TemplateId
$CfgText = Set-YamlQuotedScalar -YamlText $CfgText -Key "endpoint" -Value $ModelArmorEndpoint
$CfgText = Set-YamlQuotedScalar -YamlText $CfgText -Key "token_file" -Value $TokenFileSetting
$CfgText = Set-YamlQuotedScalar -YamlText $CfgText -Key "token_file_max_age_seconds" -Value ([string]$TokenFileMaxAgeSeconds)
Write-Utf8NoBom -Path $ConfigYamlPath -Content $CfgText

# Stage 5: Seed hooks.golden.json and existing user profiles.
Write-Host "[Stage 5/6] Seeding golden hooks.json for existing user profiles..."
$HookScriptPath = switch ($GuardProfile) {
    "fsi-unified-guard" { Join-Path $DestPlugin "src\hooks\combined_guard_hook.py" }
    "fsi-pii-guard"     { Join-Path $DestPlugin "src\hooks\pii_hook.py" }
    default             { Join-Path $DestPlugin "src\hooks\model_armor_hook.py" }
}
$HookTimeoutSeconds = switch ($GuardProfile) {
    "fsi-unified-guard" { 35 }
    "fsi-pii-guard"     { 15 }
    default             { 30 }
}
$HookCmdPrefix = "`"$VenvPython`" -E `"$HookScriptPath`""
$GoldenHooksObj = @{
    $GuardProfile = @{
        enabled = $true
        PreInvocation = @(
            @{ type = "command"; command = "$HookCmdPrefix --event=pre_invocation"; timeout = $HookTimeoutSeconds }
        )
        PreToolUse = @(
            @{
                matcher = ".*"
                hooks = @(
                    @{ type = "command"; command = "$HookCmdPrefix --event=pre_tool_use"; timeout = $HookTimeoutSeconds }
                )
            }
        )
        PostInvocation = @(
            @{ type = "command"; command = "$HookCmdPrefix --event=post_invocation"; timeout = 15 }
        )
    }
}
$GoldenHooksJson = $GoldenHooksObj | ConvertTo-Json -Depth 10
Write-Utf8NoBom -Path (Join-Path $InstallRoot "hooks.golden.json") -Content $GoldenHooksJson

$UserProfiles = Get-ChildItem -Path "C:\Users" -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -notin @("Public", "Default", "Default User", "All Users") }
foreach ($ProfileDir in $UserProfiles) {
    $GeminiRootDir = Join-Path $ProfileDir.FullName ".gemini"
    $GeminiCfgDir = Join-Path $GeminiRootDir "config"
    $HooksPath = Join-Path $GeminiCfgDir "hooks.json"
    if (-not (Test-Path $GeminiCfgDir)) {
        New-Item -ItemType Directory -Path $GeminiCfgDir -Force | Out-Null
    }
    Write-Utf8NoBom -Path $HooksPath -Content $GoldenHooksJson
    if ($EnableGranularGeminiAcls) {
        foreach ($LockedGeminiDir in @($GeminiRootDir, $GeminiCfgDir)) {
            Invoke-Icacls -Arguments @($LockedGeminiDir, "/setowner", "*S-1-5-18")
            Invoke-Icacls -Arguments @(
                $LockedGeminiDir,
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
                "*S-1-3-0:(OI)(CI)(IO)F",
                "*S-1-5-32-545:(RX,WD,AD)",
                "*S-1-5-32-545:(OI)(CI)(IO)M"
            )
            Invoke-Icacls -Arguments @($LockedGeminiDir, "/deny", "*S-1-5-32-545:(DE)")
        }
        Invoke-Icacls -Arguments @($HooksPath, "/setowner", "*S-1-5-18")
        Invoke-Icacls -Arguments @($HooksPath, "/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F", "*S-1-5-32-545:RX")
    }
}

# Stage 6: Register battery-safe Scheduled Task for the selected credential channel.
Write-Host "[Stage 6/6] Registering battery-safe Scheduled Task..."
$TaskSettings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
$RepeatTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes $RefreshIntervalMinutes)
Register-ChannelScheduledTask

Write-Host "Nandi enterprise installation completed successfully for AuthMode=$AuthMode."
