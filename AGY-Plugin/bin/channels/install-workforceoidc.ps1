# Architecture 1 (WorkforceOIDC) installer channel module dot-sourced by install-enterprise-windows.ps1.

function Test-PathInsideManagedRoot {
    param([string]$CandidatePath)
    if ([string]::IsNullOrWhiteSpace($CandidatePath)) { return $false }
    $FullCandidate = try { [System.IO.Path]::GetFullPath($CandidatePath) } catch { $CandidatePath }
    foreach ($ManagedRoot in @($ProgramDataRoot, $InstallRoot)) {
        if ([string]::IsNullOrWhiteSpace($ManagedRoot)) { continue }
        $FullManaged = ([System.IO.Path]::GetFullPath($ManagedRoot)).TrimEnd('\')
        if ($FullCandidate.Equals($FullManaged, [System.StringComparison]::OrdinalIgnoreCase) -or
            $FullCandidate.StartsWith($FullManaged + "\", [System.StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
}

function Assert-ValidPilotJwtFile {
    param([string]$TokenPath)
    if (Test-PathInsideManagedRoot -CandidatePath $TokenPath) {
        throw "Invalid -IdpTokenFile '$TokenPath': cannot reside under $ProgramDataRoot or $InstallRoot because the installer deletes and recreates those directories. Stage it elsewhere (e.g. C:\CorpAuth\oidc_id_token.txt)."
    }
    if (-not (Test-Path $TokenPath -PathType Leaf)) {
        throw "Invalid -IdpTokenFile: file not found at '$TokenPath'. Create a valid OIDC id_token file first, or use -EntraTenantId and -EntraClientId for zero-touch Windows WAM."
    }
    $RawJwt = [System.IO.File]::ReadAllText($TokenPath, [System.Text.Encoding]::UTF8).Trim()
    if ([string]::IsNullOrWhiteSpace($RawJwt)) {
        throw "Invalid -IdpTokenFile '$TokenPath': file is empty. Write a valid OIDC id_token JWT or use -EntraTenantId and -EntraClientId for Windows WAM."
    }
    $Parts = $RawJwt.Split('.')
    if (($Parts.Length -ne 3) -or (-not $Parts[0].StartsWith("eyJ", [System.StringComparison]::Ordinal)) -or [string]::IsNullOrWhiteSpace($Parts[1])) {
        throw "Invalid -IdpTokenFile '$TokenPath': contents are not a 3-part OIDC JWT (expected 'eyJ...')."
    }
    $B64 = $Parts[1].Replace('-', '+').Replace('_', '/')
    switch ($B64.Length % 4) {
        2 { $B64 += "==" }
        3 { $B64 += "=" }
        1 { throw "Invalid -IdpTokenFile '$TokenPath': malformed base64url JWT payload." }
    }
    try {
        $PayloadJson = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($B64))
        $Claims = $PayloadJson | ConvertFrom-Json
    } catch {
        throw "Invalid -IdpTokenFile '$TokenPath': failed to decode JWT payload JSON ($($_.Exception.Message))."
    }
    if ((-not $Claims) -or ($null -eq $Claims.exp)) {
        throw "Invalid -IdpTokenFile '$TokenPath': JWT payload is missing the required 'exp' claim."
    }
    $UnixEpochUtc = New-Object System.DateTime(1970, 1, 1, 0, 0, 0, [System.DateTimeKind]::Utc)
    $NowEpoch = [int64]([System.DateTime]::UtcNow - $UnixEpochUtc).TotalSeconds
    $JwtExp = [int64]$Claims.exp
    if ($JwtExp -le ($NowEpoch + 60)) {
        $ExpiredMins = [math]::Max(0, [int][math]::Round(($NowEpoch - $JwtExp) / 60.0))
        throw "Invalid -IdpTokenFile '$TokenPath': OIDC JWT is expired (or expires within 60s; expired ~${ExpiredMins}m ago). Mint a fresh token for pilot testing, or use -EntraTenantId and -EntraClientId for automatic 25-minute Windows WAM refresh."
    }
    $RemainingMins = [int][math]::Floor(($JwtExp - $NowEpoch) / 60.0)
    Write-Warning "Using static -IdpTokenFile '$TokenPath' (expires in ~${RemainingMins}m). For production rollouts without ~60m expiry, use -EntraTenantId and -EntraClientId (Windows WAM)."
}

function Test-ChannelParameters {
    if ($ProjectNumber -notmatch '^\d+$') {
        throw "Architecture 1 (WorkforceOIDC) requires a numeric GCP -ProjectNumber for workforce_pool_user_project."
    }
    $HasEntraTenant = -not [string]::IsNullOrWhiteSpace($EntraTenantId)
    $HasEntraClient = -not [string]::IsNullOrWhiteSpace($EntraClientId)
    $HasTokenFile = -not [string]::IsNullOrWhiteSpace($IdpTokenFile)
    $HasTokenExec = -not [string]::IsNullOrWhiteSpace($IdpTokenExecutable)

    if ($HasEntraTenant -xor $HasEntraClient) {
        throw "Windows WAM requires both -EntraTenantId and -EntraClientId."
    }
    if ($HasEntraTenant) {
        if ($HasTokenFile -or $HasTokenExec) {
            throw "Cannot combine -EntraTenantId/-EntraClientId with -IdpTokenFile or -IdpTokenExecutable."
        }
        $TrimmedTenant = $EntraTenantId.Trim()
        $TrimmedClient = $EntraClientId.Trim()
        if (($TrimmedTenant -match '[\s"&|<>^]') -or ($TrimmedClient -match '[\s"&|<>^]')) {
            throw "Invalid -EntraTenantId or -EntraClientId: whitespace and shell metacharacters are not allowed."
        }
        $GuidRegex = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'
        $DomainRegex = '^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$'
        if ($TrimmedClient -notmatch $GuidRegex) {
            throw "Invalid -EntraClientId '$TrimmedClient': expected a Microsoft Entra Application (Client) ID GUID (e.g. 11111111-2222-3333-4444-555555555555)."
        }
        if (($TrimmedTenant -in @("common", "organizations", "consumers")) -or
            (($TrimmedTenant -notmatch $GuidRegex) -and ($TrimmedTenant -notmatch $DomainRegex))) {
            throw "Invalid -EntraTenantId '$TrimmedTenant': expected a single-tenant Entra Tenant GUID or verified domain (e.g. contoso.onmicrosoft.com); multi-tenant aliases like 'common' are not valid for Workforce Identity Federation."
        }
    }
    if ($HasTokenFile -and $HasTokenExec) {
        throw "Pass either -IdpTokenFile or -IdpTokenExecutable, not both."
    }
    if ($HasTokenFile) {
        Assert-ValidPilotJwtFile -TokenPath $IdpTokenFile.Trim()
    }
    if ($HasTokenExec) {
        $TrimmedIdp = $IdpTokenExecutable.Trim()
        $ForwardIdp = $TrimmedIdp -replace "\\", "/"
        if ($TrimmedIdp.StartsWith('"') -or
            ((Test-Path $TrimmedIdp -PathType Leaf) -and ($TrimmedIdp -match '\s')) -or
            ($ForwardIdp -match '^[A-Za-z]:/Program Files')) {
            throw "Invalid -IdpTokenExecutable: executable path cannot contain spaces. Stage in a space-free directory outside C:\ProgramData\Nandi."
        }
        $FirstTok = ($TrimmedIdp -split '\s+')[0]
        if ((Test-PathInsideManagedRoot -CandidatePath $FirstTok) -or
            ($TrimmedIdp -match '(?i)C:[\\/](ProgramData|Program Files)[\\/]Nandi([\\/]|$)')) {
            throw "Invalid -IdpTokenExecutable '$TrimmedIdp': cannot reference paths under $ProgramDataRoot or $InstallRoot because the installer deletes and recreates those directories. Stage your helper outside C:\ProgramData\Nandi (e.g. C:\CorpAuth\get-token.cmd)."
        }
        if ((-not (Test-Path $FirstTok -PathType Leaf)) -and (-not (Get-Command $FirstTok -ErrorAction SilentlyContinue))) {
            throw "Invalid -IdpTokenExecutable '$TrimmedIdp': executable '$FirstTok' was not found on disk or in PATH."
        }
    }
    if ((-not $HasEntraTenant) -and (-not $HasTokenFile) -and (-not $HasTokenExec)) {
        $SrcIdpScript = if ($SrcPlugin) { Join-Path $SrcPlugin "bin\get-idp-oidc-token.ps1" } else { "" }
        $IsDefaultPlaceholder = $true
        if ($SrcIdpScript -and (Test-Path $SrcIdpScript -PathType Leaf)) {
            $ScriptContent = [System.IO.File]::ReadAllText($SrcIdpScript, [System.Text.Encoding]::UTF8)
            if ($ScriptContent -notmatch 'No OIDC ID token source configured') {
                $IsDefaultPlaceholder = $false
            }
        }
        if ($IsDefaultPlaceholder) {
            throw @"
Architecture 1 (WorkforceOIDC) requires an explicit IdP token source. Pass one of:
  1. Windows WAM (Recommended): -EntraTenantId <TENANT_GUID_OR_DOMAIN> -EntraClientId <APP_CLIENT_GUID>
  2. Custom IdP helper:         -IdpTokenExecutable "C:\CorpAuth\get-token.cmd"
  3. Pilot static token file:   -IdpTokenFile "C:\CorpAuth\oidc_id_token.txt"
(Or customize AGY-Plugin\bin\get-idp-oidc-token.ps1 before building the offline bundle.)
"@
        }
    }
    return "%LOCALAPPDATA%\Nandi\cache\access_token"
}

function Install-ChannelCredentialArtifacts {
    $SrcIdpPs1 = Join-Path $DestPlugin "bin\get-idp-oidc-token.ps1"
    if (-not (Test-Path $SrcIdpPs1 -PathType Leaf)) {
        throw "Required WorkforceOIDC helper missing at $SrcIdpPs1"
    }
    Copy-Item -Path $SrcIdpPs1 -Destination (Join-Path $HelperBinDir "get-idp-oidc-token.ps1") -Force

    $CredSource = if ($IdpTokenFile) {
        @{ file = ($IdpTokenFile -replace "\\", "/") }
    } elseif ((-not [string]::IsNullOrWhiteSpace($EntraTenantId)) -and (-not [string]::IsNullOrWhiteSpace($EntraClientId))) {
        $EntraPyPath = Join-Path $DestPlugin "bin\get_entra_token.py"
        if (-not (Test-Path $EntraPyPath -PathType Leaf)) {
            throw "Required Entra WAM helper missing at $EntraPyPath"
        }
        $EntraCmdPath = Join-Path $HelperBinDir "get-entra-token.cmd"
        $EntraCmdBody = "@echo off`r`n`"$VenvPython`" -E `"$EntraPyPath`" --tenant-id `"$($EntraTenantId.Trim())`" --client-id `"$($EntraClientId.Trim())`" %*`r`n"
        Write-Utf8NoBom -Path $EntraCmdPath -Content $EntraCmdBody
        @{
            executable = @{
                command = ($EntraCmdPath -replace "\\", "/")
                timeout_millis = 10000
                output_file = "__USER_OUTPUT_FILE__"
            }
        }
    } else {
        $ExecCmd = if ($IdpTokenExecutable) {
            ($IdpTokenExecutable.Trim() -replace "\\", "/")
        } else {
            $DefaultIdpScript = ((Join-Path $HelperBinDir "get-idp-oidc-token.ps1") -replace "\\", "/")
            "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $DefaultIdpScript"
        }
        @{
            executable = @{
                command = $ExecCmd
                timeout_millis = 10000
                output_file = "__USER_OUTPUT_FILE__"
            }
        }
    }
    $CredTemplate = @{
        universe_domain = "googleapis.com"
        type = "external_account"
        audience = "//iam.googleapis.com/$NandiWifProviderName"
        subject_token_type = "urn:ietf:params:oauth:token-type:id_token"
        token_url = "https://sts.googleapis.com/v1/token"
        workforce_pool_user_project = $ProjectNumber
        credential_source = $CredSource
    }
    Write-Utf8NoBom -Path (Join-Path $InstallRoot "cred-config.template.json") -Content ($CredTemplate | ConvertTo-Json -Depth 6)
    if (-not $IdpTokenFile) {
        Set-MachineEnvSafe -Name "GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES" -Value "1"
    }
}

function Register-ChannelScheduledTask {
    $SyncScript = Join-Path $DestPlugin "bin\sync-user-nandi.ps1"
    $SilentLauncher = Join-Path $DestPlugin "bin\run_sync_silent.pyw"
    $VenvPythonW = Join-Path $VenvDir "Scripts\pythonw.exe"
    $PsArgs = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$SyncScript`" -AuthMode WorkforceOIDC"
    if ((Test-Path -LiteralPath $VenvPythonW -PathType Leaf) -and (Test-Path -LiteralPath $SilentLauncher -PathType Leaf)) {
        $Action = New-ScheduledTaskAction -Execute $VenvPythonW -Argument "-E `"$SilentLauncher`" powershell.exe $PsArgs"
    } else {
        $Action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $PsArgs
    }
    $LogonTrigger = New-ScheduledTaskTrigger -AtLogOn
    $Principal = New-ScheduledTaskPrincipal -GroupId "S-1-5-4" -RunLevel Limited
    Register-ScheduledTask -TaskName "Nandi-User-WIF-Sync" -Action $Action -Trigger @($LogonTrigger, $RepeatTrigger) -Principal $Principal -Settings $TaskSettings -Force | Out-Null
    Start-ScheduledTask -TaskName "Nandi-User-WIF-Sync" -ErrorAction SilentlyContinue
}
