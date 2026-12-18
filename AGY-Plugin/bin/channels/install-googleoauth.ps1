# Native Google OAuth (ADC) installer channel module dot-sourced by install-enterprise-windows.ps1.

function Test-ChannelParameters {
    if (($TokenSessionMinutes -gt 60) -or ($RefreshIntervalMinutes -gt 45)) {
        throw "Invalid refresh/session timing for GoogleOAuth: standard Google OAuth access tokens are capped at 60 minutes (max -TokenSessionMinutes 60, max -RefreshIntervalMinutes 45)."
    }
    return "%LOCALAPPDATA%\Nandi\cache\access_token"
}

function Install-ChannelCredentialArtifacts {
    # Native Google OAuth uses each user's standard gcloud ADC file
    # (%APPDATA%\gcloud\application_default_credentials.json); no machine-wide
    # STS template or Entra WAM helper is needed.
}

function Register-ChannelScheduledTask {
    $SyncScript = Join-Path $DestPlugin "bin\sync-user-nandi.ps1"
    $SilentLauncher = Join-Path $DestPlugin "bin\run_sync_silent.pyw"
    $VenvPythonW = Join-Path $VenvDir "Scripts\pythonw.exe"
    $PsArgs = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$SyncScript`" -AuthMode GoogleOAuth"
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
