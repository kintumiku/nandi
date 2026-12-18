# Native Google OAuth (ADC) user-session sync module dot-sourced by sync-user-nandi.ps1.

$AdcPath = if (-not [string]::IsNullOrWhiteSpace($env:CLOUDSDK_CONFIG)) {
    Join-Path $env:CLOUDSDK_CONFIG "application_default_credentials.json"
} else {
    Join-Path $env:APPDATA "gcloud\application_default_credentials.json"
}

Set-UserEnvSafe -Name "GCP_ACCESS_TOKEN_FILE" -Value $TokenFile
Publish-EnvironmentChangeSafe

if (-not (Test-Path -LiteralPath $AdcPath -PathType Leaf)) {
    Write-SyncAuthErrorAtomic -TargetTokenPath $TokenFile -Code "ADC_LOGIN_REQUIRED" `
        -Summary "Google OAuth ADC credentials not found at $AdcPath." `
        -Action "Run 'gcloud auth application-default login' in a terminal to sign in with your corporate Google account."
    return
}

Invoke-PythonTokenRefresh -PythonExe $VenvPython -CredConfigPath $AdcPath -TargetTokenPath $TokenFile
