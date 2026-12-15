# Copyright 2026 Google LLC
# SPDX-License-Identifier: Apache-2.0
# Intune Detection Script: verifies Nandi user-session Scheduled Tasks launch
# via windowless pythonw.exe + run_sync_silent.pyw (no blank PowerShell flash).
# Deploy as SYSTEM (64-bit PowerShell). Exits 1 if remediation is needed, 0 if compliant.

$ErrorActionPreference = "Stop"

$NeedsFix = $false
foreach ($TaskName in @("Nandi-User-WIF-Sync", "Nandi-User-mTLS-Sync")) {
    $Task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if (-not $Task) { continue }
    $Exec = [string]$Task.Actions[0].Execute
    $Args = [string]$Task.Actions[0].Arguments
    if (($Exec -notlike "*pythonw.exe") -or ($Args -notlike "*run_sync_silent.pyw*")) {
        $NeedsFix = $true
    }
}

if ($NeedsFix) {
    Write-Output "Remediation required: Nandi user task invokes console host directly or lacks run_sync_silent.pyw."
    exit 1
}

Write-Output "Compliant: Nandi user tasks launch silently via pythonw.exe + run_sync_silent.pyw."
exit 0
