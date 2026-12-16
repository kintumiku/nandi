# Copyright 2026 Google LLC
# SPDX-License-Identifier: Apache-2.0
# Intune Remediation Script: upgrades existing Nandi user-session Scheduled Tasks
# in-place to launch via .venv\Scripts\pythonw.exe + ACL-locked run_sync_silent.pyw.
# Deploy as SYSTEM (64-bit PowerShell). Preserves S-1-5-4 (INTERACTIVE) and -RunLevel Limited.

$ErrorActionPreference = "Stop"

$NandiPluginRoot = "C:\Program Files\Nandi\AGY-Plugin"
$PythonW = Join-Path $NandiPluginRoot ".venv\Scripts\pythonw.exe"
$LauncherPath = Join-Path $NandiPluginRoot "bin\run_sync_silent.pyw"

if (-not (Test-Path -LiteralPath $PythonW -PathType Leaf)) {
    throw "Nandi pythonw.exe not found at $PythonW"
}

if (-not (Test-Path -LiteralPath $LauncherPath -PathType Leaf)) {
    $LauncherDir = Split-Path -Path $LauncherPath -Parent
    if (-not (Test-Path -LiteralPath $LauncherDir -PathType Container)) {
        New-Item -ItemType Directory -Path $LauncherDir -Force | Out-Null
    }
    $LauncherSource = @'
"""Windowless launcher for Nandi Windows Scheduled Tasks."""
from __future__ import annotations
from collections.abc import Sequence
import os
import subprocess
import sys
from typing import Any

_CREATE_NO_WINDOW = 0x08000000

def run_silent(argv: Sequence[str]) -> int:
    if not argv:
        return 2
    base_dir = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    log_path = os.path.join(base_dir, "Nandi", "logs", "sync-last.log")
    kwargs: dict[str, Any] = {}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", _CREATE_NO_WINDOW)
        si_cls = getattr(subprocess, "STARTUPINFO", None)
        if si_cls is not None:
            si = si_cls()
            si.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", 0)
            si.wShowWindow = getattr(subprocess, "SW_HIDE", 0)
            kwargs["startupinfo"] = si
    log_fh = None
    try:
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        log_fh = open(log_path, "wb")
    except OSError:
        log_fh = None
    try:
        proc = subprocess.run(
            list(argv),
            stdin=subprocess.DEVNULL,
            stdout=log_fh if log_fh is not None else subprocess.DEVNULL,
            stderr=subprocess.STDOUT if log_fh is not None else subprocess.DEVNULL,
            check=False,
            **kwargs,
        )
        return int(proc.returncode)
    finally:
        if log_fh is not None:
            try:
                log_fh.close()
            except OSError:
                pass

if __name__ == "__main__":
    sys.exit(run_silent(sys.argv[1:]))
'@
    [System.IO.File]::WriteAllText($LauncherPath, $LauncherSource, (New-Object System.Text.UTF8Encoding($false)))
    icacls $LauncherPath /grant "*S-1-5-32-545:RX" | Out-Null
}

foreach ($TaskName in @("Nandi-User-WIF-Sync", "Nandi-User-mTLS-Sync")) {
    $Task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if (-not $Task) { continue }

    $Orig = $Task.Actions[0]
    $OrigExec = [string]$Orig.Execute
    $OrigArgs = [string]$Orig.Arguments
    if (($OrigExec -like "*pythonw.exe") -and ($OrigArgs -like "*run_sync_silent.pyw*")) {
        Write-Output "$TaskName is already compliant."
        continue
    }

    $Exec = if ($OrigExec -match '\s' -and -not $OrigExec.StartsWith('"')) {
        "`"$OrigExec`""
    } else {
        $OrigExec
    }
    $NewArgs = "-E `"$LauncherPath`" $Exec $OrigArgs"
    $Task.Actions = @(New-ScheduledTaskAction -Execute $PythonW -Argument $NewArgs)
    $Task | Set-ScheduledTask | Out-Null
    Write-Output "Remediated $TaskName (silent pythonw.exe + run_sync_silent.pyw; non-admin preserved)."
}
