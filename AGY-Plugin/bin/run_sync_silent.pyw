#!/usr/bin/env python3
"""Windowless launcher for Nandi Windows Scheduled Tasks.

Invoked via ``.venv\\Scripts\\pythonw.exe`` so Windows Task Scheduler starts a
GUI-subsystem process (zero console allocation), spawns the target command with
``CREATE_NO_WINDOW`` + ``SW_HIDE``, captures stdout/stderr to a single
overwritten per-user diagnostic log (``%LOCALAPPDATA%\\Nandi\\logs\\sync-last.log``),
and preserves the child exit code for Task Scheduler monitoring.
"""

from __future__ import annotations

from collections.abc import Sequence
import os
import subprocess
import sys
from typing import Any

_CREATE_NO_WINDOW = 0x08000000


def _windows_silent_kwargs() -> dict[str, Any]:
    """Builds Windows subprocess flags that suppress all console windows."""
    if os.name != "nt":
        return {}
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", _CREATE_NO_WINDOW)
    kwargs: dict[str, Any] = {"creationflags": creationflags}
    startupinfo_cls = getattr(subprocess, "STARTUPINFO", None)
    startf_use = getattr(subprocess, "STARTF_USESHOWWINDOW", 0)
    sw_hide = getattr(subprocess, "SW_HIDE", 0)
    if startupinfo_cls is not None:
        startupinfo = startupinfo_cls()
        startupinfo.dwFlags |= startf_use
        startupinfo.wShowWindow = sw_hide
        kwargs["startupinfo"] = startupinfo
    return kwargs


def _default_sync_log_path() -> str:
    """Returns the per-user overwritten log path for the latest sync run."""
    base_dir = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(base_dir, "Nandi", "logs", "sync-last.log")


def run_silent(argv: Sequence[str], log_path: str | None = None) -> int:
    """Executes ``argv`` without a console window and returns its exit code."""
    if not argv:
        return 2
    target_log = log_path or _default_sync_log_path()
    silent_kwargs = _windows_silent_kwargs()

    log_fh = None
    try:
        parent = os.path.dirname(os.path.abspath(target_log))
        if parent:
            os.makedirs(parent, exist_ok=True)
        log_fh = open(target_log, "wb")
    except OSError:
        log_fh = None

    try:
        stdout_target = log_fh if log_fh is not None else subprocess.DEVNULL
        stderr_target = subprocess.STDOUT if log_fh is not None else subprocess.DEVNULL
        proc = subprocess.run(
            list(argv),
            stdin=subprocess.DEVNULL,
            stdout=stdout_target,
            stderr=stderr_target,
            check=False,
            **silent_kwargs,
        )
        return int(proc.returncode)
    finally:
        if log_fh is not None:
            try:
                log_fh.close()
            except OSError:
                pass


def main(argv: Sequence[str]) -> int:
    """CLI entry point: ``pythonw.exe run_sync_silent.pyw <cmd> [args...]``."""
    return run_silent(argv[1:])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
