#!/usr/bin/env python3
"""ACL-locked helper CLI for background ADC token refresh and certifi lookup."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
import contextlib
import functools
import os
import subprocess
import sys
from typing import Any

_PLUGIN_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _PLUGIN_ROOT not in sys.path:
    sys.path.insert(0, _PLUGIN_ROOT)

from src.model_armor.auth_diagnostics import clear_auth_error, write_auth_error

try:
    import certifi
except ImportError:
    certifi = None  # type: ignore[assignment]

try:
    from google import auth as google_auth
    from google.auth.transport import requests as google_auth_requests
except ImportError:
    google_auth = None  # type: ignore[assignment]
    google_auth_requests = None  # type: ignore[assignment]

DEFAULT_REFRESH_TIMEOUT_SECONDS = 35.0
_CREATE_NO_WINDOW = 0x08000000


def _ensure_windows_ca_bundle_env() -> None:
    """Sets REQUESTS_CA_BUNDLE/SSL_CERT_FILE to Nandi's ProgramData CA bundle if unset on Windows."""
    if os.name != "nt":
        return
    if os.environ.get("REQUESTS_CA_BUNDLE", "").strip() or os.environ.get("SSL_CERT_FILE", "").strip():
        return
    program_data = os.environ.get("ProgramData", r"C:\ProgramData").strip() or r"C:\ProgramData"
    default_bundle = os.path.join(program_data, "Nandi", "certs", "combined-ca-bundle.pem")
    if os.path.isfile(default_bundle):
        os.environ.setdefault("REQUESTS_CA_BUNDLE", default_bundle)
        os.environ.setdefault("SSL_CERT_FILE", default_bundle)


@contextlib.contextmanager
def _windows_silent_popen() -> Iterator[None]:
    """Ensures google-auth pluggable executable calls never flash a console on Windows."""
    if os.name != "nt":
        yield
        return

    orig_init = subprocess.Popen.__init__
    create_no_window = getattr(subprocess, "CREATE_NO_WINDOW", _CREATE_NO_WINDOW)
    startupinfo_cls = getattr(subprocess, "STARTUPINFO", None)
    startf_use = getattr(subprocess, "STARTF_USESHOWWINDOW", 0)
    sw_hide = getattr(subprocess, "SW_HIDE", 0)

    def _silent_init(self: Any, *args: Any, **kwargs: Any) -> Any:
        kwargs["creationflags"] = kwargs.get("creationflags", 0) | create_no_window
        if startupinfo_cls is not None:
            startupinfo = kwargs.get("startupinfo") or startupinfo_cls()
            startupinfo.dwFlags |= startf_use
            startupinfo.wShowWindow = sw_hide
            kwargs["startupinfo"] = startupinfo
        return orig_init(self, *args, **kwargs)

    subprocess.Popen.__init__ = _silent_init  # type: ignore[method-assign]
    try:
        yield
    finally:
        subprocess.Popen.__init__ = orig_init  # type: ignore[method-assign]


def print_certifi_path() -> int:
    """Prints certifi.where() to stdout and returns 0."""
    if certifi is None:
        raise RuntimeError("certifi is not installed in this Python environment")
    sys.stdout.write(certifi.where() + "\n")
    sys.stdout.flush()
    return 0


def refresh_token_to_file(
    cred_config_path: str,
    target_token_path: str,
    timeout_seconds: float = DEFAULT_REFRESH_TIMEOUT_SECONDS,
) -> int:
    """Exchanges external_account or ADC credentials and atomically writes the bearer token."""
    try:
        if google_auth is None or google_auth_requests is None:
            raise RuntimeError("google-auth and requests are required to refresh ADC credentials")

        _ensure_windows_ca_bundle_env()
        os.environ["GOOGLE_APPLICATION_CREDENTIALS"] = cred_config_path
        with _windows_silent_popen():
            creds, _ = google_auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
            bounded_request = functools.partial(google_auth_requests.Request(), timeout=timeout_seconds)
            creds.refresh(bounded_request)
        token_val = (creds.token or "").strip()
        if not token_val:
            raise RuntimeError("google-auth returned an empty access token")

        parent_dir = os.path.dirname(os.path.abspath(target_token_path))
        if parent_dir:
            os.makedirs(parent_dir, exist_ok=True)
        tmp_path = f"{target_token_path}.tmp.{os.getpid()}"
        try:
            with open(tmp_path, "w", encoding="utf-8") as token_fh:
                token_fh.write(token_val)
            os.replace(tmp_path, target_token_path)
        finally:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
        clear_auth_error(target_token_path)
        return 0
    except Exception as exc:
        try:
            write_auth_error(target_token_path, str(exc), source="refresh_adc_token")
        except OSError:
            pass
        raise


def main(argv: Sequence[str]) -> int:
    """Parses CLI arguments and runs certifi lookup or atomic ADC token refresh."""
    if len(argv) == 2 and argv[1] == "--print-certifi":
        return print_certifi_path()
    if len(argv) not in (3, 4):
        sys.stderr.write(
            "Usage: refresh_adc_token.py (--print-certifi | "
            "<cred_config_path> <target_token_path> [timeout_seconds])\n"
        )
        return 2
    timeout_sec = float(argv[3]) if len(argv) == 4 else DEFAULT_REFRESH_TIMEOUT_SECONDS
    return refresh_token_to_file(argv[1], argv[2], timeout_seconds=timeout_sec)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
