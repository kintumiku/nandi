"""Structured, redacted authentication diagnostics shared across Nandi token refresh and client."""

from __future__ import annotations

import json
import os
import re
import time
from typing import Any, Dict, Optional

ERROR_FILE_NAME = "last_auth_error.json"
ERROR_MAX_AGE_SECONDS = 7200
_MAX_DETAIL_CHARS = 200

_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_GCP_TOKEN_RE = re.compile(r"ya29\.[A-Za-z0-9._-]{10,}")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")
_SECRET_KV_RE = re.compile(r"(?i)\b(client_secret|refresh_token|id_token|access_token)\s*[=:]\s*[^\s,}\"']+")

_ERROR_RULES = (
    (
        "NO_WAM_ACCOUNT",
        ("NO_WAM_ACCOUNT", "no cached entra wam account"),
        "No cached Microsoft Entra WAM account found for this Windows user.",
        "Run C:\\ProgramData\\Nandi\\bin\\get-entra-token.cmd --interactive-signin once in PowerShell, or sign into Windows with your Entra account.",
    ),
    (
        "ENTRA_INVALID_TENANT",
        ("unable to get authority configuration", "aadsts90002", "tenant not found"),
        "Microsoft Entra tenant ID could not be resolved (authority configuration failed).",
        "Verify -EntraTenantId is your valid Entra Tenant GUID/domain and allow outbound HTTPS to login.microsoftonline.com.",
    ),
    (
        "MSAL_MISSING",
        ("MSAL_MISSING", "msal[broker]", "no module named 'msal'"),
        "Python package msal[broker] is missing from Nandi's .venv.",
        "Rebuild the offline bundle with build-offline-bundle.ps1 and redeploy via Intune/SCCM.",
    ),
    (
        "IDP_TOKEN_EXPIRED",
        ("IDP_TOKEN_EXPIRED", "token is expired", "expires within 60 seconds", "token_expired", "expired jwt"),
        "The corporate OIDC ID token has expired.",
        "Refresh the token or switch from static -IdpTokenFile to Windows WAM (-EntraTenantId / -EntraClientId).",
    ),
    (
        "IDP_TOKEN_MISSING",
        ("IDP_TOKEN_MISSING", "no oidc id token source configured", "filenotfounderror", "no such file or directory"),
        "Configured IdP OIDC token file or credential source was not found.",
        "Verify -EntraTenantId/-EntraClientId or -IdpTokenFile configuration and check Nandi-User-WIF-Sync in Task Scheduler.",
    ),
    (
        "STS_PROGRAMMATIC_SIGNIN_DISABLED",
        ("programmatic", "disable_programmatic_signin"),
        "Programmatic sign-in is disabled on the Google Cloud Workforce Identity Pool.",
        "Admin must run: gcloud iam workforce-pools update <POOL_ID> --location=global --no-disable-programmatic-signin.",
    ),
    (
        "STS_SAML_PROVIDER_NOT_OIDC",
        ("invalid subject_token_type", "token-type:saml2"),
        "Configured Workforce Pool provider is SAML 2.0, which does not accept OIDC id_tokens from Windows WAM.",
        "Create an OIDC provider (recommended: dedicated Workforce Pool) and pass it via -NandiWifProvider while keeping -WifProvider on your SAML provider.",
    ),
    (
        "STS_AUDIENCE_MISMATCH",
        ("invalid_target", "wrong_audience", "invalid_client", "audience", "invalid_grant"),
        "Google STS rejected the Entra OIDC token (client ID / audience mismatch or invalid grant).",
        "Verify the Entra App Client ID matches the Workforce Pool OIDC provider --client-id and issuer URI.",
    ),
    (
        "TLS_CERT_ERROR",
        ("sslcertverificationerror", "certificate_verify_failed", "ssl:", "unable to get local issuer certificate"),
        "TLS certificate verification failed (corporate Root CA not trusted).",
        "Verify C:\\ProgramData\\Nandi\\certs\\combined-ca-bundle.pem and REQUESTS_CA_BUNDLE / SSL_CERT_FILE.",
    ),
    (
        "NETWORK_TIMEOUT",
        ("timed out", "timeout", "connectionerror", "nameresolutionerror", "failed to establish a new connection"),
        "Network timeout or connection failure reaching Microsoft Entra ID or Google STS.",
        "Allow outbound HTTPS (TCP 443) to login.microsoftonline.com and sts.googleapis.com.",
    ),
    (
        "EXECUTABLE_NOT_ALLOWED",
        ("google_external_account_allow_executables", "allow_executables"),
        "Google Auth external-account executable execution is not enabled.",
        "Ensure machine environment variable GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES=1 is set.",
    ),
)


def redact_sensitive_text(text: str) -> str:
    """Strips JWTs, OAuth tokens, and secrets from an error string and caps length."""
    cleaned = " ".join(str(text or "").split())
    cleaned = _JWT_RE.sub("[REDACTED_JWT]", cleaned)
    cleaned = _GCP_TOKEN_RE.sub("[REDACTED_TOKEN]", cleaned)
    cleaned = _BEARER_RE.sub("Bearer [REDACTED]", cleaned)
    cleaned = _SECRET_KV_RE.sub(r"\1=[REDACTED]", cleaned)
    if len(cleaned) > _MAX_DETAIL_CHARS:
        return cleaned[: _MAX_DETAIL_CHARS - 3].rstrip() + "..."
    return cleaned


def classify_auth_exception(raw_message: str) -> Dict[str, str]:
    """Maps a raw refresh exception string to a canonical redacted diagnostic dict."""
    raw_str = str(raw_message or "")
    lowered = raw_str.lower()
    for code, needles, summary, action in _ERROR_RULES:
        for needle in needles:
            if needle.lower() in lowered:
                return {"code": code, "summary": summary, "action": action}
    redacted = redact_sensitive_text(raw_str) or "Background token refresh failed."
    return {
        "code": "AUTH_REFRESH_FAILED",
        "summary": redacted,
        "action": "Check Task Scheduler 'Nandi-User-WIF-Sync' (or 'Nandi-Machine-MTLS-Refresh') and network connectivity.",
    }


def error_file_for_token(token_file_path: str) -> str:
    """Returns the last_auth_error.json path co-located with token_file_path."""
    parent_dir = os.path.dirname(os.path.abspath(token_file_path))
    return os.path.join(parent_dir, ERROR_FILE_NAME)


def write_auth_error(
    token_file_path: str,
    raw_message: str,
    source: str = "refresh_adc_token",
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Atomically writes a redacted diagnostic JSON file beside token_file_path."""
    info = classify_auth_exception(raw_message)
    payload: Dict[str, Any] = {
        "code": info["code"],
        "summary": info["summary"],
        "action": info["action"],
        "source": source,
        "timestamp": int(time.time() if now is None else now),
    }
    err_path = error_file_for_token(token_file_path)
    parent_dir = os.path.dirname(err_path)
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
    tmp_path = f"{err_path}.tmp.{os.getpid()}"
    try:
        with open(tmp_path, "w", encoding="utf-8") as err_fh:
            json.dump(payload, err_fh)
        os.replace(tmp_path, err_path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
    return payload


def clear_auth_error(token_file_path: str) -> None:
    """Deletes last_auth_error.json beside token_file_path after a successful refresh."""
    err_path = error_file_for_token(token_file_path)
    try:
        os.remove(err_path)
    except OSError:
        pass


def read_auth_error(
    token_file_path: str,
    max_age_seconds: int = ERROR_MAX_AGE_SECONDS,
    now: Optional[float] = None,
) -> Optional[Dict[str, Any]]:
    """Reads last_auth_error.json beside token_file_path if present and valid."""
    err_path = error_file_for_token(token_file_path)
    try:
        with open(err_path, "r", encoding="utf-8") as err_fh:
            data = json.load(err_fh)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not data.get("code"):
        return None
    current_time = time.time() if now is None else now
    ts = data.get("timestamp")
    stale = False
    if isinstance(ts, (int, float)) and (current_time - float(ts)) > max_age_seconds:
        stale = True
    return {
        "code": str(data["code"]),
        "summary": redact_sensitive_text(str(data.get("summary", ""))),
        "action": redact_sensitive_text(str(data.get("action", ""))),
        "stale": stale,
    }


def format_auth_error_message(err: Dict[str, Any]) -> str:
    """Formats a concise user/admin-facing fail-closed error message."""
    code = err.get("code", "AUTH_REFRESH_FAILED")
    summary = err.get("summary", "Unable to obtain GCP OAuth2 access token.")
    action = err.get("action", "")
    if err.get("stale"):
        return (
            f"Authentication failed ({code}, stale >2h): {summary} "
            f"Verify scheduled refresh task is running. Action: {action}"
        ).strip()
    if action:
        return f"Authentication failed ({code}): {summary} Action: {action}"
    return f"Authentication failed ({code}): {summary}"
