#!/usr/bin/env python3
"""Silent Microsoft Entra ID OIDC token helper using Windows WAM (AIP-4117).

Invoked by Google Auth's external_account executable flow via
Nandi-User-WIF-Sync -> sync-user-nandi.ps1 -> refresh_adc_token.py.

By default this script is strictly silent and fails closed (never shows a UI
prompt inside the hidden background scheduled task). Pass --interactive-signin
once from a visible user PowerShell window if a laptop's WAM account cache
needs initial seeding.
"""

import argparse
import json
import os
import sys
import time
from typing import Any, Dict, Optional

try:
    import msal
except ImportError:  # pragma: no cover - handled cleanly at runtime
    msal = None  # type: ignore[assignment]

SCOPES = ["User.Read"]


def _emit_failure(message: str) -> int:
    """Print Google AIP-4117 error JSON to stdout and return non-zero."""
    payload = json.dumps({
        "version": 1,
        "success": False,
        "code": "IDP_TOKEN_ACQUISITION_FAILED",
        "message": message,
    })
    sys.stdout.write(payload + "\n")
    sys.stdout.flush()
    return 1


def _write_cache_atomic(target_path: str, content: str) -> None:
    """Atomically write the AIP-4117 JSON cache file."""
    parent = os.path.dirname(target_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp_path = f"{target_path}.tmp.{os.getpid()}"
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            f.write(content)
        os.replace(tmp_path, target_path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def acquire_entra_id_token(
    tenant_id: str,
    client_id: str,
    interactive: bool = False,
    msal_module: Any = None,
) -> Dict[str, Any]:
    """Acquire an Entra OIDC id_token via MSAL + Windows WAM broker."""
    mod = msal_module if msal_module is not None else msal
    if mod is None:
        raise RuntimeError(
            "Python package 'msal[broker]' is not installed in Nandi's .venv. "
            "Rebuild the bundle with 'build-offline-bundle.ps1 -IncludeEntraWam'."
        )

    # Connect MSAL to Windows Web Account Manager (WAM) to reuse the
    # logged-in user's TPM-bound Entra Primary Refresh Token (PRT).
    app = mod.PublicClientApplication(
        client_id=client_id,
        authority=f"https://login.microsoftonline.com/{tenant_id}",
        enable_broker_on_windows=True,
    )

    if interactive:
        result = app.acquire_token_interactive(
            scopes=SCOPES,
            parent_window_handle=app.CONSOLE_WINDOW_HANDLE,
        )
    else:
        accounts = app.get_accounts()
        if not accounts:
            raise RuntimeError(
                "No cached Entra WAM account found for this Windows user. "
                "Run get_entra_token.py --interactive-signin once in a visible PowerShell window."
            )
        # Silent background refresh every 25 minutes: WAM exchanges the PRT
        # with Entra ID for a fresh ~60-minute RS256 OIDC id_token.
        result = app.acquire_token_silent(scopes=SCOPES, account=accounts[0])

    if not isinstance(result, dict) or not result.get("id_token"):
        err = (result or {}).get("error_description") if isinstance(result, dict) else None
        raise RuntimeError(err or "Entra WAM token acquisition returned no id_token.")
    return result


def build_aip4117_payload(result: Dict[str, Any], now_epoch: Optional[int] = None) -> str:
    """Wrap an MSAL token result into Google Auth AIP-4117 JSON."""
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    claims = result.get("id_token_claims") or {}
    raw_exp = claims.get("exp")
    if raw_exp is not None:
        exp_val = int(raw_exp)
        if exp_val <= now + 60:
            raise RuntimeError("Acquired Entra OIDC id_token is expired or expires within 60 seconds.")
        expiration_time = min(exp_val - 60, now + 2700)
    else:
        expiration_time = now + 2700

    return json.dumps({
        "version": 1,
        "success": True,
        "token_type": "urn:ietf:params:oauth:token-type:id_token",
        "id_token": str(result["id_token"]).strip(),
        "expiration_time": int(expiration_time),
    })


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(description="Nandi Entra ID WAM OIDC token helper (AIP-4117).")
    parser.add_argument("--tenant-id", default=os.environ.get("NANDI_ENTRA_TENANT_ID", ""))
    parser.add_argument("--client-id", default=os.environ.get("NANDI_ENTRA_CLIENT_ID", ""))
    parser.add_argument(
        "--interactive-signin",
        action="store_true",
        help="Run a one-time visible WAM sign-in to seed the user's account cache.",
    )
    args = parser.parse_args(argv)

    tenant_id = args.tenant_id.strip()
    client_id = args.client_id.strip()
    if not tenant_id or not client_id:
        return _emit_failure("Both --tenant-id and --client-id are required.")

    try:
        result = acquire_entra_id_token(
            tenant_id=tenant_id,
            client_id=client_id,
            interactive=args.interactive_signin,
        )
        payload = build_aip4117_payload(result)
        output_file = os.environ.get("GOOGLE_EXTERNAL_ACCOUNT_OUTPUT_FILE", "").strip()
        if output_file:
            _write_cache_atomic(output_file, payload)
        sys.stdout.write(payload + "\n")
        sys.stdout.flush()
        return 0
    except Exception as exc:  # pylint: disable=broad-except
        return _emit_failure(str(exc))


if __name__ == "__main__":
    sys.exit(main())
