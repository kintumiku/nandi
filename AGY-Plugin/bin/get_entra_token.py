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
import ctypes
import json
import os
import sys
import time
from typing import Any, Callable, Dict, Optional

try:
    import msal
except ImportError:  # pragma: no cover - handled cleanly at runtime
    msal = None  # type: ignore[assignment]

DEFAULT_SCOPES = ["User.Read"]
_CRYPTPROTECT_UI_FORBIDDEN = 0x1


class _DataBlob(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.c_uint32),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def _default_msal_cache_path() -> str:
    """Returns the per-user DPAPI-encrypted MSAL broker cache file path."""
    override = os.environ.get("NANDI_MSAL_CACHE_PATH", "").strip()
    if override:
        return override
    local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app_data:
        return os.path.join(local_app_data, "Nandi", "cache", "msal_wam_cache.bin")
    return ""


def _dpapi_protect(plaintext: bytes) -> bytes:
    """Encrypts bytes for the current Windows user via CryptProtectData."""
    if os.name != "nt":
        raise OSError("Windows DPAPI is only available on Windows")
    crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        ctypes.c_wchar_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(_DataBlob),
    ]
    crypt32.CryptProtectData.restype = ctypes.c_int
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    buf = ctypes.create_string_buffer(plaintext, len(plaintext))
    in_blob = _DataBlob(len(plaintext), buf)
    out_blob = _DataBlob()
    if not crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "NandiEntraWamCache",
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    ):
        raise OSError("Windows DPAPI CryptProtectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(ciphertext: bytes) -> bytes:
    """Decrypts bytes for the current Windows user via CryptUnprotectData."""
    if os.name != "nt":
        raise OSError("Windows DPAPI is only available on Windows")
    crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(_DataBlob),
    ]
    crypt32.CryptUnprotectData.restype = ctypes.c_int
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
    in_blob = _DataBlob(len(ciphertext), buf)
    out_blob = _DataBlob()
    if not crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    ):
        raise OSError("Windows DPAPI CryptUnprotectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _write_bytes_atomic(target_path: str, data: bytes) -> None:
    """Atomically writes binary data to target_path."""
    parent = os.path.dirname(target_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp_path = f"{target_path}.tmp.{os.getpid()}"
    try:
        with open(tmp_path, "wb") as f:
            f.write(data)
        os.replace(tmp_path, target_path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def _load_persisted_cache(
    mod: Any,
    cache_path: str,
    unprotect_fn: Callable[[bytes], bytes] = _dpapi_unprotect,
) -> Any:
    """Loads a DPAPI-encrypted MSAL SerializableTokenCache if available."""
    cache_cls = getattr(mod, "SerializableTokenCache", None)
    if cache_cls is None:
        return None
    cache = cache_cls()
    if cache_path and os.path.isfile(cache_path):
        try:
            with open(cache_path, "rb") as f:
                raw = f.read()
            if raw:
                decrypted = unprotect_fn(raw).decode("utf-8")
                cache.deserialize(decrypted)
        except Exception:  # pylint: disable=broad-except
            # Corrupt or unreadable cache falls back cleanly to an empty cache.
            pass
    return cache


def _save_persisted_cache(
    cache: Any,
    cache_path: str,
    protect_fn: Callable[[bytes], bytes] = _dpapi_protect,
) -> None:
    """Persists a modified MSAL SerializableTokenCache encrypted with Windows DPAPI."""
    if cache is None or not cache_path or not getattr(cache, "has_state_changed", False):
        return
    serialized = cache.serialize().encode("utf-8")
    encrypted = protect_fn(serialized)
    _write_bytes_atomic(cache_path, encrypted)


def _select_account_for_tenant(accounts: list, tenant_id: str) -> Dict[str, Any]:
    """Selects the WAM account matching tenant_id when multiple accounts exist."""
    tid_lower = tenant_id.strip().lower()
    for acct in accounts:
        if not isinstance(acct, dict):
            continue
        realm = str(acct.get("realm") or "").strip().lower()
        home_id = str(acct.get("home_account_id") or "").strip().lower()
        username = str(acct.get("username") or "").strip().lower()
        if realm == tid_lower or home_id.endswith(f".{tid_lower}") or username.endswith(f"@{tid_lower}"):
            return acct
    return accounts[0]


def _emit_failure(message: str, code: str = "IDP_TOKEN_ACQUISITION_FAILED") -> int:
    """Print Google AIP-4117 error JSON to stdout and return non-zero."""
    payload = json.dumps({
        "version": 1,
        "success": False,
        "code": code,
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


_WAM_CACHE_BYPASS_CLAIMS = '{"access_token":{}}'
_ID_TOKEN_REFRESH_MARGIN_SECONDS = 300


def _is_id_token_stale_or_missing(
    result: Any,
    min_remaining_seconds: int = _ID_TOKEN_REFRESH_MARGIN_SECONDS,
    now_epoch: Optional[int] = None,
) -> bool:
    """Returns True if an MSAL result lacks an id_token or its exp is near/past expiry."""
    if not isinstance(result, dict) or not result.get("id_token"):
        return True
    claims = result.get("id_token_claims") or {}
    raw_exp = claims.get("exp")
    if raw_exp is None:
        return False
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    try:
        return int(raw_exp) <= now + min_remaining_seconds
    except (TypeError, ValueError):
        return False


def acquire_entra_id_token(
    tenant_id: str,
    client_id: str,
    interactive: bool = False,
    scopes: Optional[list] = None,
    msal_module: Any = None,
    cache_path: Optional[str] = None,
    protect_fn: Callable[[bytes], bytes] = _dpapi_protect,
    unprotect_fn: Callable[[bytes], bytes] = _dpapi_unprotect,
) -> Dict[str, Any]:
    """Acquire an Entra OIDC id_token via MSAL + Windows WAM broker."""
    mod = msal_module if msal_module is not None else msal
    if mod is None:
        raise RuntimeError(
            "[MSAL_MISSING] Python package 'msal[broker]' is not installed in Nandi's .venv. "
            "Rebuild the bundle with 'build-offline-bundle.ps1'."
        )

    effective_scopes = list(scopes) if scopes else list(DEFAULT_SCOPES)
    effective_cache_path = _default_msal_cache_path() if cache_path is None else cache_path
    token_cache = _load_persisted_cache(mod, effective_cache_path, unprotect_fn=unprotect_fn)

    # Connect MSAL to Windows Web Account Manager (WAM) to reuse the
    # logged-in user's TPM-bound Entra Primary Refresh Token (PRT).
    pca_kwargs: Dict[str, Any] = {
        "client_id": client_id,
        "authority": f"https://login.microsoftonline.com/{tenant_id}",
        "enable_broker_on_windows": True,
    }
    if token_cache is not None:
        pca_kwargs["token_cache"] = token_cache
    app = mod.PublicClientApplication(**pca_kwargs)

    if interactive:
        result = app.acquire_token_interactive(
            scopes=effective_scopes,
            parent_window_handle=app.CONSOLE_WINDOW_HANDLE,
        )
    else:
        accounts = app.get_accounts()
        if accounts:
            chosen_account = _select_account_for_tenant(accounts, tenant_id)
            # Pass force_refresh=True so MSAL skips its access_token-only cache hit
            # (which omits id_token) and invokes Windows WAM broker._acquire_token_silently().
            debug_enabled = os.environ.get("NANDI_AUTH_DEBUG") == "1"
            result = app.acquire_token_silent(
                scopes=effective_scopes,
                account=chosen_account,
                force_refresh=True,
            )
            acquire_path = "initial"
            if _is_id_token_stale_or_missing(result):
                # Microsoft Graph access_tokens (75-90m) outlive Entra OIDC id_tokens (60m),
                # so Windows WAM can return a cached Graph access_token with an expired id_token
                # even when force_refresh=True. Passing claims_challenge forces WAM to bypass
                # its broker cache and mint a fresh id_token silently from Entra ID.
                if debug_enabled:
                    stale_exp = (result.get("id_token_claims") or {}).get("exp") if isinstance(result, dict) else None
                    sys.stderr.write(
                        f"[get_entra_token] initial silent id_token stale/missing (exp={stale_exp}); "
                        "retrying with claims_challenge\n"
                    )
                result = app.acquire_token_silent(
                    scopes=effective_scopes,
                    account=chosen_account,
                    force_refresh=True,
                    claims_challenge=_WAM_CACHE_BYPASS_CLAIMS,
                )
                acquire_path = "claims_challenge_retry"
            if debug_enabled:
                final_exp = (result.get("id_token_claims") or {}).get("exp") if isinstance(result, dict) else None
                sys.stderr.write(f"[get_entra_token] silent id_token acquired via={acquire_path} exp={final_exp}\n")
        else:
            # Zero-touch Entra-joined path: prompt="none" calls broker._signin_silently()
            # against the logged-in user's TPM-bound OS PRT and NEVER launches any UI.
            result = app.acquire_token_interactive(
                scopes=effective_scopes,
                prompt="none",
                parent_window_handle=app.CONSOLE_WINDOW_HANDLE,
            )
            if not isinstance(result, dict) or not result.get("id_token"):
                raise RuntimeError(
                    "[NO_WAM_ACCOUNT] No cached Entra WAM account found for this Windows user. "
                    "Run C:\\ProgramData\\Nandi\\bin\\get-entra-token.cmd --interactive-signin once in PowerShell."
                )

    _save_persisted_cache(token_cache, effective_cache_path, protect_fn=protect_fn)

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
            raise RuntimeError("[IDP_TOKEN_EXPIRED] Acquired Entra OIDC id_token is expired or expires within 60 seconds.")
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
        "--scope",
        default=os.environ.get("NANDI_ENTRA_SCOPE", ""),
        help="Optional delegated scope (default: User.Read; e.g. api://<CLIENT_ID>/nandi for zero-Graph).",
    )
    parser.add_argument(
        "--interactive-signin",
        action="store_true",
        help="Run a one-time visible WAM sign-in to seed the user's account cache.",
    )
    args = parser.parse_args(argv)

    tenant_id = args.tenant_id.strip()
    client_id = args.client_id.strip()
    custom_scope = args.scope.strip()
    effective_scopes = [custom_scope] if custom_scope else None
    if not tenant_id or not client_id:
        return _emit_failure("Both --tenant-id and --client-id are required.")

    try:
        result = acquire_entra_id_token(
            tenant_id=tenant_id,
            client_id=client_id,
            interactive=args.interactive_signin,
            scopes=effective_scopes,
        )
        payload = build_aip4117_payload(result)
        output_file = os.environ.get("GOOGLE_EXTERNAL_ACCOUNT_OUTPUT_FILE", "").strip()
        if output_file:
            _write_cache_atomic(output_file, payload)
        sys.stdout.write(payload + "\n")
        sys.stdout.flush()
        return 0
    except Exception as exc:  # pylint: disable=broad-except
        msg = str(exc)
        err_code = "IDP_TOKEN_ACQUISITION_FAILED"
        for candidate in ("NO_WAM_ACCOUNT", "MSAL_MISSING", "IDP_TOKEN_EXPIRED"):
            if f"[{candidate}]" in msg:
                err_code = candidate
                break
        return _emit_failure(msg, code=err_code)


if __name__ == "__main__":
    sys.exit(main())
