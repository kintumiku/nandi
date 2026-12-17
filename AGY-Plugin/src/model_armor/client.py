"""Google Cloud Model Armor REST Client with ADC Auth & Retry Logic."""

import dataclasses
import functools
import json
import os
import re
import shutil
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional

from src.model_armor.auth_diagnostics import (
    classify_auth_exception,
    format_auth_error_message,
    read_auth_error,
)

try:
    from google import auth as google_auth
    from google.auth.transport import requests as google_auth_requests
except ImportError:
    google_auth = None  # type: ignore[assignment]
    google_auth_requests = None  # type: ignore[assignment]

TOKEN_FILE_MAX_AGE_SECONDS = 3000
TOKEN_FILE_MIN_AGE_SECONDS = 300
# Matches installer max: (720 min GCP Workforce Pool max - 10 min margin) * 60 = 42600s.
TOKEN_FILE_MAX_CONFIGURABLE_AGE_SECONDS = 42600
MAX_AUTH_FALLBACK_BUDGET_SECONDS = 8.0


def _ensure_windows_ca_bundle_env() -> Optional[str]:
    """Populates REQUESTS_CA_BUNDLE/SSL_CERT_FILE from Nandi's ProgramData bundle if unset."""
    existing = (
        os.environ.get("REQUESTS_CA_BUNDLE", "").strip()
        or os.environ.get("SSL_CERT_FILE", "").strip()
    )
    if existing:
        os.environ.setdefault("REQUESTS_CA_BUNDLE", existing)
        os.environ.setdefault("SSL_CERT_FILE", existing)
        return existing
    if os.name != "nt":
        return None
    program_data = os.environ.get("ProgramData", r"C:\ProgramData").strip() or r"C:\ProgramData"
    default_bundle = os.path.join(program_data, "Nandi", "certs", "combined-ca-bundle.pem")
    if os.path.isfile(default_bundle):
        os.environ.setdefault("REQUESTS_CA_BUNDLE", default_bundle)
        os.environ.setdefault("SSL_CERT_FILE", default_bundle)
        return default_bundle
    return None


def _urlopen_with_windows_ca(req: urllib.request.Request, timeout: float):
    """Opens a URL request, explicitly loading the Windows CA bundle when present."""
    ca_bundle = _ensure_windows_ca_bundle_env()
    if os.name == "nt" and ca_bundle and os.path.isfile(ca_bundle):
        return urllib.request.urlopen(
            req,
            timeout=timeout,
            context=ssl.create_default_context(cafile=ca_bundle),
        )
    return urllib.request.urlopen(req, timeout=timeout)


@dataclasses.dataclass
class ModelArmorRequest:
    """Request payload for Model Armor SanitizeUserPrompt API."""
    project_id: str
    location: str
    template_id: str
    user_prompt: str
    enable_multi_language: Optional[bool] = None
    source_language: Optional[str] = None

    @property
    def template_resource_name(self) -> str:
        return f"projects/{self.project_id}/locations/{self.location}/templates/{self.template_id}"

    def to_api_payload(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "name": self.template_resource_name,
            "user_prompt_data": {
                "text": self.user_prompt
            }
        }
        if self.enable_multi_language is not None or self.source_language:
            enabled = True if self.enable_multi_language is None else bool(self.enable_multi_language)
            metadata: Dict[str, Any] = {"enable_multi_language_detection": enabled}
            if self.source_language:
                metadata["source_language"] = self.source_language
            payload["multi_language_detection_metadata"] = metadata
        return payload


@dataclasses.dataclass
class ModelArmorResponse:
    """Response wrapper for Model Armor SanitizeUserPrompt API."""
    success: bool
    raw_response: Dict[str, Any]
    filter_match_state: str  # NO_MATCH_FOUND or MATCH_FOUND
    invocation_result: str   # SUCCESS, PARTIAL, FAILURE
    filter_results: Dict[str, Any]
    sanitized_text: Optional[str] = None
    error_message: Optional[str] = None
    status_code: int = 200
    latency_ms: float = 0.0


# Maps each config.yaml field to its override environment variable and fallback default.
_CONFIG_FIELDS: Dict[str, Dict[str, str]] = {
    "project_id": {"env": "MODEL_ARMOR_PROJECT_ID", "default": "your-gcp-project-id"},
    "location": {"env": "MODEL_ARMOR_LOCATION", "default": "asia-south1"},
    "template_id": {"env": "MODEL_ARMOR_TEMPLATE_ID", "default": "Nandi-compliance-template"},
}


def _resolve_config_field(
    key: str, arg_value: str, cfg_values: Dict[str, str]
) -> str:
    """Resolves a config key with precedence: env var > non-default arg > config.yaml > default."""
    field_spec = _CONFIG_FIELDS[key]
    default_value = field_spec["default"]
    cfg_value = cfg_values.get(key)
    if cfg_value == "YOUR_GCP_PROJECT_ID":
        cfg_value = None
    return (
        os.environ.get(field_spec["env"])
        or (arg_value if arg_value != default_value else None)
        or cfg_value
        or arg_value
    )


_MODEL_ARMOR_SECTION_RE = re.compile(
    r"^model_armor:[ \t]*(?:#.*)?\r?\n((?:^[ \t]+.*\r?\n?|^[ \t]*\r?\n)*)",
    re.MULTILINE,
)


def load_model_armor_config(config_path: Optional[str] = None) -> Dict[str, str]:
    """Loads model_armor connection and token-cache settings from config.yaml."""
    cfg_file = config_path or os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        "config",
        "config.yaml",
    )
    try:
        with open(cfg_file, "r", encoding="utf-8") as cfg_fh:
            cfg_text = cfg_fh.read()
    except OSError:
        return {}

    section_match = _MODEL_ARMOR_SECTION_RE.search(cfg_text)
    section_text = section_match.group(1) if section_match else cfg_text
    parsed: Dict[str, str] = {}
    for key in (*_CONFIG_FIELDS, "token_file", "token_file_max_age_seconds"):
        match = re.search(rf'^[ \t]+{key}:[ \t]*["\']?([^"\'#\r\n]+)["\']?', section_text, re.MULTILINE)
        if match:
            val = match.group(1).strip()
            if val:
                parsed[key] = val
    return parsed


def _resolve_default_token_file(cfg_values: Optional[Dict[str, str]] = None) -> str:
    """Resolves the cached access-token file path with Windows enterprise defaults."""
    env_path = os.environ.get("GCP_ACCESS_TOKEN_FILE", "").strip()
    if env_path:
        return os.path.expanduser(os.path.expandvars(env_path))
    if cfg_values and cfg_values.get("token_file", "").strip():
        return os.path.expanduser(os.path.expandvars(cfg_values["token_file"].strip()))
    if os.name == "nt":
        local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app_data:
            user_cache = os.path.join(local_app_data, "Nandi", "cache", "access_token")
            if os.path.exists(user_cache):
                return user_cache
        program_data = os.environ.get("ProgramData", r"C:\ProgramData").strip()
        machine_cache = os.path.join(program_data, "Nandi", "cache", "access_token")
        if os.path.exists(machine_cache):
            return machine_cache
    return os.path.expanduser("~/.config/gcloud/access_token")


def _resolve_token_file_max_age_seconds(cfg_values: Optional[Dict[str, str]] = None) -> int:
    """Resolves token file max age with precedence: env var > config.yaml > default (3000s)."""
    raw_val = os.environ.get("MODEL_ARMOR_TOKEN_MAX_AGE_SECONDS", "").strip()
    if not raw_val and cfg_values:
        raw_val = cfg_values.get("token_file_max_age_seconds", "").strip()
    if not raw_val:
        return TOKEN_FILE_MAX_AGE_SECONDS
    try:
        parsed = int(raw_val)
    except ValueError:
        return TOKEN_FILE_MAX_AGE_SECONDS
    if parsed < TOKEN_FILE_MIN_AGE_SECONDS or parsed > TOKEN_FILE_MAX_CONFIGURABLE_AGE_SECONDS:
        return TOKEN_FILE_MAX_AGE_SECONDS
    return parsed


def _read_fresh_token_file(
    token_file: str,
    max_age_seconds: int = TOKEN_FILE_MAX_AGE_SECONDS,
    now: Optional[float] = None,
) -> Optional[str]:
    """Reads a bearer token from disk if the file is younger than max_age_seconds."""
    try:
        stat_result = os.stat(token_file)
        current_time = time.time() if now is None else now
        if (current_time - stat_result.st_mtime) >= max_age_seconds:
            return None
        with open(token_file, "r", encoding="utf-8") as token_fh:
            return token_fh.read().strip() or None
    except OSError:
        return None


class ModelArmorClient:
    """Client for Google Cloud Model Armor API (modelarmor.googleapis.com)."""

    _auth_attempted: bool = False
    _cached_token: Optional[str] = None

    def __init__(
        self,
        project_id: str = "your-gcp-project-id",
        location: str = "asia-south1",
        template_id: str = "Nandi-compliance-template",
        endpoint: Optional[str] = None,
        timeout_seconds: float = 5.0,
        retry_attempts: int = 2,
        config_path: Optional[str] = None,
    ):
        cfg_values = load_model_armor_config(config_path=config_path)
        self.project_id = _resolve_config_field("project_id", project_id, cfg_values)
        self.location = _resolve_config_field("location", location, cfg_values)
        self.template_id = _resolve_config_field("template_id", template_id, cfg_values)
        self.endpoint = endpoint or os.environ.get("MODEL_ARMOR_ENDPOINT")
        self.token_file: Optional[str] = cfg_values.get("token_file")
        self.token_file_max_age_seconds: int = _resolve_token_file_max_age_seconds(cfg_values)
        self.timeout_seconds = timeout_seconds
        self.retry_attempts = retry_attempts
        self._last_inprocess_auth_error: Optional[Dict[str, Any]] = None

    def _get_auth_token(self, skip_token_file: bool = False) -> Optional[str]:
        """Retrieves GCP OAuth2 access token via environment, token file, google-auth ADC, or gcloud."""
        if os.environ.get("MODEL_ARMOR_NO_AUTH") == "1":
            return None

        if skip_token_file:
            ModelArmorClient._cached_token = None
            ModelArmorClient._auth_attempted = False
        elif ModelArmorClient._auth_attempted:
            return ModelArmorClient._cached_token

        _ensure_windows_ca_bundle_env()

        # 1. Check environment variable first
        token = os.environ.get("GOOGLE_OAUTH_ACCESS_TOKEN") or os.environ.get("GCP_ACCESS_TOKEN")
        if token and token.strip():
            ModelArmorClient._cached_token = token.strip()
            ModelArmorClient._auth_attempted = True
            return ModelArmorClient._cached_token

        # 2. Check cached token file (only if fresh: < TOKEN_FILE_MAX_AGE_SECONDS)
        has_enterprise_token_file = bool(self.token_file and self.token_file.strip())
        if not skip_token_file:
            token_file = _resolve_default_token_file({"token_file": self.token_file} if self.token_file else None)
            file_token = _read_fresh_token_file(
                token_file,
                max_age_seconds=self.token_file_max_age_seconds,
            )
            if file_token:
                ModelArmorClient._cached_token = file_token
                ModelArmorClient._auth_attempted = True
                return ModelArmorClient._cached_token
        if has_enterprise_token_file:
            # Enterprise MDM mode: background Scheduled Task owns token refresh and writes
            # last_auth_error.json on failure. Fail closed immediately (including on HTTP 401
            # retry where skip_token_file=True) instead of burning 30s+ on ADC/GCE metadata/
            # gcloud fallbacks and hitting the 30s hook timeout.
            ModelArmorClient._auth_attempted = True
            return None

        auth_deadline = time.monotonic() + min(max(self.timeout_seconds, 1.0), MAX_AUTH_FALLBACK_BUDGET_SECONDS)

        # 3. Try in-process google.auth Application Default Credentials (bounded timeout <= 8.0s)
        if google_auth is not None and google_auth_requests is not None:
            remaining = auth_deadline - time.monotonic()
            if remaining > 0.2:
                try:
                    creds, _ = google_auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
                    auth_req = functools.partial(
                        google_auth_requests.Request(),
                        timeout=min(self.timeout_seconds, remaining),
                    )
                    creds.refresh(auth_req)
                    if creds.token:
                        ModelArmorClient._cached_token = creds.token
                        ModelArmorClient._auth_attempted = True
                        return ModelArmorClient._cached_token
                except Exception as exc:
                    self._last_inprocess_auth_error = classify_auth_exception(str(exc))
                    if self._last_inprocess_auth_error.get("code") == "TLS_CERT_ERROR":
                        ModelArmorClient._auth_attempted = True
                        return None

        # 3b. Dependency-free stdlib ADC refresh (works in clean .venv without requests and uses Windows OS cert store for Zscaler)
        adc_candidates = []
        if os.environ.get("GOOGLE_APPLICATION_CREDENTIALS"):
            adc_candidates.append(os.environ["GOOGLE_APPLICATION_CREDENTIALS"])
        if os.environ.get("CLOUDSDK_CONFIG"):
            adc_candidates.append(os.path.join(os.environ["CLOUDSDK_CONFIG"], "application_default_credentials.json"))
        if os.name == "nt" and os.environ.get("APPDATA"):
            adc_candidates.append(os.path.join(os.environ["APPDATA"], "gcloud", "application_default_credentials.json"))
        adc_candidates.append(os.path.expanduser("~/.config/gcloud/application_default_credentials.json"))

        for adc_path in adc_candidates:
            remaining = auth_deadline - time.monotonic()
            if remaining <= 0.2:
                break
            if adc_path and os.path.exists(adc_path):
                try:
                    with open(adc_path, "r", encoding="utf-8") as f:
                        adc_data = json.load(f)
                    if (
                        adc_data.get("type") == "authorized_user"
                        and adc_data.get("client_id")
                        and adc_data.get("client_secret")
                        and adc_data.get("refresh_token")
                    ):
                        token_url = adc_data.get("token_uri", "https://oauth2.googleapis.com/token")
                        form_body = urllib.parse.urlencode({
                            "client_id": adc_data["client_id"],
                            "client_secret": adc_data["client_secret"],
                            "refresh_token": adc_data["refresh_token"],
                            "grant_type": "refresh_token",
                        }).encode("utf-8")
                        req = urllib.request.Request(
                            token_url,
                            data=form_body,
                            headers={"Content-Type": "application/x-www-form-urlencoded"},
                            method="POST",
                        )
                        with _urlopen_with_windows_ca(req, timeout=min(4.0, remaining)) as resp:
                            tok_resp = json.loads(resp.read().decode("utf-8"))
                            access_tok = tok_resp.get("access_token", "").strip()
                            if access_tok:
                                ModelArmorClient._cached_token = access_tok
                                ModelArmorClient._auth_attempted = True
                                return ModelArmorClient._cached_token
                except Exception:
                    pass

        # 4. Fallback to gcloud CLI with bounded timeout (resolve gcloud.cmd on Windows so CreateProcess succeeds)
        gcloud_bin = (
            (shutil.which("gcloud.cmd") or shutil.which("gcloud") or "gcloud.cmd")
            if os.name == "nt"
            else (shutil.which("gcloud") or "gcloud")
        )
        run_kwargs: Dict[str, Any] = {}
        if os.name == "nt":
            run_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
            startupinfo_cls = getattr(subprocess, "STARTUPINFO", None)
            if startupinfo_cls is not None:
                startupinfo = startupinfo_cls()
                startupinfo.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", 0)
                startupinfo.wShowWindow = getattr(subprocess, "SW_HIDE", 0)
                run_kwargs["startupinfo"] = startupinfo
        for cmd in ([gcloud_bin, "auth", "print-access-token"], [gcloud_bin, "auth", "application-default", "print-access-token"]):
            remaining = auth_deadline - time.monotonic()
            if remaining <= 0.2:
                break
            try:
                res = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=min(4.0, remaining),
                    check=False,
                    **run_kwargs,
                )
                if res.returncode == 0 and res.stdout.strip():
                    ModelArmorClient._cached_token = res.stdout.strip()
                    break
            except Exception:
                pass

        ModelArmorClient._auth_attempted = True
        return ModelArmorClient._cached_token

    def sanitize_user_prompt(
        self,
        prompt: str,
        template_id: Optional[str] = None,
        location: Optional[str] = None,
        project_id: Optional[str] = None,
    ) -> ModelArmorResponse:
        """Invokes Model Armor SanitizeUserPrompt API or high-performance simulation engine."""
        start_time = time.perf_counter()
        proj = project_id or self.project_id
        loc = location or self.location
        tmpl = template_id or self.template_id

        req = ModelArmorRequest(
            project_id=proj,
            location=loc,
            template_id=tmpl,
            user_prompt=prompt,
        )

        auth_token = self._get_auth_token()
        if not auth_token:
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            token_file = _resolve_default_token_file({"token_file": self.token_file} if self.token_file else None)
            file_diag = read_auth_error(token_file)
            if (
                self._last_inprocess_auth_error
                and self._last_inprocess_auth_error.get("code") != "AUTH_REFRESH_FAILED"
            ):
                diag = self._last_inprocess_auth_error
            else:
                diag = file_diag or self._last_inprocess_auth_error
            err_msg = (
                format_auth_error_message(diag)
                if diag
                else "Authentication failed: Unable to obtain GCP OAuth2 access token for Model Armor API call."
            )
            return ModelArmorResponse(
                success=False,
                raw_response={},
                filter_match_state="NO_MATCH_FOUND",
                invocation_result="FAILURE",
                filter_results={},
                error_message=err_msg,
                latency_ms=round(elapsed_ms, 2),
            )

        # Real GCP API call - Use Regional Endpoint (REP) for regional locations
        if self.endpoint:
            target_endpoint = self.endpoint
        elif loc == "global":
            target_endpoint = "modelarmor.googleapis.com"
        else:
            target_endpoint = f"modelarmor.{loc}.rep.googleapis.com"

        url = f"https://{target_endpoint}/v1/{req.template_resource_name}:sanitizeUserPrompt"
        payload_bytes = json.dumps(req.to_api_payload()).encode("utf-8")

        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "Authorization": f"Bearer {auth_token}",
            "X-Goog-User-Project": proj,
        }

        last_error = None
        retried_auth = False
        attempt = 0
        while attempt <= self.retry_attempts:
            try:
                http_req = urllib.request.Request(url, data=payload_bytes, headers=headers, method="POST")
                with _urlopen_with_windows_ca(http_req, timeout=self.timeout_seconds) as resp:
                    resp_body = resp.read().decode("utf-8")
                    data = json.loads(resp_body)
                    elapsed_ms = (time.perf_counter() - start_time) * 1000.0
                    s_result = data.get("sanitizationResult") or data.get("sanitization_result", {})
                    match_state = s_result.get("filterMatchState") or s_result.get("filter_match_state", "NO_MATCH_FOUND")
                    inv_result = s_result.get("invocationResult") or s_result.get("invocation_result", "SUCCESS")
                    filter_res = s_result.get("filterResults") or s_result.get("filter_results", {})
                    return ModelArmorResponse(
                        success=True,
                        raw_response=data,
                        filter_match_state=match_state,
                        invocation_result=inv_result,
                        filter_results=filter_res,
                        sanitized_text=prompt,
                        status_code=resp.status,
                        latency_ms=round(elapsed_ms, 2),
                    )
            except urllib.error.HTTPError as e:
                err_content = e.read().decode("utf-8", errors="ignore")
                last_error = f"HTTP {e.code}: {e.reason} - {err_content}"
                if e.code == 401 and not retried_auth:
                    retried_auth = True
                    refreshed_token = self._get_auth_token(skip_token_file=True)
                    if refreshed_token:
                        headers["Authorization"] = f"Bearer {refreshed_token}"
                        continue
                    break
                if e.code in (400, 401, 403, 404):
                    break
            except Exception as e:
                last_error = str(e)

            if attempt < self.retry_attempts:
                time.sleep(0.1 * (2 ** attempt))
            attempt += 1

        # Fail-closed: if live Model Armor call fails, return failure response so prompt is blocked
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        return ModelArmorResponse(
            success=False,
            raw_response={},
            filter_match_state="NO_MATCH_FOUND",
            invocation_result="FAILURE",
            filter_results={},
            error_message=f"Model Armor live API call failed ({last_error}). Prompt blocked under fail-closed security policy.",
            latency_ms=round(elapsed_ms, 2),
        )

    def get_template(
        self,
        template_id: Optional[str] = None,
        location: Optional[str] = None,
        project_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Fetches Model Armor template metadata from the GCP Regional Endpoint.

        Args:
            template_id: Optional template ID override (defaults to self.template_id).
            location: Optional location override (defaults to self.location).
            project_id: Optional project ID override (defaults to self.project_id).

        Returns:
            Dict containing:
                - success (bool): True if template exists and was successfully retrieved.
                - template (dict): Template definition and filter configurations from GCP.
                - status_code (int): HTTP status code (200, 404, 403, etc.) or 0 if connection error.
                - error_message (Optional[str]): Error description if call failed.
                - resource_name (str): Full GCP resource name of the template.
        """
        proj = project_id or self.project_id
        loc = location or self.location
        tmpl = template_id or self.template_id

        template_resource_name = f"projects/{proj}/locations/{loc}/templates/{tmpl}"

        auth_token = self._get_auth_token()
        if not auth_token:
            return {
                "success": False,
                "template": {},
                "status_code": 401,
                "error_message": "Authentication failed: Unable to obtain GCP OAuth2 access token.",
                "resource_name": template_resource_name,
            }

        if self.endpoint:
            target_endpoint = self.endpoint
        elif loc == "global":
            target_endpoint = "modelarmor.googleapis.com"
        else:
            target_endpoint = f"modelarmor.{loc}.rep.googleapis.com"

        url = f"https://{target_endpoint}/v1/{template_resource_name}"
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "Authorization": f"Bearer {auth_token}",
            "X-Goog-User-Project": proj,
        }

        last_error = None
        for attempt in range(self.retry_attempts + 1):
            try:
                http_req = urllib.request.Request(url, headers=headers, method="GET")
                with _urlopen_with_windows_ca(http_req, timeout=self.timeout_seconds) as resp:
                    resp_body = resp.read().decode("utf-8")
                    data = json.loads(resp_body)
                    return {
                        "success": True,
                        "template": data,
                        "status_code": resp.status,
                        "error_message": None,
                        "resource_name": template_resource_name,
                    }
            except urllib.error.HTTPError as e:
                err_content = e.read().decode("utf-8", errors="ignore")
                last_error = f"HTTP {e.code}: {e.reason} - {err_content}"
                return {
                    "success": False,
                    "template": {},
                    "status_code": e.code,
                    "error_message": last_error,
                    "resource_name": template_resource_name,
                }
            except Exception as e:
                last_error = str(e)

            time.sleep(0.1 * (2 ** attempt))

        return {
            "success": False,
            "template": {},
            "status_code": 0,
            "error_message": f"Failed to retrieve template: {last_error}",
            "resource_name": template_resource_name,
        }

    def check_iam_permissions(
        self,
        project_id: Optional[str] = None,
        required_permissions: Optional[list] = None,
    ) -> Dict[str, Any]:
        """Validates whether the authenticated identity has requisite Model Armor IAM permissions.

        Evaluates effective permissions across direct user grants, Google Groups memberships,
        and resource hierarchy inheritance using Cloud Resource Manager testIamPermissions.

        Default required permissions:
          - modelarmor.templates.useToSanitizeUserPrompt (from roles/modelarmor.user, admin, editor, owner)
          - modelarmor.templates.get (from roles/modelarmor.viewer, admin, editor, owner)
        """
        proj = project_id or self.project_id
        req_perms = required_permissions or [
            "modelarmor.templates.useToSanitizeUserPrompt",
            "modelarmor.templates.get",
        ]

        auth_token = self._get_auth_token()
        if not auth_token:
            return {
                "success": False,
                "project_id": proj,
                "status_code": 401,
                "granted_permissions": [],
                "missing_permissions": req_perms,
                "has_sanitize_permission": False,
                "has_view_permission": False,
                "error_message": "Authentication failed: Unable to obtain GCP OAuth2 access token for IAM validation.",
            }

        url = f"https://cloudresourcemanager.googleapis.com/v1/projects/{proj}:testIamPermissions"
        payload = json.dumps({"permissions": req_perms}).encode("utf-8")
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "Authorization": f"Bearer {auth_token}",
        }

        last_error = None
        for attempt in range(self.retry_attempts + 1):
            try:
                http_req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
                with _urlopen_with_windows_ca(http_req, timeout=self.timeout_seconds) as resp:
                    resp_body = resp.read().decode("utf-8")
                    data = json.loads(resp_body)
                    granted = data.get("permissions", [])
                    missing = [p for p in req_perms if p not in granted]
                    has_sanitize = "modelarmor.templates.useToSanitizeUserPrompt" in granted
                    has_view = "modelarmor.templates.get" in granted

                    is_success = len(missing) == 0
                    err_msg = None
                    if not is_success:
                        err_msg = f"Missing prerequisite Model Armor permissions on project '{proj}': {', '.join(missing)}"

                    return {
                        "success": is_success,
                        "project_id": proj,
                        "status_code": resp.status,
                        "granted_permissions": granted,
                        "missing_permissions": missing,
                        "has_sanitize_permission": has_sanitize,
                        "has_view_permission": has_view,
                        "error_message": err_msg,
                    }
            except urllib.error.HTTPError as e:
                err_content = e.read().decode("utf-8", errors="ignore")
                last_error = f"HTTP {e.code}: {e.reason} - {err_content}"
                return {
                    "success": False,
                    "project_id": proj,
                    "status_code": e.code,
                    "granted_permissions": [],
                    "missing_permissions": req_perms,
                    "has_sanitize_permission": False,
                    "has_view_permission": False,
                    "error_message": last_error,
                }
            except Exception as e:
                last_error = str(e)

            time.sleep(0.1 * (2 ** attempt))

        return {
            "success": False,
            "project_id": proj,
            "status_code": 0,
            "granted_permissions": [],
            "missing_permissions": req_perms,
            "has_sanitize_permission": False,
            "has_view_permission": False,
            "error_message": f"Failed to test IAM permissions: {last_error}",
        }


