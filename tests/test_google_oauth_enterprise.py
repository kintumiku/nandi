"""Unit tests for Enterprise Windows GoogleOAuth channel, optional WifProvider, and fsi-pii-guard."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
PLUGIN_ROOT = REPO_ROOT / "AGY-Plugin"
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from src.cli import refresh_adc_token


class TestGoogleOAuthEnterpriseChannel(unittest.TestCase):
    """Verify GoogleOAuth MDM channel, optional WifProvider, and fsi-pii-guard support."""

    def test_installer_supports_googleoauth_optional_wif_and_pii_guard(self) -> None:
        installer = (PLUGIN_ROOT / "bin" / "install-enterprise-windows.ps1").read_text(encoding="utf-8-sig")
        self.assertIn('[ValidateSet("fsi-model-armor-guard", "fsi-unified-guard", "fsi-pii-guard")]', installer)
        self.assertIn('"fsi-pii-guard"     { Join-Path $DestPlugin "src\\hooks\\pii_hook.py" }', installer)
        self.assertIn('@("WorkforceOIDC", "WorkloadX509", "GoogleOAuth")', installer)
        self.assertIn('if ($AuthMode -eq "WorkforceOIDC")', installer)
        self.assertIn('if (-not [string]::IsNullOrWhiteSpace($WifProviderName))', installer)
        self.assertIn('modelarmor.$Location.rep.googleapis.com', installer)
        self.assertIn('Set-YamlQuotedScalar -YamlText $CfgText -Key "endpoint" -Value $ModelArmorEndpoint', installer)

    def test_googleoauth_channel_modules_exist_with_expected_contracts(self) -> None:
        install_mod = (PLUGIN_ROOT / "bin" / "channels" / "install-googleoauth.ps1").read_text(encoding="utf-8-sig")
        self.assertIn("function Test-ChannelParameters", install_mod)
        self.assertIn("function Install-ChannelCredentialArtifacts", install_mod)
        self.assertIn("function Register-ChannelScheduledTask", install_mod)
        self.assertIn("%LOCALAPPDATA%\\Nandi\\cache\\access_token", install_mod)
        self.assertIn("-AuthMode GoogleOAuth", install_mod)
        self.assertIn("run_sync_silent.pyw", install_mod)

        sync_mod = (PLUGIN_ROOT / "bin" / "channels" / "sync-googleoauth.ps1").read_text(encoding="utf-8-sig")
        self.assertIn("application_default_credentials.json", sync_mod)
        self.assertIn("ADC_LOGIN_REQUIRED", sync_mod)
        self.assertIn("gcloud auth application-default login", sync_mod)
        self.assertIn("Invoke-PythonTokenRefresh", sync_mod)

    def test_refresh_adc_token_handles_standard_authorized_user_adc_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            adc_path = Path(tmp) / "application_default_credentials.json"
            adc_path.write_text(
                json.dumps({
                    "type": "authorized_user",
                    "client_id": "123.apps.googleusercontent.com",
                    "client_secret": "dummy-secret",
                    "refresh_token": "1//dummy-refresh",
                }),
                encoding="utf-8",
            )
            tok_path = Path(tmp) / "access_token"
            err_path = Path(tmp) / "last_auth_error.json"
            err_path.write_text('{"code":"ADC_LOGIN_REQUIRED"}', encoding="utf-8")

            fake_creds = mock.MagicMock()
            fake_creds.token = "fake-google-oauth-adc-token"

            with mock.patch.object(refresh_adc_token, "google_auth") as mock_ga, \
                 mock.patch.object(refresh_adc_token, "google_auth_requests") as mock_gar:
                mock_ga.default.return_value = (fake_creds, "demo-proj")
                mock_gar.Request.return_value = mock.MagicMock()
                rc = refresh_adc_token.refresh_token_to_file(str(adc_path), str(tok_path), timeout_seconds=35.0)

            self.assertEqual(rc, 0)
            self.assertEqual(tok_path.read_text(encoding="utf-8"), "fake-google-oauth-adc-token")
            self.assertFalse(err_path.exists())
            mock_ga.default.assert_called_once()
            fake_creds.refresh.assert_called_once()


if __name__ == "__main__":
    unittest.main()
