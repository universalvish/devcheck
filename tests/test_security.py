"""Unit tests for DevCheck Part 2 (Security & Redaction)."""

from __future__ import annotations

import os
import unittest
from unittest import mock

from devcheck import (
    ENV_AI_API_KEY,
    ENV_AI_ENDPOINT,
    ENV_AI_MODEL,
    REDACTED,
    format_byok_status,
    load_byok_config,
    redact_secrets,
)


class TestRedactSecrets(unittest.TestCase):
    def test_redacts_authorization_and_bearer_tokens(self) -> None:
        header = "Authorization: Bearer super_secret_token_987654"
        redacted = redact_secrets(header)
        self.assertNotIn("super_secret_token_987654", redacted)
        self.assertEqual(redacted, f"Authorization: Bearer {REDACTED}")

        basic = "Proxy-Authorization: Basic dXNlcjpzZWNyZXQ="
        redacted_basic = redact_secrets(basic)
        self.assertNotIn("dXNlcjpzZWNyZXQ=", redacted_basic)
        self.assertEqual(redacted_basic, f"Proxy-Authorization: Basic {REDACTED}")

        json_headers = '{"Authorization": "Bearer secret-abc-123", "Accept": "application/json"}'
        redacted_json = redact_secrets(json_headers)
        self.assertNotIn("secret-abc-123", redacted_json)
        self.assertIn(REDACTED, redacted_json)
        self.assertIn('"Accept": "application/json"', redacted_json)

        standalone = "Upstream rejected Bearer tok_9f8e7d6c5b4a with 401"
        redacted_standalone = redact_secrets(standalone)
        self.assertNotIn("tok_9f8e7d6c5b4a", redacted_standalone)
        self.assertIn(f"Bearer {REDACTED}", redacted_standalone)

    def test_redacts_cookie_and_set_cookie_values(self) -> None:
        cookie_line = "Cookie: session_id=abc123xyz; auth=topsecret"
        redacted_cookie = redact_secrets(cookie_line)
        self.assertNotIn("abc123xyz", redacted_cookie)
        self.assertNotIn("topsecret", redacted_cookie)
        self.assertEqual(redacted_cookie, f"Cookie: {REDACTED}")

        set_cookie = "Set-Cookie: sid=mysecretcookie; HttpOnly; Secure"
        redacted_set_cookie = redact_secrets(set_cookie)
        self.assertNotIn("mysecretcookie", redacted_set_cookie)
        self.assertEqual(redacted_set_cookie, f"Set-Cookie: {REDACTED}")

        quoted_cookie = '{"Cookie": "sid=secret_cookie_val"}'
        redacted_quoted = redact_secrets(quoted_cookie)
        self.assertNotIn("secret_cookie_val", redacted_quoted)
        self.assertEqual(redacted_quoted, f'{{"Cookie": "{REDACTED}"}}')

    def test_redacts_api_keys_passwords_and_key_value_secrets(self) -> None:
        samples = [
            ("AI_API_KEY=my-raw-api-key-1234", "my-raw-api-key-1234"),
            ('export OPENAI_API_KEY="sk-live-secret999"', "sk-live-secret999"),
            ("password='my super secret pass!'", "my super secret pass!"),
            ("db_passwd=hunter2 host=localhost", "hunter2"),
            ("client_secret: s3cr3t_value_42", "s3cr3t_value_42"),
            ("X-Api-Key: custom_header_key_888", "custom_header_key_888"),
            ("https://api.example.com/v1?api_key=query_secret_1&ok=true", "query_secret_1"),
            ("https://admin:dbSecret99@db.internal:5432/app", "dbSecret99"),
        ]
        for raw, secret in samples:
            with self.subTest(raw=raw):
                redacted = redact_secrets(raw)
                self.assertNotIn(secret, redacted)
                self.assertIn(REDACTED, redacted)

    def test_redacts_known_provider_tokens_jwt_and_pem(self) -> None:
        jwt_token = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        )
        pem_block = (
            "-----BEGIN PRIVATE KEY-----\n"
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n"
            "-----END PRIVATE KEY-----"
        )
        standalone_secrets = [
            f"Bearerless JWT {jwt_token} observed",
            "Key sk-proj-1234567890abcdef1234567890 leaked",
            "Google key AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe detected",
            "GitHub ghp_1234567890abcdef1234567890abcdef1234 found",
            "AWS AKIAIOSFODNN7EXAMPLE in trace",
            "Slack xoxb-123456789012-abcdefghijkl in log",
            pem_block,
        ]
        for raw in standalone_secrets:
            with self.subTest(raw=raw[:32]):
                redacted = redact_secrets(raw)
                self.assertIn(REDACTED, redacted)
                self.assertNotEqual(redacted, raw)

    def test_preserves_safe_text_and_is_idempotent(self) -> None:
        safe = "DNS resolved api.example.com to 93.184.216.34 in 11.2ms; max_tokens=256"
        self.assertEqual(redact_secrets(safe), safe)
        self.assertEqual(redact_secrets(""), "")

        sensitive = (
            "Authorization: Bearer tok_12345678\n"
            "Cookie: sid=secret123\n"
            "AI_API_KEY=sk-proj-abcdef1234567890abcdef\n"
            "https://user:pass123@example.com/v1?api_key=xyz999"
        )
        once = redact_secrets(sensitive)
        twice = redact_secrets(once)
        self.assertEqual(once, twice)


class TestLoadBYOKConfig(unittest.TestCase):
    def test_loads_valid_config_from_explicit_environ(self) -> None:
        env = {
            ENV_AI_API_KEY: "  sk-test-1234567890abcdef123456  ",
            ENV_AI_ENDPOINT: "  https://api.example.com/v1/chat/completions  ",
            ENV_AI_MODEL: "  model-fast-1  ",
        }
        result = load_byok_config(env)
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "configured")
        self.assertEqual(result["missing"], [])
        self.assertEqual(result["errors"], [])
        self.assertIsNone(result["error"])
        self.assertEqual(result["config"]["api_key"], "sk-test-1234567890abcdef123456")
        self.assertEqual(
            result["config"]["endpoint"],
            "https://api.example.com/v1/chat/completions",
        )
        self.assertEqual(result["config"]["model"], "model-fast-1")

    def test_defaults_to_os_environ(self) -> None:
        fake_env = {
            ENV_AI_API_KEY: "env-secret-key-999",
            ENV_AI_ENDPOINT: "https://llm.internal:8443/v1",
            ENV_AI_MODEL: "internal-model",
        }
        with mock.patch.dict(os.environ, fake_env, clear=True):
            result = load_byok_config()

        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "configured")
        self.assertEqual(result["config"]["api_key"], "env-secret-key-999")
        self.assertEqual(result["config"]["endpoint"], "https://llm.internal:8443/v1")
        self.assertEqual(result["config"]["model"], "internal-model")

    def test_missing_variables_reported_clearly(self) -> None:
        empty_res = load_byok_config({})
        self.assertFalse(empty_res["ok"])
        self.assertEqual(empty_res["status"], "missing")
        self.assertEqual(
            empty_res["missing"],
            [ENV_AI_API_KEY, ENV_AI_ENDPOINT, ENV_AI_MODEL],
        )
        self.assertEqual(len(empty_res["errors"]), 3)
        self.assertIsNotNone(empty_res["error"])

        missing_key_only = load_byok_config(
            {
                ENV_AI_API_KEY: "   ",
                ENV_AI_ENDPOINT: "https://api.example.com/v1",
                ENV_AI_MODEL: "fast-model",
            }
        )
        self.assertFalse(missing_key_only["ok"])
        self.assertEqual(missing_key_only["status"], "missing")
        self.assertEqual(missing_key_only["missing"], [ENV_AI_API_KEY])
        self.assertIsNone(missing_key_only["config"]["api_key"])
        self.assertEqual(
            missing_key_only["config"]["endpoint"], "https://api.example.com/v1"
        )
        self.assertEqual(missing_key_only["config"]["model"], "fast-model")

    def test_invalid_values_and_malformed_inputs_never_leak_secrets(self) -> None:
        raw_secret = "sk-proj-ULTRASECRET9876543210"
        bad_env = {
            ENV_AI_API_KEY: f"{raw_secret} with_space",
            ENV_AI_ENDPOINT: f"ftp://user:{raw_secret}@bad.example.com/v1?api_key={raw_secret}",
            ENV_AI_MODEL: f"model {raw_secret}",
        }
        result = load_byok_config(bad_env)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "invalid")
        self.assertIsNone(result["config"]["api_key"])
        self.assertIsNone(result["config"]["endpoint"])
        self.assertIsNone(result["config"]["model"])

        combined_output = "\n".join(result["errors"]) + "\n" + (result["error"] or "")
        self.assertNotIn(raw_secret, combined_output)

        formatted = format_byok_status(result)
        self.assertNotIn(raw_secret, formatted)

    def test_format_byok_status_never_leaks_configured_key_or_embedded_tokens(self) -> None:
        raw_key = "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe"
        query_secret = "super_secret_query_token"
        result = load_byok_config(
            {
                ENV_AI_API_KEY: raw_key,
                ENV_AI_ENDPOINT: f"https://api.example.com/v1?api_key={query_secret}",
                ENV_AI_MODEL: "fast-model-v1",
            }
        )
        self.assertTrue(result["ok"])

        summary = format_byok_status(result)
        self.assertNotIn(raw_key, summary)
        self.assertNotIn(query_secret, summary)
        self.assertIn(f"{ENV_AI_API_KEY}={REDACTED}", summary)
        self.assertIn(f"api_key={REDACTED}", summary)
        self.assertIn(f"{ENV_AI_MODEL}=fast-model-v1", summary)

    def test_malformed_environ_and_non_string_values_handled_safely(self) -> None:
        bad_source = load_byok_config("not-a-mapping")  # type: ignore[arg-type]
        self.assertFalse(bad_source["ok"])
        self.assertEqual(bad_source["status"], "invalid")
        self.assertIsNotNone(bad_source["error"])

        non_string = load_byok_config(
            {
                ENV_AI_API_KEY: 12345,  # type: ignore[dict-item]
                ENV_AI_ENDPOINT: "https://api.example.com/v1",
                ENV_AI_MODEL: "model-1",
            }
        )
        self.assertFalse(non_string["ok"])
        self.assertEqual(non_string["status"], "invalid")
        self.assertIsNone(non_string["config"]["api_key"])
        self.assertNotIn("12345", non_string["error"] or "")


if __name__ == "__main__":
    unittest.main()
