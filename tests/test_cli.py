"""Unit tests for DevCheck Part 4 (CLI entrypoint & end-to-end Parts 1-3 wiring)."""

from __future__ import annotations

import json
import pathlib
import unittest
from typing import Any
from unittest import mock

from devcheck import (
    ENV_AI_API_KEY,
    ENV_AI_ENDPOINT,
    ENV_AI_MODEL,
    REDACTED,
    CoreChecksResult,
    main,
)


class _FakeHTTPResponse:
    def __init__(self, body: bytes, status: int = 200) -> None:
        self._body = body
        self.status = status

    def read(self) -> bytes:
        return self._body

    def getcode(self) -> int:
        return self.status

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *_args: object) -> None:
        return None


def _make_check_result(
    *,
    ok: bool = True,
    url: str = "https://example.com",
    failed_stage: Any = None,
    error: str | None = None,
) -> CoreChecksResult:
    return {
        "ok": ok,
        "input_url": url,
        "normalized_url": url if failed_stage != "normalize" else None,
        "host": "example.com" if failed_stage != "normalize" else None,
        "port": 443 if failed_stage != "normalize" else None,
        "failed_stage": failed_stage,
        "dns": (
            None
            if failed_stage == "normalize"
            else {"ok": True, "ip": "93.184.216.34", "ms": 4.2, "error": None}
        ),
        "tcp": (
            None
            if failed_stage in ("normalize", "dns")
            else {
                "ok": failed_stage != "tcp",
                "port": 443,
                "ms": 10.5,
                "error": error if failed_stage == "tcp" else None,
            }
        ),
        "http": (
            None
            if failed_stage in ("normalize", "dns", "tcp")
            else {
                "ok": ok,
                "status": 200 if ok else 503,
                "ms": 25.1,
                "error": None if ok else (error or "HTTP 503 Service Unavailable"),
            }
        ),
        "total_ms": 39.8,
        "error": error,
    }


def _valid_byok_env() -> dict[str, str]:
    return {
        ENV_AI_API_KEY: "sk-test-1234567890abcdef123456",
        ENV_AI_ENDPOINT: "https://api.example.com/v1/chat/completions",
        ENV_AI_MODEL: "test-model-1",
    }


class TestCLIFlagParsing(unittest.TestCase):
    def test_missing_target_returns_exit_code_2_without_crashing(self) -> None:
        outputs: list[str] = []
        code = main([], output_fn=outputs.append)
        self.assertEqual(code, 2)
        self.assertTrue(any("missing required <target>" in line.lower() for line in outputs))

        blank_outputs: list[str] = []
        blank_code = main(["   "], output_fn=blank_outputs.append)
        self.assertEqual(blank_code, 2)

    def test_unknown_flag_redacts_secrets_and_returns_2(self) -> None:
        outputs: list[str] = []
        secret = "sk-proj-LEAKEDFLAG1234567890"
        code = main(["example.com", f"--unknown={secret}"], output_fn=outputs.append)
        self.assertEqual(code, 2)
        joined = "\n".join(outputs)
        self.assertNotIn(secret, joined)
        self.assertIn(REDACTED, joined)

    def test_invalid_timeout_returns_2_without_crashing(self) -> None:
        for bad_timeout in ("0", "-3", "abc", "nan", "inf"):
            with self.subTest(timeout=bad_timeout):
                outputs: list[str] = []
                code = main(
                    ["example.com", "--timeout", bad_timeout],
                    output_fn=outputs.append,
                )
                self.assertEqual(code, 2)
                self.assertTrue(outputs)

    def test_invalid_target_scheme_handled_cleanly_by_core_checks(self) -> None:
        outputs: list[str] = []
        code = main(["ftp://example.com"], output_fn=outputs.append)
        self.assertEqual(code, 1)
        joined = "\n".join(outputs)
        self.assertIn("Overall: FAIL", joined)
        self.assertIn("Unsupported URL scheme", joined)


class TestCLIEndToEndWiring(unittest.TestCase):
    def test_core_checks_only_pass_and_fail_with_redaction(self) -> None:
        secret = "my_query_secret_98765"
        secret_url = f"https://example.com/health?api_key={secret}"

        outputs: list[str] = []
        with mock.patch(
            "devcheck.cli.run_core_checks",
            return_value=_make_check_result(ok=True, url=secret_url),
        ) as mock_checks:
            code = main([secret_url, "--timeout", "2.5"], output_fn=outputs.append)

        self.assertEqual(code, 0)
        mock_checks.assert_called_once_with(secret_url, timeout=2.5)
        joined = "\n".join(outputs)
        self.assertNotIn(secret, joined)
        self.assertIn(REDACTED, joined)
        self.assertIn("Overall: PASS", joined)

        fail_outputs: list[str] = []
        with mock.patch(
            "devcheck.cli.run_core_checks",
            return_value=_make_check_result(
                ok=False,
                failed_stage="tcp",
                error="TCP connection refused on 93.184.216.34:443.",
            ),
        ):
            fail_code = main(["example.com"], output_fn=fail_outputs.append)

        self.assertEqual(fail_code, 1)
        self.assertIn("TCP : FAIL", "\n".join(fail_outputs))

    def test_explain_flag_missing_byok_config_does_not_call_ai(self) -> None:
        outputs: list[str] = []
        with (
            mock.patch(
                "devcheck.cli.run_core_checks",
                return_value=_make_check_result(ok=True),
            ),
            mock.patch("urllib.request.urlopen") as mock_open,
        ):
            code = main(
                ["example.com", "--explain"],
                environ={},
                input_fn=lambda _p: "y",
                output_fn=outputs.append,
            )

        self.assertEqual(code, 1)
        mock_open.assert_not_called()
        joined = "\n".join(outputs)
        self.assertIn("BYOK status: missing", joined)
        self.assertIn(ENV_AI_API_KEY, joined)

    def test_explain_flag_approved_and_rejected_preserves_redaction(self) -> None:
        raw_secret = "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe"
        captured_payload: dict[str, Any] = {}

        def _fake_urlopen(req: Any, timeout: float = 0.0) -> _FakeHTTPResponse:
            nonlocal captured_payload
            captured_payload = json.loads(req.data.decode("utf-8"))
            reply = {"choices": [{"message": {"content": "Check upstream TLS listener."}}]}
            return _FakeHTTPResponse(json.dumps(reply).encode("utf-8"), status=200)

        outputs: list[str] = []
        with (
            mock.patch(
                "devcheck.cli.run_core_checks",
                return_value=_make_check_result(
                    ok=True, url=f"https://example.com?api_key={raw_secret}"
                ),
            ),
            mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen),
        ):
            code = main(
                [f"https://example.com?api_key={raw_secret}", "--explain"],
                environ=_valid_byok_env(),
                input_fn=lambda _p: "y",
                output_fn=outputs.append,
            )

        self.assertEqual(code, 0)
        joined = "\n".join(outputs)
        self.assertNotIn(raw_secret, joined)
        self.assertNotIn(raw_secret, json.dumps(captured_payload))
        self.assertIn("[Permission]", joined)
        self.assertIn("[Action]", joined)
        self.assertIn("[Result] Check upstream TLS listener.", joined)

        # Rejected permission does not invoke AI
        rejected_outputs: list[str] = []
        with (
            mock.patch(
                "devcheck.cli.run_core_checks",
                return_value=_make_check_result(ok=True),
            ),
            mock.patch("urllib.request.urlopen") as mock_open,
        ):
            rejected_code = main(
                ["example.com", "--explain"],
                environ=_valid_byok_env(),
                input_fn=lambda _p: "n",
                output_fn=rejected_outputs.append,
            )

        self.assertEqual(rejected_code, 0)
        mock_open.assert_not_called()
        self.assertIn("[Result] Explanation cancelled", "\n".join(rejected_outputs))

    def test_chat_flag_end_to_end_wiring_with_redaction_and_exit(self) -> None:
        raw_secret = "ghp_1234567890abcdef1234567890abcdef1234"
        inputs = iter(
            [
                f"Why did HTTP 503 happen with token={raw_secret}?",
                "yes",
                "exit",
            ]
        )
        captured_payload: dict[str, Any] = {}

        def _fake_urlopen(req: Any, timeout: float = 0.0) -> _FakeHTTPResponse:
            nonlocal captured_payload
            captured_payload = json.loads(req.data.decode("utf-8"))
            reply = {"choices": [{"message": {"content": "Inspect backend health endpoint."}}]}
            return _FakeHTTPResponse(json.dumps(reply).encode("utf-8"), status=200)

        outputs: list[str] = []
        with (
            mock.patch(
                "devcheck.cli.run_core_checks",
                return_value=_make_check_result(
                    ok=False, failed_stage="http", error="HTTP 503 Service Unavailable"
                ),
            ),
            mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen),
        ):
            code = main(
                ["example.com", "--chat"],
                environ=_valid_byok_env(),
                input_fn=lambda _p: next(inputs),
                output_fn=outputs.append,
            )

        # Exit code reflects failed target check while chat completed cleanly
        self.assertEqual(code, 1)
        joined = "\n".join(outputs)
        self.assertNotIn(raw_secret, joined)
        self.assertNotIn(raw_secret, json.dumps(captured_payload))
        self.assertIn("[Permission]", joined)
        self.assertIn("[Action]", joined)
        self.assertIn("[Result] Inspect backend health endpoint.", joined)
        self.assertIn("[Result] Chat session ended.", joined)


class TestRepoConfigTemplates(unittest.TestCase):
    def test_env_example_and_gitignore_have_expected_entries(self) -> None:
        root = pathlib.Path(__file__).resolve().parent.parent

        env_example = (root / ".env.example").read_text(encoding="utf-8")
        for var in (ENV_AI_API_KEY, ENV_AI_ENDPOINT, ENV_AI_MODEL):
            self.assertIn(var, env_example)

        gitignore = (root / ".gitignore").read_text(encoding="utf-8")
        for pattern in (".env", "!.env.example", ".venv/", "__pycache__/", "*.log", "*.key", "*.pem"):
            self.assertIn(pattern, gitignore)


if __name__ == "__main__":
    unittest.main()
