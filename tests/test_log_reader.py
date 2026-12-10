"""Unit tests for DevCheck Part 5 (Local Log Reader & --log CLI wiring)."""

from __future__ import annotations

import json
import pathlib
import tempfile
import unittest
from typing import Any
from unittest import mock

from devcheck import (
    ENV_AI_API_KEY,
    ENV_AI_ENDPOINT,
    ENV_AI_MODEL,
    REDACTED,
    CoreChecksResult,
    format_log_summary,
    main,
    read_recent_error_lines,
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


def _valid_byok_env() -> dict[str, str]:
    return {
        ENV_AI_API_KEY: "sk-test-1234567890abcdef123456",
        ENV_AI_ENDPOINT: "https://api.example.com/v1/chat/completions",
        ENV_AI_MODEL: "test-model-1",
    }


def _make_check_ok() -> CoreChecksResult:
    return {
        "ok": True,
        "input_url": "https://example.com",
        "normalized_url": "https://example.com",
        "host": "example.com",
        "port": 443,
        "failed_stage": None,
        "dns": {"ok": True, "ip": "93.184.216.34", "ms": 3.5, "error": None},
        "tcp": {"ok": True, "port": 443, "ms": 9.1, "error": None},
        "http": {"ok": True, "status": 200, "ms": 21.0, "error": None},
        "total_ms": 33.6,
        "error": None,
    }


class TestReadRecentErrorLines(unittest.TestCase):
    def test_filters_error_lines_and_redacts_secrets(self) -> None:
        raw_api_key = "sk-proj-LOGSECRET1234567890abcdef"
        raw_token = "ghp_1234567890abcdef1234567890abcdef1234"
        log_content = "\n".join(
            [
                "INFO startup complete",
                f"ERROR upstream auth failed Authorization: Bearer {raw_token}",
                "INFO health check passed",
                f"CRITICAL DB connection failed password=supersecret api_key={raw_api_key}",
                "Exception: Timeout connecting to 10.0.0.5:5432",
            ]
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = pathlib.Path(tmpdir) / "app.log"
            log_file.write_text(log_content, encoding="utf-8")

            result = read_recent_error_lines(log_file)

        self.assertTrue(result["ok"])
        self.assertEqual(result["mode"], "errors")
        self.assertEqual(len(result["lines"]), 3)
        self.assertEqual(result["matched_error_lines"], 3)
        self.assertIsNone(result["error"])
        self.assertNotIn(raw_api_key, result["text"])
        self.assertNotIn(raw_token, result["text"])
        self.assertNotIn("supersecret", result["text"])
        self.assertIn(REDACTED, result["text"])
        self.assertNotIn("INFO startup complete", result["text"])

    def test_falls_back_to_recent_lines_when_no_error_keywords(self) -> None:
        lines = [f"INFO heartbeat tick {i}" for i in range(1, 11)]
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = pathlib.Path(tmpdir) / "info.log"
            log_file.write_text("\n".join(lines), encoding="utf-8")

            result = read_recent_error_lines(log_file, max_lines=3, max_chars=500)

        self.assertTrue(result["ok"])
        self.assertEqual(result["mode"], "recent_fallback")
        self.assertEqual(result["matched_error_lines"], 0)
        self.assertEqual(
            result["lines"],
            ["INFO heartbeat tick 8", "INFO heartbeat tick 9", "INFO heartbeat tick 10"],
        )
        self.assertTrue(result["truncated"])

    def test_bounds_by_max_chars_and_tails_large_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = pathlib.Path(tmpdir) / "large.log"
            # Write > 100 KiB so tail-seeking triggers
            filler = ["INFO filler line " + ("x" * 120) for _ in range(900)]
            tail_errors = [
                "ERROR recent failure alpha",
                "ERROR recent failure beta",
                "ERROR recent failure gamma",
            ]
            log_file.write_text("\n".join(filler + tail_errors), encoding="utf-8")

            result = read_recent_error_lines(log_file, max_lines=10, max_chars=55)

        self.assertTrue(result["ok"])
        self.assertEqual(result["mode"], "errors")
        self.assertTrue(result["truncated"])
        self.assertLessEqual(len(result["text"]), 55)
        self.assertIn("ERROR recent failure gamma", result["text"])

    def test_handles_binary_non_utf8_and_empty_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            bin_file = pathlib.Path(tmpdir) / "binary.log"
            bin_file.write_bytes(b"INFO ok\nERROR bad bytes \xff\xfe\x80 password=topsecret\n")
            bin_res = read_recent_error_lines(bin_file)

            empty_file = pathlib.Path(tmpdir) / "empty.log"
            empty_file.write_text("   \n\n", encoding="utf-8")
            empty_res = read_recent_error_lines(empty_file)

        self.assertTrue(bin_res["ok"])
        self.assertEqual(bin_res["mode"], "errors")
        self.assertIn("\ufffd", bin_res["text"])
        self.assertNotIn("topsecret", bin_res["text"])
        self.assertIn(REDACTED, bin_res["text"])

        self.assertTrue(empty_res["ok"])
        self.assertEqual(empty_res["mode"], "empty")
        self.assertEqual(empty_res["lines"], [])
        self.assertIn("empty file", format_log_summary(empty_res))

    def test_handles_missing_directory_permission_and_invalid_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_path = pathlib.Path(tmpdir) / "does_not_exist_api_key=secret99.log"
            missing_res = read_recent_error_lines(missing_path)
            dir_res = read_recent_error_lines(tmpdir)

            unreadable = pathlib.Path(tmpdir) / "restricted.log"
            unreadable.write_text("ERROR hidden\n", encoding="utf-8")
            with mock.patch.object(pathlib.Path, "open", side_effect=PermissionError("denied")):
                perm_res = read_recent_error_lines(unreadable)

        self.assertFalse(missing_res["ok"])
        self.assertEqual(missing_res["mode"], "error")
        self.assertNotIn("secret99", missing_res["error"] or "")
        self.assertIn(REDACTED, missing_res["error"] or "")

        self.assertFalse(dir_res["ok"])
        self.assertIn("directory", (dir_res["error"] or "").lower())

        self.assertFalse(perm_res["ok"])
        self.assertIn("permission denied", (perm_res["error"] or "").lower())

        bad_path = read_recent_error_lines("   ")
        self.assertFalse(bad_path["ok"])

        bad_limit = read_recent_error_lines("some.log", max_lines=0)
        self.assertFalse(bad_limit["ok"])


class TestCLILogOptionWiring(unittest.TestCase):
    def test_log_standalone_without_target_or_ai_keys(self) -> None:
        raw_secret = "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe"
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = pathlib.Path(tmpdir) / "service.log"
            log_file.write_text(
                f"INFO boot\nERROR request failed with api_key={raw_secret}\n",
                encoding="utf-8",
            )
            outputs: list[str] = []
            code = main(["--log", str(log_file)], environ={}, output_fn=outputs.append)

        self.assertEqual(code, 0)
        joined = "\n".join(outputs)
        self.assertIn("DevCheck Log:", joined)
        self.assertIn("ERROR request failed", joined)
        self.assertNotIn(raw_secret, joined)
        self.assertIn(REDACTED, joined)

    def test_log_missing_file_returns_1_and_skips_ai(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            missing = pathlib.Path(tmpdir) / "missing.log"
            outputs: list[str] = []
            with mock.patch("urllib.request.urlopen") as mock_open:
                code = main(
                    ["--log", str(missing), "--explain"],
                    environ=_valid_byok_env(),
                    input_fn=lambda _p: "y",
                    output_fn=outputs.append,
                )

        self.assertEqual(code, 1)
        mock_open.assert_not_called()
        self.assertIn("Status: FAIL", "\n".join(outputs))

    def test_log_with_explain_respects_missing_byok_and_permission_flow(self) -> None:
        raw_secret = "sk-proj-SUPERSECRET9876543210"
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = pathlib.Path(tmpdir) / "error.log"
            log_file.write_text(
                f"ERROR 502 Bad Gateway Authorization: Bearer {raw_secret}\n",
                encoding="utf-8",
            )

            # 1) Missing BYOK env vars -> clean status, no AI call
            missing_outputs: list[str] = []
            with mock.patch("urllib.request.urlopen") as mock_open:
                missing_code = main(
                    ["--log", str(log_file), "--explain"],
                    environ={},
                    input_fn=lambda _p: "y",
                    output_fn=missing_outputs.append,
                )
            self.assertEqual(missing_code, 1)
            mock_open.assert_not_called()
            self.assertIn("BYOK status: missing", "\n".join(missing_outputs))

            # 2) Valid BYOK env vars + approved permission -> redacted payload sent to AI
            captured_payload: dict[str, Any] = {}

            def _fake_urlopen(req: Any, timeout: float = 0.0) -> _FakeHTTPResponse:
                nonlocal captured_payload
                captured_payload = json.loads(req.data.decode("utf-8"))
                reply = {
                    "choices": [
                        {"message": {"content": "Check upstream reverse proxy health."}}
                    ]
                }
                return _FakeHTTPResponse(json.dumps(reply).encode("utf-8"), status=200)

            ok_outputs: list[str] = []
            with mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen):
                ok_code = main(
                    ["--log", str(log_file), "--explain"],
                    environ=_valid_byok_env(),
                    input_fn=lambda _p: "yes",
                    output_fn=ok_outputs.append,
                )

        self.assertEqual(ok_code, 0)
        joined = "\n".join(ok_outputs)
        self.assertNotIn(raw_secret, joined)
        self.assertNotIn(raw_secret, json.dumps(captured_payload))
        self.assertIn("502 Bad Gateway", json.dumps(captured_payload))
        self.assertIn("[Permission]", joined)
        self.assertIn("[Action]", joined)
        self.assertIn("[Result] Check upstream reverse proxy health.", joined)

    def test_target_and_log_together_with_chat_flow(self) -> None:
        raw_secret = "Cookie: session_id=very_secret_cookie_val"
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = pathlib.Path(tmpdir) / "combined.log"
            log_file.write_text(f"ERROR connection reset {raw_secret}\n", encoding="utf-8")

            captured_payload: dict[str, Any] = {}
            inputs = iter(["What links the check and log?", "y", "quit"])

            def _fake_urlopen(req: Any, timeout: float = 0.0) -> _FakeHTTPResponse:
                nonlocal captured_payload
                captured_payload = json.loads(req.data.decode("utf-8"))
                reply = {"choices": [{"message": {"content": "Inspect keep-alive timeouts."}}]}
                return _FakeHTTPResponse(json.dumps(reply).encode("utf-8"), status=200)

            outputs: list[str] = []
            with (
                mock.patch("devcheck.cli.run_core_checks", return_value=_make_check_ok()),
                mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen),
            ):
                code = main(
                    ["example.com", "--log", str(log_file), "--chat"],
                    environ=_valid_byok_env(),
                    input_fn=lambda _p: next(inputs),
                    output_fn=outputs.append,
                )

        self.assertEqual(code, 0)
        joined = "\n".join(outputs)
        payload_str = json.dumps(captured_payload)
        self.assertNotIn("very_secret_cookie_val", joined)
        self.assertNotIn("very_secret_cookie_val", payload_str)
        self.assertIn("DevCheck Target:", payload_str)
        self.assertIn("DevCheck Log:", payload_str)
        self.assertIn("[Result] Inspect keep-alive timeouts.", joined)
        self.assertIn("[Result] Chat session ended.", joined)


if __name__ == "__main__":
    unittest.main()
