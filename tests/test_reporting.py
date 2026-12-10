"""Unit tests for DevCheck Part 6 (Clean Report Formatting & Non-Zero Exit Codes)."""

from __future__ import annotations

import http.server
import json
import pathlib
import tempfile
import threading
import unittest
from unittest import mock

from devcheck import (
    ENV_AI_API_KEY,
    ENV_AI_ENDPOINT,
    ENV_AI_MODEL,
    EXIT_FAILURE,
    EXIT_OK,
    EXIT_USAGE_ERROR,
    REDACTED,
    CoreChecksResult,
    LogReadResult,
    format_diagnostic_json,
    format_diagnostic_report,
    main,
)


class _SimpleHTTPHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/healthy"):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")
        else:
            self.send_response(503)
            self.end_headers()
            self.wfile.write(b"unavailable")

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def _sample_check_ok(url: str = "https://example.com") -> CoreChecksResult:
    return {
        "ok": True,
        "input_url": url,
        "normalized_url": url,
        "host": "example.com",
        "port": 443,
        "failed_stage": None,
        "dns": {"ok": True, "ip": "93.184.216.34", "ms": 3.25, "error": None},
        "tcp": {"ok": True, "port": 443, "ms": 8.5, "error": None},
        "http": {"ok": True, "status": 200, "ms": 19.75, "error": None},
        "total_ms": 31.5,
        "error": None,
    }


def _sample_log_ok(lines: list[str]) -> LogReadResult:
    return {
        "ok": True,
        "path": "/var/log/app.log",
        "mode": "errors",
        "lines": lines,
        "total_recent_lines": 10,
        "matched_error_lines": len(lines),
        "truncated": False,
        "text": "\n".join(lines),
        "error": None,
    }


class TestFormatDiagnosticReport(unittest.TestCase):
    def test_formats_core_checks_pass_and_stage_failures(self) -> None:
        ok_report = format_diagnostic_report(check_result=_sample_check_ok())
        self.assertIn("DevCheck Target: https://example.com (example.com:443)", ok_report)
        self.assertIn("Overall: PASS (31.50 ms)", ok_report)
        self.assertIn("DNS : PASS (93.184.216.34, 3.25 ms)", ok_report)
        self.assertIn("TCP : PASS (port 443, 8.50 ms)", ok_report)
        self.assertIn("HTTP: PASS (status 200, 19.75 ms)", ok_report)

        tcp_fail: CoreChecksResult = {
            "ok": False,
            "input_url": "https://example.com",
            "normalized_url": "https://example.com",
            "host": "example.com",
            "port": 443,
            "failed_stage": "tcp",
            "dns": {"ok": True, "ip": "93.184.216.34", "ms": 4.0, "error": None},
            "tcp": {
                "ok": False,
                "port": 443,
                "ms": 12.0,
                "error": "TCP connection refused on 93.184.216.34:443.",
            },
            "http": None,
            "total_ms": 16.0,
            "error": "TCP connection refused on 93.184.216.34:443.",
        }
        fail_report = format_diagnostic_report(check_result=tcp_fail)
        self.assertIn("Overall: FAIL [failed: tcp] (16.00 ms)", fail_report)
        self.assertIn("TCP : FAIL (port 443, 12.00 ms)", fail_report)
        self.assertIn("HTTP: SKIPPED", fail_report)

    def test_formats_combined_report_and_redacts_all_secrets(self) -> None:
        secret_key = "sk-proj-REPORTSECRET1234567890"
        secret_tok = "ghp_1234567890abcdef1234567890abcdef1234"

        check = _sample_check_ok(url=f"https://example.com/v1?api_key={secret_key}")
        log = _sample_log_ok([f"ERROR upstream auth Authorization: Bearer {secret_tok}"])

        report = format_diagnostic_report(check_result=check, log_result=log)
        self.assertNotIn(secret_key, report)
        self.assertNotIn(secret_tok, report)
        self.assertIn(REDACTED, report)
        self.assertIn("DevCheck Target:", report)
        self.assertIn("DevCheck Log:", report)
        self.assertIn("Summary: PASS", report)

        failed_log: LogReadResult = {
            "ok": False,
            "path": "/var/log/missing.log",
            "mode": "error",
            "lines": [],
            "total_recent_lines": 0,
            "matched_error_lines": 0,
            "truncated": False,
            "text": "",
            "error": "Log file not found with password=secretpass",
        }
        mixed_report = format_diagnostic_report(check_result=check, log_result=failed_log)
        self.assertNotIn("secretpass", mixed_report)
        self.assertIn("Summary: FAIL", mixed_report)

    def test_empty_inputs_return_clear_fallback(self) -> None:
        self.assertEqual(
            format_diagnostic_report(),
            "DevCheck Report: No diagnostic data.",
        )

    def test_format_diagnostic_json_outputs_valid_redacted_json(self) -> None:
        secret_key = "sk-proj-JSONSECRET1234567890"
        secret_tok = "ghp_1234567890abcdef1234567890abcdef1234"
        check = _sample_check_ok(url=f"https://example.com/v1?api_key={secret_key}")
        log = _sample_log_ok([f"ERROR auth Authorization: Bearer {secret_tok}"])

        raw_json = format_diagnostic_json(check_result=check, log_result=log)
        self.assertNotIn(secret_key, raw_json)
        self.assertNotIn(secret_tok, raw_json)
        self.assertIn(REDACTED, raw_json)

        parsed = json.loads(raw_json)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["checks"]["http"]["status"], 200)
        self.assertIn(REDACTED, parsed["checks"]["normalized_url"])
        self.assertIn(REDACTED, parsed["log"]["lines"][0])

        empty_parsed = json.loads(format_diagnostic_json())
        self.assertEqual(empty_parsed, {"ok": False, "checks": None, "log": None})

    def test_format_diagnostic_report_quiet_mode_keeps_only_redacted_errors(self) -> None:
        self.assertEqual(
            format_diagnostic_report(check_result=_sample_check_ok(), quiet=True),
            "",
        )

        secret_tok = "sk-proj-QUIETSECRET1234567890"
        failed_http: CoreChecksResult = {
            "ok": False,
            "input_url": f"https://example.com?api_key={secret_tok}",
            "normalized_url": f"https://example.com?api_key={secret_tok}",
            "host": "example.com",
            "port": 443,
            "failed_stage": "http",
            "dns": {"ok": True, "ip": "93.184.216.34", "ms": 3.0, "error": None},
            "tcp": {"ok": True, "port": 443, "ms": 7.0, "error": None},
            "http": {
                "ok": False,
                "status": 500,
                "ms": 15.0,
                "error": f"HTTP 500 error for token={secret_tok}",
            },
            "total_ms": 25.0,
            "error": f"HTTP 500 error for token={secret_tok}",
        }
        quiet_err = format_diagnostic_report(check_result=failed_http, quiet=True)
        self.assertIn("HTTP FAIL (status 500):", quiet_err)
        self.assertNotIn("DevCheck Target:", quiet_err)
        self.assertNotIn("DNS : PASS", quiet_err)
        self.assertNotIn(secret_tok, quiet_err)
        self.assertIn(REDACTED, quiet_err)

        quiet_log = format_diagnostic_report(
            log_result=_sample_log_ok([f"ERROR auth password={secret_tok}"]),
            quiet=True,
        )
        self.assertNotIn("DevCheck Log:", quiet_log)
        self.assertNotIn(secret_tok, quiet_log)
        self.assertIn(REDACTED, quiet_log)


class TestCLIExitCodesAndEndToEndRuns(unittest.TestCase):
    server: http.server.ThreadingHTTPServer
    server_thread: threading.Thread
    port: int

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SimpleHTTPHandler)
        cls.port = int(cls.server.server_address[1])
        cls.server_thread = threading.Thread(
            target=cls.server.serve_forever, daemon=True
        )
        cls.server_thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.server_thread.join(timeout=2.0)

    def test_end_to_end_cli_returns_zero_on_pass_without_ai_prompts(self) -> None:
        def _fail_if_prompted(_prompt: str) -> str:
            raise AssertionError("input_fn must not be called without --explain/--chat")

        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = pathlib.Path(tmpdir) / "ok.log"
            log_file.write_text("INFO healthy\n", encoding="utf-8")

            outputs: list[str] = []
            with mock.patch("devcheck.cli.load_byok_config") as mock_byok:
                code = main(
                    [f"http://127.0.0.1:{self.port}/healthy", "--log", str(log_file)],
                    environ={},
                    input_fn=_fail_if_prompted,
                    output_fn=outputs.append,
                )

        self.assertEqual(code, EXIT_OK)
        mock_byok.assert_not_called()
        joined = "\n".join(outputs)
        self.assertIn("Overall: PASS", joined)
        self.assertIn("HTTP: PASS (status 200", joined)
        self.assertIn("Summary: PASS", joined)

    def test_end_to_end_cli_returns_nonzero_on_http_failure_log_failure_and_bad_args(self) -> None:
        # HTTP 503 failure -> EXIT_FAILURE (1)
        http_fail_out: list[str] = []
        http_fail_code = main(
            [f"http://127.0.0.1:{self.port}/down"],
            environ={},
            output_fn=http_fail_out.append,
        )
        self.assertEqual(http_fail_code, EXIT_FAILURE)
        self.assertIn("Overall: FAIL [failed: http]", "\n".join(http_fail_out))

        # Target passes, but --log fails -> EXIT_FAILURE (1)
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_log = pathlib.Path(tmpdir) / "nope.log"
            mixed_out: list[str] = []
            mixed_code = main(
                [f"http://127.0.0.1:{self.port}/healthy", "--log", str(missing_log)],
                environ={},
                output_fn=mixed_out.append,
            )
        self.assertEqual(mixed_code, EXIT_FAILURE)
        self.assertIn("Summary: FAIL", "\n".join(mixed_out))

        # Invalid arguments -> EXIT_USAGE_ERROR (2)
        bad_arg_code = main([], output_fn=lambda _s: None)
        self.assertEqual(bad_arg_code, EXIT_USAGE_ERROR)

        bad_timeout_code = main(
            ["example.com", "--timeout", "-1"],
            output_fn=lambda _s: None,
        )
        self.assertEqual(bad_timeout_code, EXIT_USAGE_ERROR)

    def test_exit_code_1_when_approved_ai_call_fails(self) -> None:
        valid_env = {
            ENV_AI_API_KEY: "sk-test-1234567890abcdef123456",
            ENV_AI_ENDPOINT: "https://api.example.com/v1/chat/completions",
            ENV_AI_MODEL: "test-model",
        }
        outputs: list[str] = []
        with mock.patch("urllib.request.urlopen", side_effect=TimeoutError("timed out")):
            code = main(
                [f"http://127.0.0.1:{self.port}/healthy", "--explain"],
                environ=valid_env,
                input_fn=lambda _p: "y",
                output_fn=outputs.append,
            )

        self.assertEqual(code, EXIT_FAILURE)
        self.assertIn("[Result] Error:", "\n".join(outputs))

    def test_cli_json_flag_outputs_redacted_json_and_preserves_exit_codes(self) -> None:
        raw_secret = "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe"
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = pathlib.Path(tmpdir) / "json_test.log"
            log_file.write_text(
                f"ERROR upstream failed with api_key={raw_secret}\n",
                encoding="utf-8",
            )

            # Passing target + log with --json -> EXIT_OK (0)
            ok_outputs: list[str] = []
            ok_code = main(
                [
                    f"http://127.0.0.1:{self.port}/healthy?api_key={raw_secret}",
                    "--log",
                    str(log_file),
                    "--json",
                ],
                environ={},
                output_fn=ok_outputs.append,
            )

            self.assertEqual(ok_code, EXIT_OK)
            self.assertEqual(len(ok_outputs), 1)
            self.assertNotIn(raw_secret, ok_outputs[0])
            parsed_ok = json.loads(ok_outputs[0])
            self.assertTrue(parsed_ok["ok"])
            self.assertEqual(parsed_ok["checks"]["http"]["status"], 200)
            self.assertIn(REDACTED, parsed_ok["checks"]["normalized_url"])
            self.assertIn(REDACTED, parsed_ok["log"]["lines"][0])

            # Failing HTTP target with --json -> EXIT_FAILURE (1)
            fail_outputs: list[str] = []
            fail_code = main(
                [f"http://127.0.0.1:{self.port}/down", "--json"],
                environ={},
                output_fn=fail_outputs.append,
            )
            self.assertEqual(fail_code, EXIT_FAILURE)
            parsed_fail = json.loads(fail_outputs[0])
            self.assertFalse(parsed_fail["ok"])
            self.assertEqual(parsed_fail["checks"]["failed_stage"], "http")
            self.assertIsNone(parsed_fail["log"])

            # Standalone --log missing file with --json -> EXIT_FAILURE (1)
            missing_outputs: list[str] = []
            missing_code = main(
                ["--log", str(pathlib.Path(tmpdir) / "missing.log"), "--json"],
                environ={},
                output_fn=missing_outputs.append,
            )
            self.assertEqual(missing_code, EXIT_FAILURE)
            parsed_missing = json.loads(missing_outputs[0])
            self.assertFalse(parsed_missing["ok"])
            self.assertIsNone(parsed_missing["checks"])
            self.assertFalse(parsed_missing["log"]["ok"])

    def test_cli_quiet_flag_suppresses_banners_keeps_errors_json_and_ai_flow(self) -> None:
        raw_secret = "sk-proj-QUIETCLITEST1234567890"
        with tempfile.TemporaryDirectory() as tmpdir:
            info_log = pathlib.Path(tmpdir) / "info.log"
            info_log.write_text("INFO all good\n", encoding="utf-8")

            err_log = pathlib.Path(tmpdir) / "errors.log"
            err_log.write_text(
                f"INFO boot\nERROR failure Authorization: Bearer {raw_secret}\n",
                encoding="utf-8",
            )

            # 1) Passing target + info-only log with --quiet -> EXIT_OK (0), silent
            silent_out: list[str] = []
            silent_code = main(
                [
                    f"http://127.0.0.1:{self.port}/healthy",
                    "--log",
                    str(info_log),
                    "--quiet",
                ],
                environ={},
                output_fn=silent_out.append,
            )
            self.assertEqual(silent_code, EXIT_OK)
            self.assertEqual(silent_out, [])

            # 2) Passing log with error lines + -q -> EXIT_OK (0), redacted error lines only
            err_log_out: list[str] = []
            err_log_code = main(
                ["--log", str(err_log), "-q"],
                environ={},
                output_fn=err_log_out.append,
            )
            self.assertEqual(err_log_code, EXIT_OK)
            joined_err_log = "\n".join(err_log_out)
            self.assertNotIn("DevCheck Log:", joined_err_log)
            self.assertNotIn(raw_secret, joined_err_log)
            self.assertIn(f"Bearer {REDACTED}", joined_err_log)

            # 3) Failing HTTP check with --quiet -> EXIT_FAILURE (1), critical error only
            fail_out: list[str] = []
            fail_code = main(
                [f"http://127.0.0.1:{self.port}/down", "--quiet"],
                environ={},
                output_fn=fail_out.append,
            )
            self.assertEqual(fail_code, EXIT_FAILURE)
            joined_fail = "\n".join(fail_out)
            self.assertIn("HTTP FAIL (status 503)", joined_fail)
            self.assertNotIn("DevCheck Target:", joined_fail)

            # 4) --json + --quiet -> JSON output preserved intact
            json_out: list[str] = []
            json_code = main(
                [f"http://127.0.0.1:{self.port}/healthy", "--json", "--quiet"],
                environ={},
                output_fn=json_out.append,
            )
            self.assertEqual(json_code, EXIT_OK)
            self.assertTrue(json.loads(json_out[0])["ok"])

            # 5) --explain + --quiet -> suppresses passing check banner, keeps Permission->Action->Result
            valid_env = {
                ENV_AI_API_KEY: "sk-test-1234567890abcdef123456",
                ENV_AI_ENDPOINT: "https://api.example.com/v1/chat/completions",
                ENV_AI_MODEL: "test-model",
            }

            class _FakeResp:
                status = 200

                def read(self) -> bytes:
                    return json.dumps(
                        {"choices": [{"message": {"content": "Endpoint looks healthy."}}]}
                    ).encode("utf-8")

                def __enter__(self) -> _FakeResp:
                    return self

                def __exit__(self, *_a: object) -> None:
                    return None

            ai_out: list[str] = []
            with mock.patch("urllib.request.urlopen", return_value=_FakeResp()):
                ai_code = main(
                    [f"http://127.0.0.1:{self.port}/healthy", "--explain", "-q"],
                    environ=valid_env,
                    input_fn=lambda _p: "y",
                    output_fn=ai_out.append,
                )

            self.assertEqual(ai_code, EXIT_OK)
            self.assertFalse(any("DevCheck Target:" in line for line in ai_out))
            self.assertTrue(ai_out[0].startswith("[Permission]"))
            self.assertTrue(ai_out[1].startswith("[Action]"))
            self.assertIn("[Result] Endpoint looks healthy.", ai_out[2])

            # 6) Invalid usage with --quiet -> EXIT_USAGE_ERROR (2) preserved
            usage_out: list[str] = []
            usage_code = main(["--quiet"], output_fn=usage_out.append)
            self.assertEqual(usage_code, EXIT_USAGE_ERROR)
            self.assertTrue(usage_out)


if __name__ == "__main__":
    unittest.main()
