"""Unit tests for DevCheck Part 1 (Core Checks)."""

from __future__ import annotations

import http.server
import socket
import threading
import time
import unittest
from unittest import mock

from devcheck import (
    check_http_get,
    check_tcp_port,
    normalize_target_url,
    resolve_dns,
    run_core_checks,
)


class _DiagnosticHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/ok":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")
        elif self.path == "/not-found":
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"missing")
        elif self.path == "/error":
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b"boom")
        elif self.path == "/slow":
            time.sleep(0.5)
            try:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"late")
            except (BrokenPipeError, ConnectionResetError):
                pass
        else:
            self.send_response(200)
            self.end_headers()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def _get_unused_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class TestNormalizeTargetURL(unittest.TestCase):
    def test_defaults_to_https_and_port_443(self) -> None:
        result = normalize_target_url("example.com")
        self.assertEqual(
            result,
            {
                "url": "https://example.com",
                "scheme": "https",
                "host": "example.com",
                "port": 443,
            },
        )

    def test_defaults_http_to_port_80(self) -> None:
        result = normalize_target_url("HTTP://Example.COM/health?check=1")
        self.assertEqual(
            result,
            {
                "url": "http://example.com/health?check=1",
                "scheme": "http",
                "host": "example.com",
                "port": 80,
            },
        )

    def test_preserves_explicit_port_with_and_without_scheme(self) -> None:
        without_scheme = normalize_target_url("localhost:8080/status")
        self.assertEqual(without_scheme["url"], "https://localhost:8080/status")
        self.assertEqual(without_scheme["host"], "localhost")
        self.assertEqual(without_scheme["port"], 8080)

        with_http = normalize_target_url("http://127.0.0.1:8443/ping")
        self.assertEqual(with_http["url"], "http://127.0.0.1:8443/ping")
        self.assertEqual(with_http["host"], "127.0.0.1")
        self.assertEqual(with_http["port"], 8443)

    def test_ipv6_host_with_explicit_port(self) -> None:
        result = normalize_target_url("[::1]:9000/check")
        self.assertEqual(result["url"], "https://[::1]:9000/check")
        self.assertEqual(result["host"], "::1")
        self.assertEqual(result["port"], 9000)

    def test_invalid_inputs_raise_value_error(self) -> None:
        invalid_urls = [
            "",
            "   ",
            "https://",
            "ftp://example.com",
            "http://example.com:0",
            "http://example.com:70000",
            "http://example.com:abc",
            "example.com/has space",
            "mailto:user@example.com",
        ]
        for bad in invalid_urls:
            with self.subTest(url=bad):
                with self.assertRaises(ValueError):
                    normalize_target_url(bad)


class TestResolveDNS(unittest.TestCase):
    def test_resolve_localhost(self) -> None:
        result = resolve_dns("127.0.0.1", timeout=2.0)
        self.assertTrue(result["ok"])
        self.assertEqual(result["ip"], "127.0.0.1")
        self.assertIsInstance(result["ms"], float)
        self.assertIsNone(result["error"])

    def test_invalid_host_and_timeout_do_not_crash(self) -> None:
        empty = resolve_dns("", timeout=1.0)
        self.assertFalse(empty["ok"])
        self.assertIsNone(empty["ip"])
        self.assertIsNotNone(empty["error"])

        bad_timeout = resolve_dns("127.0.0.1", timeout=0)
        self.assertFalse(bad_timeout["ok"])
        self.assertIsNone(bad_timeout["ip"])
        self.assertIsNotNone(bad_timeout["error"])

    def test_strict_timeout_enforced(self) -> None:
        def slow_getaddrinfo(*_args: object, **_kwargs: object) -> list[object]:
            time.sleep(1.0)
            return []

        with mock.patch("socket.getaddrinfo", side_effect=slow_getaddrinfo):
            start = time.perf_counter()
            result = resolve_dns("slow.invalid", timeout=0.1)
            elapsed = time.perf_counter() - start

        self.assertFalse(result["ok"])
        self.assertIsNone(result["ip"])
        self.assertIn("timed out", (result["error"] or "").lower())
        self.assertLess(elapsed, 0.5)

    def test_gaierror_handled_cleanly(self) -> None:
        with mock.patch(
            "socket.getaddrinfo", side_effect=socket.gaierror("name not known")
        ):
            result = resolve_dns("nonexistent.invalid", timeout=1.0)

        self.assertFalse(result["ok"])
        self.assertIsNone(result["ip"])
        self.assertIn("name not known", result["error"] or "")


class TestTCPAndHTTPAndOrchestration(unittest.TestCase):
    server: http.server.ThreadingHTTPServer
    server_thread: threading.Thread
    port: int

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), _DiagnosticHandler
        )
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

    def test_check_tcp_port_open_and_closed(self) -> None:
        open_res = check_tcp_port("127.0.0.1", self.port, timeout=2.0)
        self.assertTrue(open_res["ok"])
        self.assertEqual(open_res["port"], self.port)
        self.assertIsNone(open_res["error"])

        closed_port = _get_unused_local_port()
        closed_res = check_tcp_port("127.0.0.1", closed_port, timeout=1.0)
        self.assertFalse(closed_res["ok"])
        self.assertEqual(closed_res["port"], closed_port)
        self.assertIsNotNone(closed_res["error"])

    def test_check_tcp_port_invalid_inputs(self) -> None:
        res = check_tcp_port("127.0.0.1", 0, timeout=1.0)
        self.assertFalse(res["ok"])
        self.assertIsNotNone(res["error"])

        bool_port = check_tcp_port("127.0.0.1", True, timeout=1.0)  # type: ignore[arg-type]
        self.assertFalse(bool_port["ok"])
        self.assertIsNotNone(bool_port["error"])

    def test_check_http_get_success_errors_and_timeout(self) -> None:
        ok_res = check_http_get(f"http://127.0.0.1:{self.port}/ok", timeout=2.0)
        self.assertTrue(ok_res["ok"])
        self.assertEqual(ok_res["status"], 200)
        self.assertIsNone(ok_res["error"])

        not_found = check_http_get(
            f"http://127.0.0.1:{self.port}/not-found", timeout=2.0
        )
        self.assertFalse(not_found["ok"])
        self.assertEqual(not_found["status"], 404)
        self.assertIn("404", not_found["error"] or "")

        server_err = check_http_get(f"http://127.0.0.1:{self.port}/error", timeout=2.0)
        self.assertFalse(server_err["ok"])
        self.assertEqual(server_err["status"], 500)
        self.assertIn("500", server_err["error"] or "")

        timed_out = check_http_get(f"http://127.0.0.1:{self.port}/slow", timeout=0.1)
        self.assertFalse(timed_out["ok"])
        self.assertIsNone(timed_out["status"])
        self.assertIn("timed out", (timed_out["error"] or "").lower())

    def test_run_core_checks_end_to_end_success(self) -> None:
        result = run_core_checks(f"http://127.0.0.1:{self.port}/ok", timeout=2.0)
        self.assertTrue(result["ok"])
        self.assertIsNone(result["failed_stage"])
        self.assertIsNone(result["error"])
        self.assertIsNotNone(result["dns"])
        self.assertIsNotNone(result["tcp"])
        self.assertIsNotNone(result["http"])
        self.assertTrue(result["dns"]["ok"])  # type: ignore[index]
        self.assertTrue(result["tcp"]["ok"])  # type: ignore[index]
        self.assertEqual(result["http"]["status"], 200)  # type: ignore[index]

    def test_run_core_checks_stops_on_normalize_failure(self) -> None:
        result = run_core_checks("ftp://example.com", timeout=1.0)
        self.assertFalse(result["ok"])
        self.assertEqual(result["failed_stage"], "normalize")
        self.assertIsNone(result["dns"])
        self.assertIsNone(result["tcp"])
        self.assertIsNone(result["http"])

    def test_run_core_checks_stops_on_dns_failure(self) -> None:
        with mock.patch(
            "socket.getaddrinfo", side_effect=socket.gaierror("resolution error")
        ):
            result = run_core_checks("nonexistent.invalid", timeout=1.0)

        self.assertFalse(result["ok"])
        self.assertEqual(result["failed_stage"], "dns")
        self.assertIsNotNone(result["dns"])
        self.assertIsNone(result["tcp"])
        self.assertIsNone(result["http"])

    def test_run_core_checks_stops_on_tcp_failure(self) -> None:
        closed_port = _get_unused_local_port()
        result = run_core_checks(f"http://127.0.0.1:{closed_port}/ok", timeout=1.0)
        self.assertFalse(result["ok"])
        self.assertEqual(result["failed_stage"], "tcp")
        self.assertTrue(result["dns"]["ok"])  # type: ignore[index]
        self.assertFalse(result["tcp"]["ok"])  # type: ignore[index]
        self.assertIsNone(result["http"])

    def test_run_core_checks_stops_on_http_failure(self) -> None:
        result = run_core_checks(f"http://127.0.0.1:{self.port}/error", timeout=2.0)
        self.assertFalse(result["ok"])
        self.assertEqual(result["failed_stage"], "http")
        self.assertTrue(result["dns"]["ok"])  # type: ignore[index]
        self.assertTrue(result["tcp"]["ok"])  # type: ignore[index]
        self.assertFalse(result["http"]["ok"])  # type: ignore[index]
        self.assertEqual(result["http"]["status"], 500)  # type: ignore[index]


if __name__ == "__main__":
    unittest.main()
