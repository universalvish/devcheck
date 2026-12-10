"""Part 1 (Core Checks) of DevCheck: core network diagnostics using Python stdlib."""

from __future__ import annotations

import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Literal, TypedDict

DEFAULT_TIMEOUT: float = 5.0
SUPPORTED_SCHEMES: tuple[str, str] = ("http", "https")
DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}
USER_AGENT: str = "DevCheck-Core/1.0"


class NormalizedTarget(TypedDict):
    url: str
    scheme: str
    host: str
    port: int


class DNSResult(TypedDict):
    ok: bool
    ip: str | None
    ms: float
    error: str | None


class TCPResult(TypedDict):
    ok: bool
    port: int
    ms: float
    error: str | None


class HTTPResult(TypedDict):
    ok: bool
    status: int | None
    ms: float
    error: str | None


class CoreChecksResult(TypedDict):
    ok: bool
    input_url: str
    normalized_url: str | None
    host: str | None
    port: int | None
    failed_stage: Literal["normalize", "dns", "tcp", "http"] | None
    dns: DNSResult | None
    tcp: TCPResult | None
    http: HTTPResult | None
    total_ms: float
    error: str | None


def _elapsed_ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000.0, 2)


def _validate_timeout(timeout: float) -> float:
    if (
        not isinstance(timeout, (int, float))
        or isinstance(timeout, bool)
        or timeout != timeout  # NaN check
        or timeout == float("inf")
        or timeout <= 0
    ):
        raise ValueError("Timeout must be a finite number greater than 0.")
    return float(timeout)


def normalize_target_url(raw_url: str) -> NormalizedTarget:
    """Normalize a target URL and extract scheme, host, and port.

    Defaults to ``https://`` when no scheme is provided, and defaults ports to
    ``443`` for ``https`` and ``80`` for ``http`` unless an explicit port is set.
    """
    if not isinstance(raw_url, str):
        raise ValueError("Target URL must be a non-empty string.")

    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("Target URL must be a non-empty string.")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("Target URL must not contain whitespace.")

    scheme_omitted = False
    if "://" in cleaned:
        candidate = cleaned
    elif cleaned.startswith("//"):
        candidate = f"https:{cleaned}"
        scheme_omitted = True
    else:
        candidate = f"https://{cleaned}"
        scheme_omitted = True

    parsed = urllib.parse.urlsplit(candidate)
    scheme = parsed.scheme.lower()
    if scheme not in SUPPORTED_SCHEMES:
        raise ValueError(
            f"Unsupported URL scheme '{parsed.scheme}'. Only 'http' and 'https' are supported."
        )

    if scheme_omitted and (parsed.username is not None or parsed.password is not None):
        raise ValueError(f"Invalid target URL '{raw_url}'.")

    host = parsed.hostname
    if not host:
        raise ValueError("Target URL is missing a valid host.")

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in URL '{raw_url}': {exc}") from exc

    if explicit_port is not None:
        if not (1 <= explicit_port <= 65535):
            raise ValueError(f"Port must be between 1 and 65535, got {explicit_port}.")
        port = explicit_port
    else:
        port = DEFAULT_PORTS[scheme]

    host_part = f"[{host}]" if ":" in host else host
    netloc = f"{host_part}:{explicit_port}" if explicit_port is not None else host_part
    normalized_url = urllib.parse.urlunsplit(
        (scheme, netloc, parsed.path, parsed.query, parsed.fragment)
    )

    return {
        "url": normalized_url,
        "scheme": scheme,
        "host": host,
        "port": port,
    }


def resolve_dns(host: str, timeout: float = DEFAULT_TIMEOUT) -> DNSResult:
    """Resolve a hostname to an IP address with a strict wall-clock timeout."""
    start = time.perf_counter()

    if not isinstance(host, str) or not host.strip():
        return {
            "ok": False,
            "ip": None,
            "ms": _elapsed_ms(start),
            "error": "Host must be a non-empty string.",
        }

    try:
        validated_timeout = _validate_timeout(timeout)
    except ValueError as exc:
        return {
            "ok": False,
            "ip": None,
            "ms": _elapsed_ms(start),
            "error": str(exc),
        }

    cleaned_host = host.strip()
    done = threading.Event()
    resolved_ip: str | None = None
    lookup_error: BaseException | None = None

    def _lookup() -> None:
        nonlocal resolved_ip, lookup_error
        try:
            infos = socket.getaddrinfo(cleaned_host, None, type=socket.SOCK_STREAM)
            if not infos:
                lookup_error = OSError(f"No DNS records returned for '{cleaned_host}'.")
                return
            ipv4 = next(
                (info[4][0] for info in infos if info[0] == socket.AF_INET),
                None,
            )
            resolved_ip = str(ipv4 if ipv4 is not None else infos[0][4][0])
        except BaseException as exc:  # noqa: BLE001
            lookup_error = exc
        finally:
            done.set()

    worker = threading.Thread(target=_lookup, daemon=True)
    worker.start()

    if not done.wait(timeout=validated_timeout):
        return {
            "ok": False,
            "ip": None,
            "ms": _elapsed_ms(start),
            "error": f"DNS resolution timed out after {validated_timeout:.2f}s for '{cleaned_host}'.",
        }

    elapsed = _elapsed_ms(start)

    if lookup_error is not None:
        return {
            "ok": False,
            "ip": None,
            "ms": elapsed,
            "error": f"DNS resolution failed for '{cleaned_host}': {lookup_error}",
        }

    if resolved_ip is None:
        return {
            "ok": False,
            "ip": None,
            "ms": elapsed,
            "error": f"DNS resolution returned no IP address for '{cleaned_host}'.",
        }

    return {
        "ok": True,
        "ip": resolved_ip,
        "ms": elapsed,
        "error": None,
    }


def check_tcp_port(ip: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> TCPResult:
    """Attempt a TCP connection to the given IP and port within the timeout."""
    start = time.perf_counter()

    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        safe_port = port if isinstance(port, int) and not isinstance(port, bool) else 0
        return {
            "ok": False,
            "port": safe_port,
            "ms": _elapsed_ms(start),
            "error": f"Port must be an integer between 1 and 65535, got {port!r}.",
        }

    if not isinstance(ip, str) or not ip.strip():
        return {
            "ok": False,
            "port": port,
            "ms": _elapsed_ms(start),
            "error": "IP address must be a non-empty string.",
        }

    try:
        validated_timeout = _validate_timeout(timeout)
    except ValueError as exc:
        return {
            "ok": False,
            "port": port,
            "ms": _elapsed_ms(start),
            "error": str(exc),
        }

    cleaned_ip = ip.strip()

    try:
        with socket.create_connection((cleaned_ip, port), timeout=validated_timeout):
            pass
    except (TimeoutError, socket.timeout):
        return {
            "ok": False,
            "port": port,
            "ms": _elapsed_ms(start),
            "error": f"TCP connection to {cleaned_ip}:{port} timed out after {validated_timeout:.2f}s.",
        }
    except ConnectionRefusedError:
        return {
            "ok": False,
            "port": port,
            "ms": _elapsed_ms(start),
            "error": f"TCP connection refused on {cleaned_ip}:{port}.",
        }
    except OSError as exc:
        return {
            "ok": False,
            "port": port,
            "ms": _elapsed_ms(start),
            "error": f"TCP connection to {cleaned_ip}:{port} failed: {exc}",
        }

    return {
        "ok": True,
        "port": port,
        "ms": _elapsed_ms(start),
        "error": None,
    }


def check_http_get(url: str, timeout: float = DEFAULT_TIMEOUT) -> HTTPResult:
    """Send an HTTP GET request to the target URL and report status and latency."""
    start = time.perf_counter()

    try:
        validated_timeout = _validate_timeout(timeout)
        target = normalize_target_url(url)
    except ValueError as exc:
        return {
            "ok": False,
            "status": None,
            "ms": _elapsed_ms(start),
            "error": str(exc),
        }

    request = urllib.request.Request(
        target["url"],
        method="GET",
        headers={"User-Agent": USER_AGENT},
    )

    try:
        with urllib.request.urlopen(request, timeout=validated_timeout) as response:
            raw_status = getattr(response, "status", None)
            if raw_status is None:
                raw_status = response.getcode()
            status = int(raw_status) if raw_status is not None else None
            ok = status is not None and 200 <= status < 400
            error = None if ok else f"HTTP GET returned non-success status {status}."
            return {
                "ok": ok,
                "status": status,
                "ms": _elapsed_ms(start),
                "error": error,
            }
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        reason = str(exc.reason).strip() if exc.reason else ""
        error_msg = f"HTTP {status} {reason}".strip()
        exc.close()
        return {
            "ok": False,
            "status": status,
            "ms": _elapsed_ms(start),
            "error": error_msg,
        }
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, (TimeoutError, socket.timeout)):
            error_msg = (
                f"HTTP GET timed out after {validated_timeout:.2f}s for '{target['url']}'."
            )
        else:
            error_msg = f"HTTP GET failed for '{target['url']}': {exc.reason}"
        return {
            "ok": False,
            "status": None,
            "ms": _elapsed_ms(start),
            "error": error_msg,
        }
    except (TimeoutError, socket.timeout):
        return {
            "ok": False,
            "status": None,
            "ms": _elapsed_ms(start),
            "error": f"HTTP GET timed out after {validated_timeout:.2f}s for '{target['url']}'.",
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "status": None,
            "ms": _elapsed_ms(start),
            "error": f"HTTP GET failed for '{target['url']}': {exc}",
        }


def run_core_checks(url: str, timeout: float = DEFAULT_TIMEOUT) -> CoreChecksResult:
    """Run DNS -> TCP -> HTTP core checks sequentially, stopping on first failure."""
    start = time.perf_counter()
    input_url = url if isinstance(url, str) else str(url)

    try:
        validated_timeout = _validate_timeout(timeout)
        target = normalize_target_url(url)
    except ValueError as exc:
        return {
            "ok": False,
            "input_url": input_url,
            "normalized_url": None,
            "host": None,
            "port": None,
            "failed_stage": "normalize",
            "dns": None,
            "tcp": None,
            "http": None,
            "total_ms": _elapsed_ms(start),
            "error": str(exc),
        }

    dns_result = resolve_dns(target["host"], timeout=validated_timeout)
    if not dns_result["ok"] or dns_result["ip"] is None:
        return {
            "ok": False,
            "input_url": input_url,
            "normalized_url": target["url"],
            "host": target["host"],
            "port": target["port"],
            "failed_stage": "dns",
            "dns": dns_result,
            "tcp": None,
            "http": None,
            "total_ms": _elapsed_ms(start),
            "error": dns_result["error"],
        }

    tcp_result = check_tcp_port(
        dns_result["ip"], target["port"], timeout=validated_timeout
    )
    if not tcp_result["ok"]:
        return {
            "ok": False,
            "input_url": input_url,
            "normalized_url": target["url"],
            "host": target["host"],
            "port": target["port"],
            "failed_stage": "tcp",
            "dns": dns_result,
            "tcp": tcp_result,
            "http": None,
            "total_ms": _elapsed_ms(start),
            "error": tcp_result["error"],
        }

    http_result = check_http_get(target["url"], timeout=validated_timeout)
    if not http_result["ok"]:
        return {
            "ok": False,
            "input_url": input_url,
            "normalized_url": target["url"],
            "host": target["host"],
            "port": target["port"],
            "failed_stage": "http",
            "dns": dns_result,
            "tcp": tcp_result,
            "http": http_result,
            "total_ms": _elapsed_ms(start),
            "error": http_result["error"],
        }

    return {
        "ok": True,
        "input_url": input_url,
        "normalized_url": target["url"],
        "host": target["host"],
        "port": target["port"],
        "failed_stage": None,
        "dns": dns_result,
        "tcp": tcp_result,
        "http": http_result,
        "total_ms": _elapsed_ms(start),
        "error": None,
    }
