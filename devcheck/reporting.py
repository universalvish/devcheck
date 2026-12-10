"""Part 6 & v1.1 (Clean Report Formatting, JSON Output & Exit Codes) of DevCheck."""

from __future__ import annotations

import json
from typing import Any

from devcheck.core_checks import CoreChecksResult
from devcheck.log_reader import LogReadResult, format_log_summary
from devcheck.security import redact_secrets

EXIT_OK: int = 0
EXIT_FAILURE: int = 1
EXIT_USAGE_ERROR: int = 2


def _redact_value(value: Any) -> Any:
    """Recursively apply redact_secrets to all strings in a JSON-compatible structure."""
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, dict):
        return {k: _redact_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_value(item) for item in value]
    return value


def _format_core_section(result: CoreChecksResult) -> str:
    target_display = result["normalized_url"] or result["input_url"]
    host_port = (
        f"{result['host']}:{result['port']}"
        if result["host"] and result["port"] is not None
        else "n/a"
    )
    stage_note = (
        f" [failed: {result['failed_stage']}]"
        if not result["ok"] and result["failed_stage"]
        else ""
    )
    overall = "PASS" if result["ok"] else "FAIL"

    lines = [
        f"DevCheck Target: {target_display} ({host_port})",
        f"Overall: {overall}{stage_note} ({result['total_ms']:.2f} ms)",
    ]

    dns = result["dns"]
    if dns is None:
        lines.append("  DNS : SKIPPED")
    elif dns["ok"]:
        lines.append(f"  DNS : PASS ({dns['ip']}, {dns['ms']:.2f} ms)")
    else:
        lines.append(f"  DNS : FAIL ({dns['ms']:.2f} ms) - {dns['error']}")

    tcp = result["tcp"]
    if tcp is None:
        lines.append("  TCP : SKIPPED")
    elif tcp["ok"]:
        lines.append(f"  TCP : PASS (port {tcp['port']}, {tcp['ms']:.2f} ms)")
    else:
        lines.append(
            f"  TCP : FAIL (port {tcp['port']}, {tcp['ms']:.2f} ms) - {tcp['error']}"
        )

    http = result["http"]
    if http is None:
        lines.append("  HTTP: SKIPPED")
    elif http["ok"]:
        lines.append(f"  HTTP: PASS (status {http['status']}, {http['ms']:.2f} ms)")
    else:
        status_label = f"status {http['status']}, " if http["status"] is not None else ""
        lines.append(f"  HTTP: FAIL ({status_label}{http['ms']:.2f} ms) - {http['error']}")

    if not result["ok"] and result["error"] and result["failed_stage"] == "normalize":
        lines.append(f"  Error: {result['error']}")

    return "\n".join(lines)


def _format_quiet_core_error(result: CoreChecksResult) -> str:
    """Return only the critical failure line for a failed core check."""
    if result["ok"]:
        return ""
    stage = result["failed_stage"]
    if stage == "dns" and result["dns"] is not None:
        return f"DNS FAIL: {result['dns']['error']}"
    if stage == "tcp" and result["tcp"] is not None:
        return f"TCP FAIL (port {result['tcp']['port']}): {result['tcp']['error']}"
    if stage == "http" and result["http"] is not None:
        status = result["http"]["status"]
        status_note = f" (status {status})" if status is not None else ""
        return f"HTTP FAIL{status_note}: {result['http']['error']}"
    if result["error"]:
        return f"Error: {result['error']}"
    return "Check FAIL"


def _format_quiet_log_section(result: LogReadResult) -> str:
    """Return only critical log errors or filtered error lines without banners."""
    if not result["ok"]:
        err = result["error"] or "Failed to read log file."
        return f"Log FAIL ({result['path'] or '<unspecified>'}): {err}"
    if result["mode"] == "errors" and result["lines"]:
        return "\n".join(result["lines"])
    return ""


def format_diagnostic_report(
    check_result: CoreChecksResult | None = None,
    log_result: LogReadResult | None = None,
    *,
    quiet: bool = False,
) -> str:
    """Render core network checks and/or local log summary with full secret redaction.

    When ``quiet`` is True, non-error banners and passing sections are suppressed
    while critical errors and filtered error log lines remain (fully redacted).
    """
    if quiet:
        quiet_sections: list[str] = []
        if check_result is not None:
            core_err = _format_quiet_core_error(check_result)
            if core_err:
                quiet_sections.append(core_err)
        if log_result is not None:
            log_err = _format_quiet_log_section(log_result)
            if log_err:
                quiet_sections.append(log_err)
        if not quiet_sections:
            return ""
        return redact_secrets("\n\n".join(quiet_sections))

    sections: list[str] = []

    if check_result is not None:
        sections.append(_format_core_section(check_result))

    if log_result is not None:
        sections.append(format_log_summary(log_result))

    if not sections:
        return "DevCheck Report: No diagnostic data."

    if check_result is not None and log_result is not None:
        combined_ok = bool(check_result["ok"] and log_result["ok"])
        sections.append(f"Summary: {'PASS' if combined_ok else 'FAIL'}")

    return redact_secrets("\n\n".join(sections))


def format_diagnostic_json(
    check_result: CoreChecksResult | None = None,
    log_result: LogReadResult | None = None,
) -> str:
    """Render redacted core check and/or log summaries as formatted JSON."""
    has_data = check_result is not None or log_result is not None
    checks_ok = True if check_result is None else bool(check_result["ok"])
    log_ok = True if log_result is None else bool(log_result["ok"])

    payload = {
        "ok": has_data and checks_ok and log_ok,
        "checks": _redact_value(check_result) if check_result is not None else None,
        "log": _redact_value(log_result) if log_result is not None else None,
    }
    return json.dumps(payload, indent=2)
