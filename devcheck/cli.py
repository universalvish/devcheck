"""Part 4-6 (CLI Entrypoint) of DevCheck: wires Parts 1-6 using Python stdlib."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Callable, Mapping, Sequence

from devcheck.ai_assistant import DEFAULT_AI_TIMEOUT, run_chat, run_explain
from devcheck.core_checks import DEFAULT_TIMEOUT, CoreChecksResult, run_core_checks
from devcheck.log_reader import LogReadResult, read_recent_error_lines
from devcheck.reporting import (
    EXIT_FAILURE,
    EXIT_OK,
    EXIT_USAGE_ERROR,
    format_diagnostic_json,
    format_diagnostic_report,
)
from devcheck.security import format_byok_status, load_byok_config, redact_secrets


class _CLIUsageError(Exception):
    """Raised when CLI argument parsing fails so main() can exit cleanly."""


class _DevCheckArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        raise _CLIUsageError(message)


def build_parser() -> argparse.ArgumentParser:
    """Build the DevCheck CLI argument parser."""
    parser = _DevCheckArgumentParser(
        prog="devcheck",
        description=(
            "DevCheck CLI (BYOK): run DNS -> TCP -> HTTP network diagnostics and/or "
            "redacted local log inspection with optional permission-gated BYOK AI "
            "explanation and chat."
        ),
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=None,
        help="Target URL or hostname to diagnose (defaults to https:// if scheme is omitted).",
    )
    parser.add_argument(
        "--log",
        dest="log_path",
        default=None,
        help="Path to a local log file to tail, filter for errors, and redact.",
    )
    parser.add_argument(
        "--explain",
        action="store_true",
        help="Request a permission-gated BYOK AI explanation of the diagnostic results.",
    )
    parser.add_argument(
        "--chat",
        action="store_true",
        help="Start a permission-gated BYOK AI chat session grounded in the diagnostic results.",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Output redacted diagnostic results as JSON instead of plain text.",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help=(
            "Suppress non-error informational banners during checks/log reads "
            "(preserves errors, --json output, and --explain/--chat prompts)."
        ),
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help=(
            f"Timeout in seconds for checks and AI requests "
            f"(defaults: {DEFAULT_TIMEOUT:.1f}s for checks, {DEFAULT_AI_TIMEOUT:.1f}s for AI)."
        ),
    )
    return parser


def _validate_optional_timeout(timeout: float | None) -> float | None:
    if timeout is None:
        return None
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or timeout != timeout  # NaN check
        or timeout == float("inf")
        or timeout <= 0
    ):
        raise ValueError("--timeout must be a finite number greater than 0.")
    return float(timeout)


def format_core_checks_summary(result: CoreChecksResult) -> str:
    """Format Part 1 core check results into a redacted, human-readable summary."""
    return format_diagnostic_report(check_result=result)


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], object] = print,
) -> int:
    """Run the DevCheck CLI entrypoint and return a predictable exit code.

    Exit codes:
    - ``EXIT_OK`` (0): all requested checks, log reads, and approved AI actions succeeded.
    - ``EXIT_FAILURE`` (1): any network check, log read, BYOK config check, or AI call failed.
    - ``EXIT_USAGE_ERROR`` (2): invalid or missing CLI arguments / timeout.
    """
    parser = build_parser()
    raw_args = list(sys.argv[1:]) if argv is None else list(argv)

    try:
        args = parser.parse_args(raw_args)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else EXIT_OK
    except _CLIUsageError as exc:
        output_fn(redact_secrets(f"Error: {exc}"))
        output_fn(parser.format_usage().strip())
        return EXIT_USAGE_ERROR

    has_target = isinstance(args.target, str) and bool(args.target.strip())
    has_log = args.log_path is not None

    if not has_target and not has_log:
        output_fn("Error: missing required <target> or --log <path> argument.")
        output_fn(parser.format_usage().strip())
        return EXIT_USAGE_ERROR

    try:
        validated_timeout = _validate_optional_timeout(args.timeout)
    except ValueError as exc:
        output_fn(redact_secrets(f"Error: {exc}"))
        return EXIT_USAGE_ERROR

    check_timeout = validated_timeout if validated_timeout is not None else DEFAULT_TIMEOUT
    ai_timeout = validated_timeout if validated_timeout is not None else DEFAULT_AI_TIMEOUT

    check_result: CoreChecksResult | None = None
    log_result: LogReadResult | None = None

    if has_target:
        check_result = run_core_checks(args.target, timeout=check_timeout)

    if has_log:
        log_result = read_recent_error_lines(args.log_path)

    if args.json_output:
        report_text = format_diagnostic_json(
            check_result=check_result,
            log_result=log_result,
        )
    else:
        report_text = format_diagnostic_report(
            check_result=check_result,
            log_result=log_result,
            quiet=bool(args.quiet),
        )
    if report_text:
        output_fn(report_text)

    checks_ok = True if check_result is None else bool(check_result["ok"])
    log_ok = True if log_result is None else bool(log_result["ok"])
    overall_ok = checks_ok and log_ok

    ai_requested = bool(args.explain or args.chat)
    if not ai_requested:
        return EXIT_OK if overall_ok else EXIT_FAILURE

    # If --log was run standalone and could not be read, stop cleanly before AI calls.
    if not has_target and not log_ok:
        return EXIT_FAILURE

    env_source = os.environ if environ is None else environ
    byok_config = load_byok_config(env_source)
    if not byok_config["ok"]:
        output_fn(format_byok_status(byok_config))
        return EXIT_FAILURE

    ai_context = format_diagnostic_report(
        check_result=check_result,
        log_result=log_result if log_ok else None,
    )
    ai_failed = False

    if args.explain:
        explain_result = run_explain(
            ai_context,
            byok_config,
            timeout=ai_timeout,
            input_fn=input_fn,
            output_fn=output_fn,
        )
        if explain_result["approved"] and not explain_result["ok"]:
            ai_failed = True

    if args.chat:
        chat_result = run_chat(
            ai_context,
            byok_config,
            timeout=ai_timeout,
            input_fn=input_fn,
            output_fn=output_fn,
        )
        if not chat_result["ok"]:
            ai_failed = True

    if ai_failed or not overall_ok:
        return EXIT_FAILURE
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
