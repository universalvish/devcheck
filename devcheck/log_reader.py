"""Part 5 (Local Log Reader & Secret-Safe Error Filtering) of DevCheck."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Literal, TypedDict

from devcheck.security import redact_secrets

DEFAULT_MAX_LINES: int = 50
DEFAULT_MAX_CHARS: int = 4000
_MIN_TAIL_BYTES: int = 65536
_TAIL_CHAR_MULTIPLIER: int = 16

_ERROR_LINE_RE = re.compile(
    r"(?i)\b(?:"
    r"error|err|exception|traceback|fatal|critical|crit|"
    r"fail(?:ed|ure)?|panic|timeout|timed\s+out|"
    r"refused|denied|unhandled|segfault|oom|"
    r"5\d\d"
    r")\b"
)


class LogReadResult(TypedDict):
    ok: bool
    path: str
    mode: Literal["errors", "recent_fallback", "empty", "error"]
    lines: list[str]
    total_recent_lines: int
    matched_error_lines: int
    truncated: bool
    text: str
    error: str | None


def _validate_positive_int(value: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be an integer greater than or equal to 1.")
    return value


def _read_tail_text(path: Path, max_bytes: int) -> tuple[str, bool]:
    """Read only the trailing bytes of a local file and decode safely as UTF-8."""
    with path.open("rb") as handle:
        handle.seek(0, os.SEEK_END)
        file_size = handle.tell()
        if file_size <= 0:
            return "", False

        read_size = min(file_size, max_bytes)
        offset = file_size - read_size
        handle.seek(offset, os.SEEK_SET)
        raw_bytes = handle.read(read_size)

    text = raw_bytes.decode("utf-8", errors="replace")
    was_tail_sliced = offset > 0
    if was_tail_sliced:
        newline_idx = text.find("\n")
        if newline_idx != -1:
            text = text[newline_idx + 1 :]
    return text, was_tail_sliced


def _bound_lines_by_chars(lines: list[str], max_chars: int) -> tuple[list[str], bool]:
    """Keep the most recent lines whose joined text fits within max_chars."""
    if not lines:
        return [], False

    kept_reversed: list[str] = []
    used_chars = 0
    truncated = False

    for line in reversed(lines):
        separator_len = 1 if kept_reversed else 0
        needed = len(line) + separator_len
        if used_chars + needed <= max_chars:
            kept_reversed.append(line)
            used_chars += needed
        else:
            truncated = True
            if not kept_reversed:
                # Single newest line exceeds max_chars; trim already-redacted text safely.
                if max_chars <= 3:
                    kept_reversed.append(line[:max_chars])
                else:
                    kept_reversed.append(line[: max_chars - 3] + "...")
            break

    kept_reversed.reverse()
    return kept_reversed, truncated


def read_recent_error_lines(
    log_path: str | os.PathLike[str],
    max_lines: int = DEFAULT_MAX_LINES,
    max_chars: int = DEFAULT_MAX_CHARS,
) -> LogReadResult:
    """Read recent lines from a local log file, filter errors, and redact secrets.

    Falls back gracefully to recent non-empty lines when no explicit error keyword
    matches. Every returned line and error message is passed through ``redact_secrets``.
    """
    if isinstance(log_path, os.PathLike):
        raw_path_str = os.fspath(log_path)
    elif isinstance(log_path, str):
        raw_path_str = log_path
    else:
        raw_path_str = ""

    cleaned_path_str = raw_path_str.strip() if isinstance(raw_path_str, str) else ""
    safe_path = redact_secrets(cleaned_path_str)

    if not cleaned_path_str:
        return {
            "ok": False,
            "path": "",
            "mode": "error",
            "lines": [],
            "total_recent_lines": 0,
            "matched_error_lines": 0,
            "truncated": False,
            "text": "",
            "error": redact_secrets("Log file path must be a non-empty string or path."),
        }

    try:
        validated_max_lines = _validate_positive_int(max_lines, "max_lines")
        validated_max_chars = _validate_positive_int(max_chars, "max_chars")
    except ValueError as exc:
        return {
            "ok": False,
            "path": safe_path,
            "mode": "error",
            "lines": [],
            "total_recent_lines": 0,
            "matched_error_lines": 0,
            "truncated": False,
            "text": "",
            "error": redact_secrets(str(exc)),
        }

    path = Path(cleaned_path_str)
    try:
        if not path.exists():
            return {
                "ok": False,
                "path": safe_path,
                "mode": "error",
                "lines": [],
                "total_recent_lines": 0,
                "matched_error_lines": 0,
                "truncated": False,
                "text": "",
                "error": redact_secrets(f"Log file not found: {safe_path}"),
            }
        if path.is_dir():
            return {
                "ok": False,
                "path": safe_path,
                "mode": "error",
                "lines": [],
                "total_recent_lines": 0,
                "matched_error_lines": 0,
                "truncated": False,
                "text": "",
                "error": redact_secrets(f"Log path is a directory, not a file: {safe_path}"),
            }

        tail_bytes = max(_MIN_TAIL_BYTES, validated_max_chars * _TAIL_CHAR_MULTIPLIER)
        tail_text, tail_sliced = _read_tail_text(path, max_bytes=tail_bytes)
    except PermissionError:
        return {
            "ok": False,
            "path": safe_path,
            "mode": "error",
            "lines": [],
            "total_recent_lines": 0,
            "matched_error_lines": 0,
            "truncated": False,
            "text": "",
            "error": redact_secrets(f"Permission denied reading log file: {safe_path}"),
        }
    except OSError as exc:
        return {
            "ok": False,
            "path": safe_path,
            "mode": "error",
            "lines": [],
            "total_recent_lines": 0,
            "matched_error_lines": 0,
            "truncated": False,
            "text": "",
            "error": redact_secrets(f"Unable to read log file '{safe_path}': {exc}"),
        }

    non_empty_lines = [line for line in tail_text.splitlines() if line.strip()]
    if not non_empty_lines:
        return {
            "ok": True,
            "path": safe_path,
            "mode": "empty",
            "lines": [],
            "total_recent_lines": 0,
            "matched_error_lines": 0,
            "truncated": False,
            "text": "",
            "error": None,
        }

    # Inspect a bounded recent window from the tail so filtering stays fast and relevant.
    recent_window_limit = max(validated_max_lines * 4, 200)
    recent_window = non_empty_lines[-recent_window_limit:]
    window_truncated = tail_sliced or len(non_empty_lines) > len(recent_window)

    matched_errors = [line for line in recent_window if _ERROR_LINE_RE.search(line)]

    if matched_errors:
        mode: Literal["errors", "recent_fallback"] = "errors"
        selected_raw = matched_errors[-validated_max_lines:]
        count_truncated = len(matched_errors) > validated_max_lines
    else:
        mode = "recent_fallback"
        selected_raw = recent_window[-validated_max_lines:]
        count_truncated = len(recent_window) > validated_max_lines

    redacted_lines = [redact_secrets(line) for line in selected_raw]
    bounded_lines, char_truncated = _bound_lines_by_chars(
        redacted_lines, max_chars=validated_max_chars
    )

    joined_text = redact_secrets("\n".join(bounded_lines))
    return {
        "ok": True,
        "path": safe_path,
        "mode": mode,
        "lines": bounded_lines,
        "total_recent_lines": len(recent_window),
        "matched_error_lines": len(matched_errors),
        "truncated": window_truncated or count_truncated or char_truncated,
        "text": joined_text,
        "error": None,
    }


def format_log_summary(result: LogReadResult) -> str:
    """Format a LogReadResult into a redacted, human-readable summary."""
    path_label = result["path"] or "<unspecified>"
    if not result["ok"]:
        err = result["error"] or "Failed to read log file."
        return redact_secrets(f"DevCheck Log: {path_label}\nStatus: FAIL - {err}")

    if result["mode"] == "empty":
        return redact_secrets(
            f"DevCheck Log: {path_label}\nStatus: PASS (empty file, 0 lines)"
        )

    mode_desc = (
        f"filtered {len(result['lines'])} error line(s) from {result['total_recent_lines']} recent line(s)"
        if result["mode"] == "errors"
        else f"no explicit error lines found; showing {len(result['lines'])} recent line(s)"
    )
    trunc_note = " [truncated]" if result["truncated"] else ""
    header = f"DevCheck Log: {path_label}\nStatus: PASS ({mode_desc}){trunc_note}"
    body = "\n".join(f"  {line}" for line in result["lines"])
    return redact_secrets(f"{header}\n{body}")
