# DevCheck CLI (BYOK) — v1.2

DevCheck is a Python standard-library network and log diagnostics CLI with optional Bring-Your-Own-Key (BYOK) AI assistance. It has zero third-party Python dependencies and requires no API keys for local diagnostics.

## Capabilities (v1.2)

- **Core Network Checks**: Normalizes target URLs (defaulting to `https://` and ports `443`/`80` unless specified) and runs sequential **DNS -> TCP -> HTTP GET** diagnostics with strict timeouts and clean failure short-circuiting.
- **Local Log Inspection (`--log <path>`)**: Reads only the trailing window of a local log file (safely decoding non-UTF-8/binary data), filters recent error/exception/failure lines with graceful fallback to recent lines, and bounds output by lines and characters.
- **Secret Redaction**: Automatically masks API keys, bearer/basic tokens, passwords, URL credentials, JWTs, private key blocks, `Authorization`, and `Cookie`/`Set-Cookie` headers with `***REDACTED***` before terminal display, error reporting, or outbound AI requests.
- **Permission-Gated BYOK AI (`--explain`, `--chat`)**: Enforces a task-scoped diagnostic system prompt, bounded conversation history, and an explicit `[Permission] -> [Action] -> [Result]` approval step (`y`/`yes`) before every AI request.
- **Clean Reporting, Optional JSON (`--json`), Quiet Mode (`--quiet` / `-q`) & Predictable Exit Codes**: Renders a unified, redacted terminal report (or redacted JSON with `--json`, or error-only quiet output with `--quiet`/`-q`) and returns deterministic exit codes suitable for shell scripts and CI checks.

## Requirements

- Python 3.10+ (standard library only; no external Python packages)

## Install from GitHub

The install page will be available at [universalvish.github.io/devcheck](https://universalvish.github.io/devcheck/) after GitHub Pages is enabled for this repository. Before the first deployment, a repository owner must open **Settings → Pages → Build and deployment**, set **Source** to **GitHub Actions**, and save. The workflow's default token cannot create or change this repository setting.

### Deploy the website on Netlify

Connect this repository to Netlify and use the repository's `netlify.toml`: it builds with `npm run build`, publishes `dist`, and selects Node 22. The static website does not need a Python server or additional server dependencies; its troubleshooting helper runs locally in the browser. Full DNS → TCP → HTTP checks remain in the installed CLI because a static browser page cannot open raw TCP sockets.

The website's troubleshooting helper can analyze pasted DevCheck `--json` output or a local log/JSON text file (up to 1 MB). It identifies common DNS, TCP, HTTP, and log-read failures, suggests safe next steps, filters recent log errors, and masks common secrets. Analysis stays in the browser; it does not upload the input or contact the diagnostic target. A separate site check makes same-origin requests only to the current website page and its bundled logo, with a five-second timeout; it does not accept arbitrary hosts or run shell commands.

To install the latest version directly from this repository, create a virtual environment and install the source archive. Python 3.10+ is required; Git is not.

[Download the DevCheck source ZIP](https://github.com/universalvish/devcheck/archive/refs/heads/main.zip). This is Python source code, not a standalone executable; install it with the commands below.

Windows PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install https://github.com/universalvish/devcheck/archive/refs/heads/main.zip
.\.venv\Scripts\python.exe -m devcheck --help
```

macOS / Linux:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install https://github.com/universalvish/devcheck/archive/refs/heads/main.zip
.venv/bin/python -m devcheck --help
```

If you downloaded the ZIP manually, extract it and run these commands from the extracted project folder instead:

Windows PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\python.exe -m devcheck --help
```

macOS / Linux:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/python -m devcheck --help
```

Core network and log diagnostics do not require API credentials. AI explanations and chat are optional.

## Local Setup & Installation

Run directly with Python (no install required):

```bash
python3 -m devcheck --help
```

Or use the included local wrapper script:

```bash
./bin/devcheck --help
```

Or install locally in editable mode inside a virtual environment (where `venv` and `pip` are available):

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
devcheck --help
```

## Quick Start

Run core network checks against a target URL or hostname:

```bash
python3 -m devcheck example.com
python3 -m devcheck http://localhost:8080/health --timeout 3
```

Inspect recent error lines from a local log file (standalone or alongside `<target>`), emit redacted JSON with `--json`, or suppress non-error banners with `--quiet` / `-q`:

```bash
python3 -m devcheck --log ./app.log
python3 -m devcheck example.com --log ./app.log
python3 -m devcheck example.com --json
python3 -m devcheck example.com --log ./app.log --json
python3 -m devcheck example.com --quiet
python3 -m devcheck --log ./app.log -q
```

## BYOK Environment Configuration

Core network checks and `--log` inspection run locally without any AI keys or prompts. To enable `--explain` or `--chat`, configure your own BYOK credentials strictly via environment variables (see `.env.example` for safe placeholders; no secrets are hardcoded or bundled):

```bash
export AI_API_KEY="YOUR_AI_API_KEY_HERE"
export AI_ENDPOINT="https://api.example.com/v1/chat/completions"
export AI_MODEL="your-model-name"
```

- `AI_API_KEY`: Your provider API key (never hardcoded, logged, or printed).
- `AI_ENDPOINT`: Full `http://` or `https://` chat completions endpoint URL.
- `AI_MODEL`: Model identifier expected by your endpoint.

## AI Explain & Chat (`Permission -> Action -> Result`)

Every AI call requires explicit `y` or `yes` approval:

1. **`[Permission]`**: Displays the redacted action and prompts `Approve? [y/N]: `. Entering `n`, `no`, blank/invalid input, or pressing `Ctrl+C` cancels cleanly without making any call.
2. **`[Action]`**: Runs only after approval, sending redacted, history-bounded context under `TASK_ONLY_SYSTEM_PROMPT`.
3. **`[Result]`**: Displays the redacted explanation or error without crashing.

```bash
# One-shot explanation
python3 -m devcheck example.com --explain
python3 -m devcheck --log ./app.log --explain
python3 -m devcheck example.com --log ./app.log --explain

# Interactive diagnostic chat (type 'exit' or 'quit' to leave)
python3 -m devcheck example.com --chat
python3 -m devcheck --log ./app.log --chat
```

## Exit Codes

- `0`: All requested network checks, `--log` reads, and any approved AI calls succeeded.
- `1`: One or more network checks failed, the `--log` file could not be read, BYOK environment variables were missing/invalid when `--explain`/`--chat` was requested, or an approved AI request failed.
- `2`: Invalid CLI arguments, missing `<target>`/`--log`, or an invalid `--timeout` value.

## Security & Authorized-Use Rules

- **Automatic Redaction**: Sensitive tokens, keys, passwords, auth headers, and cookies are replaced with `***REDACTED***` across CLI output, logs, errors, and AI payloads.
- **No Hardcoded Secrets**: Never commit `.env` files, keys, or certificates. Only `.env.example` with safe placeholders belongs in version control.
- **No Autonomous Execution**: The BYOK assistant only explains likely causes and suggests 1–2 safe next diagnostic steps; it never executes commands or modifies files.
- **Authorized Targets Only**: Only run DevCheck against hosts, endpoints, and systems you own or are explicitly authorized to test.

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```
