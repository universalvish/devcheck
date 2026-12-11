import {useState, type ChangeEvent} from 'react';

type InstallPlatform = 'windows' | 'unix';

const browserSampleLog = `INFO startup complete
ERROR api_key=demo-value password=demo-value
INFO health check passed`;
const browserLogMaxChars = 1_000_000;
const browserSensitiveKeyName = String.raw`(?:[A-Za-z0-9]+[_-]){0,4}(?:api[_-]?key|apikey|secret[_-]?access[_-]?key|access[_-]?key|private[_-]?key|signing[_-]?key|secret(?:[_-]?key)?|password|passwd|pwd|passphrase|token|session[_-]?id|sessionid|credentials?)`;
const browserQuotedSecretPattern = new RegExp(
  String.raw`(["']?${browserSensitiveKeyName}["']?\s*[:=]\s*)(["'])([^"'\r\n]+)(["'])`,
  'gi',
);
const browserUnquotedSecretPattern = new RegExp(
  String.raw`(\b${browserSensitiveKeyName}\s*[:=]\s*)([^\s"'&,;}\])<>]+)`,
  'gi',
);
const browserErrorPattern = /\b(?:error|err|exception|traceback|fatal|critical|crit|failed|failure|fail|panic|timeout|timed\s+out|refused|denied|not\s+found|unhandled|segfault|oom|[45]\d\d)\b/i;

function redactBrowserSecrets(text: string): string {
  return text
    .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, '***REDACTED***')
    .replace(/\b((?:https?|ftp|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?|amqp):\/\/)([^:@/\s]+):([^@/\s]+)@/gi, '$1$2:***REDACTED***@')
    .replace(/((?:["']?)(?:proxy-)?authorization["']?\s*[:=]\s*["'])([^"'\r\n]+)(["'])/gi, '$1***REDACTED***$3')
    .replace(/(\b(?:proxy-)?authorization\s*[:=]\s*)(bearer|basic|token|apikey|api-key)\s+([^\s"'`,;}\]]+)/gi, '$1$2 ***REDACTED***')
    .replace(/(^[ \t]*(?:proxy-)?authorization[ \t]*[:=][ \t]*)(?!\*\*\*REDACTED\*\*\*[ \t]*$)(\S[^\r\n]*)$/gim, '$1***REDACTED***')
    .replace(/((?:["']?)(?:set-)?cookie["']?\s*[:=]\s*["'])([^"'\r\n]+)(["'])/gi, '$1***REDACTED***$3')
    .replace(/(\b(?:set-)?cookie\s*[:=]\s*)([^\r\n]+)/gi, '$1***REDACTED***')
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '***REDACTED***')
    .replace(/\b(?:sk-(?:proj-|ant-api\d*-|live-|test-|svcacct-|admin-)?|pk_(?:live|test)_|rk_(?:live|test)_)[A-Za-z0-9_-]{16,}\b/g, '***REDACTED***')
    .replace(/\bAIza[0-9A-Za-z_-]{20,}\b/g, '***REDACTED***')
    .replace(/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, '***REDACTED***')
    .replace(/\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, '***REDACTED***')
    .replace(/\bglpat-[A-Za-z0-9_-]{16,}\b/g, '***REDACTED***')
    .replace(/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, '***REDACTED***')
    .replace(/\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/g, '***REDACTED***')
    .replace(/\b(?:hf|gsk|npm)_[A-Za-z0-9]{20,}\b/g, '***REDACTED***')
    .replace(/\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g, '***REDACTED***')
    .replace(/\bpypi-[A-Za-z0-9_-]{20,}\b/g, '***REDACTED***')
    .replace(browserQuotedSecretPattern, '$1$2***REDACTED***$4')
    .replace(browserUnquotedSecretPattern, '$1***REDACTED***');
}

type BrowserAnalysis = {
  title: string;
  summary: string;
  steps: string[];
  evidence: string[];
  kind: 'issue' | 'ok' | 'info';
};

type JsonRecord = Record<string, unknown>;

type SiteHealthCheck = {
  name: string;
  ok: boolean;
  detail: string;
};

const browserSampleReport = `{
  "ok": false,
  "checks": {
    "ok": false,
    "failed_stage": "tcp",
    "error": "TCP connection refused on 203.0.113.10:443.",
    "tcp": { "ok": false, "port": 443, "error": "Connection refused" },
    "http": null
  },
  "log": null
}`;

function isJsonRecord(value: unknown): value is JsonRecord {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function getString(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

function httpAdvice(status: number): Pick<BrowserAnalysis, 'title' | 'summary' | 'steps'> {
  if (status === 401 || status === 403) {
    return {
      title: `HTTP ${status}: access was not authorized`,
      summary: 'The server responded, but credentials or permissions were rejected.',
      steps: ['Check the endpoint and account permissions.', 'Do not paste passwords or API keys into a public report.'],
    };
  }
  if (status === 404) {
    return {
      title: 'HTTP 404: endpoint was not found',
      summary: 'The host responded, but the requested path or route was not found.',
      steps: ['Check the URL path and trailing slash.', 'Confirm that the service exposes this route.'],
    };
  }
  if (status === 429) {
    return {
      title: 'HTTP 429: request was rate limited',
      summary: 'The service is temporarily limiting requests.',
      steps: ['Wait before retrying.', 'Check the service rate-limit policy and request volume.'],
    };
  }
  if (status >= 500) {
    return {
      title: `HTTP ${status}: server-side failure`,
      summary: 'The server or an upstream proxy returned an error.',
      steps: ['Check the application and reverse-proxy health.', 'Review server logs around the request time.'],
    };
  }
  return {
    title: `HTTP ${status}: request did not succeed`,
    summary: 'The server responded with a status that DevCheck treats as a failed check.',
    steps: ['Confirm the expected URL, method, and server response.', 'Check service logs for details at the request time.'],
  };
}

function analyzeLogLines(lines: string[]): BrowserAnalysis {
  const matchedErrors = lines.filter(line => browserErrorPattern.test(line));
  const relevantLines = matchedErrors.length > 0 ? matchedErrors : lines;
  const evidence = relevantLines.slice(-5).map(line => redactBrowserSecrets(line));
  const joined = evidence.join('\n');
  const lower = joined.toLowerCase();
  const statusMatch = joined.match(/\bHTTP(?:\s+GET)?\s*(?:returned\s*)?(?:status\s*)?([45]\d\d)\b|\bstatus\s+([45]\d\d)\b/i);
  const status = Number(statusMatch?.[1] || statusMatch?.[2]);

  if (matchedErrors.length === 0) {
    return {
      title: 'No error keywords found',
      summary: 'The recent log lines do not show a recognized failure.',
      steps: ['If the problem persists, run DevCheck against the target and paste its --json report.', 'Check application logs at the time the problem occurred.'],
      evidence,
      kind: 'ok',
    };
  }
  if (statusMatch && Number.isFinite(status)) {
    return {...httpAdvice(status), evidence, kind: 'issue'};
  }
  if (/nxdomain|name resolution|dns resolution|unknown host|getaddrinfo/i.test(joined)) {
    return {
      title: 'Name resolution problem',
      summary: 'The hostname could not be translated to an IP address.',
      steps: ['Check the hostname spelling.', 'Check DNS/VPN settings or try an approved resolver diagnostic such as nslookup.'],
      evidence,
      kind: 'issue',
    };
  }
  if (/connection refused|tcp connection.*failed/i.test(joined)) {
    return {
      title: 'TCP connection was refused',
      summary: 'The host was found, but the requested port did not accept the connection.',
      steps: ['Confirm the service is running and listening on the reported port.', 'Check firewall or network policy without disabling protections.'],
      evidence,
      kind: 'issue',
    };
  }
  if (/timed?\s*out|timeout/i.test(lower)) {
    return {
      title: 'A request timed out',
      summary: 'The service did not respond within the configured time.',
      steps: ['Check connectivity and whether the service is healthy.', 'Retry with a reasonable higher CLI timeout if the service is known to be slow.'],
      evidence,
      kind: 'issue',
    };
  }
  if (/ssl|tls|certificate/i.test(lower)) {
    return {
      title: 'TLS or certificate error',
      summary: 'The secure connection could not be verified or established.',
      steps: ['Check certificate validity, hostname matching, and system clock.', 'Do not disable certificate verification as a workaround.'],
      evidence,
      kind: 'issue',
    };
  }
  if (/permission denied|access denied|file not found|no such file|not a directory/i.test(lower)) {
    return {
      title: 'Local file or permission problem',
      summary: 'The log path may be incorrect, unreadable, or not a regular file.',
      steps: ['Confirm the file path and that the file exists.', 'Check read permissions and select the log file itself, not a folder.'],
      evidence,
      kind: 'issue',
    };
  }
  return {
    title: 'Log errors found',
    summary: 'The log has error lines, but this helper could not match them to a specific cause.',
    steps: ['Review the surrounding lines and timestamp.', 'Run DevCheck with --json and paste the redacted report here for stage-specific guidance.'],
    evidence,
    kind: 'info',
  };
}

function analyzeDevCheckJson(value: unknown): BrowserAnalysis[] | null {
  if (!isJsonRecord(value) || (!('checks' in value) && !('log' in value))) return null;

  const analyses: BrowserAnalysis[] = [];
  const checks = isJsonRecord(value.checks) ? value.checks : null;
  if (checks?.ok === false) {
    const stage = getString(checks.failed_stage);
    const error = redactBrowserSecrets(getString(checks.error));
    const http = isJsonRecord(checks.http) ? checks.http : null;
    const status = typeof http?.status === 'number' ? http.status : null;

    if (stage === 'http' && status !== null) {
      analyses.push({...httpAdvice(status), evidence: error ? [error] : [], kind: 'issue'});
    } else if (stage === 'normalize') {
      analyses.push({
        title: 'Target URL could not be parsed',
        summary: error || 'The target URL is not in a supported format.',
        steps: ['Use an http:// or https:// URL.', 'Remove spaces and confirm any port is between 1 and 65535.'],
        evidence: error ? [error] : [],
        kind: 'issue',
      });
    } else if (stage === 'dns') {
      analyses.push({
        title: 'DNS lookup failed',
        summary: error || 'The hostname could not be resolved.',
        steps: ['Check the hostname spelling.', 'Check DNS, VPN, and network connectivity; retry when the resolver is available.'],
        evidence: error ? [error] : [],
        kind: 'issue',
      });
    } else if (stage === 'tcp') {
      analyses.push({
        title: 'TCP connection failed',
        summary: error || 'The target did not accept a connection on the selected port.',
        steps: ['Confirm the service is running and listening on the reported port.', 'Check firewall or network policy without disabling protections.'],
        evidence: error ? [error] : [],
        kind: 'issue',
      });
    } else if (stage === 'http') {
      analyses.push({
        title: 'HTTP request failed',
        summary: error || 'The HTTP request did not succeed.',
        steps: ['Check the endpoint path and service health.', 'Review the server or proxy logs around the request time.'],
        evidence: error ? [error] : [],
        kind: 'issue',
      });
    } else {
      analyses.push({
        title: 'Diagnostic check failed',
        summary: error || 'DevCheck reported a failure without a recognized stage.',
        steps: ['Review the redacted report details.', 'Retry with the target and timeout you expect.'],
        evidence: error ? [error] : [],
        kind: 'issue',
      });
    }
  }

  const log = isJsonRecord(value.log) ? value.log : null;
  if (log?.ok === false) {
    const error = redactBrowserSecrets(getString(log.error));
    analyses.push({
      title: 'DevCheck could not read the log',
      summary: error || 'The selected log file could not be read.',
      steps: ['Check that the path exists and points to a file.', 'Check read permissions and retry with a text log.'],
      evidence: error ? [error] : [],
      kind: 'issue',
    });
  } else if (log?.ok === true) {
    const lines = Array.isArray(log.lines) ? log.lines.filter((line): line is string => typeof line === 'string') : [];
    if (lines.length > 0) analyses.push(analyzeLogLines(lines));
  }

  if (analyses.length > 0) return analyses;
  return [{
    title: value.ok === true ? 'No failure reported' : 'Report loaded',
    summary: value.ok === true
      ? 'DevCheck reports that the requested checks completed successfully.'
      : 'The report contains no recognized failed check or unreadable log.',
    steps: ['If the issue persists, rerun DevCheck for the same target and paste the latest --json report.'],
    evidence: [],
    kind: value.ok === true ? 'ok' : 'info',
  }];
}

function analyzeBrowserInput(input: string): BrowserAnalysis[] {
  const trimmed = input.trim();
  if (!trimmed) {
    return [{
      title: 'No diagnostic data',
      summary: 'Paste a DevCheck --json report or log text first.',
      steps: ['Run devcheck <target> --json or choose a local text log.'],
      evidence: [],
      kind: 'info',
    }];
  }
  if (trimmed.length > browserLogMaxChars) {
    return [{
      title: 'Input exceeds the size limit',
      summary: 'The browser helper accepts up to 1 MB of text at a time.',
      steps: ['Trim the input to the relevant recent log lines and try again.'],
      evidence: [],
      kind: 'issue',
    }];
  }

  if (trimmed.startsWith('{')) {
    try {
      const parsed: unknown = JSON.parse(redactBrowserSecrets(trimmed));
      const analyses = analyzeDevCheckJson(parsed);
      return analyses || [{
        title: 'JSON is not a DevCheck report',
        summary: 'The JSON is valid, but it does not contain DevCheck checks/log fields.',
        steps: ['Paste the complete output from devcheck <target> --json.'],
        evidence: [],
        kind: 'info',
      }];
    } catch (error) {
      return [{
        title: 'Could not parse JSON report',
        summary: error instanceof SyntaxError ? 'The JSON is incomplete or invalid.' : 'The report could not be parsed.',
        steps: ['Copy the complete CLI output, including the opening and closing braces, then try again.'],
        evidence: [],
        kind: 'issue',
      }];
    }
  }

  const lines = trimmed.split(/\r?\n/).filter(line => line.trim());
  const recent = lines.slice(-200);
  const errors = recent.filter(line => browserErrorPattern.test(line));
  return [analyzeLogLines(errors.length ? errors.slice(-50) : recent.slice(-50))];
}

const installCommands: Record<InstallPlatform, string> = {
  windows: `py -m venv .venv
.\\.venv\\Scripts\\python.exe -m pip install https://github.com/universalvish/devcheck/archive/refs/heads/main.zip
.\\.venv\\Scripts\\python.exe -m devcheck --help`,
  unix: `python3 -m venv .venv
.venv/bin/python -m pip install https://github.com/universalvish/devcheck/archive/refs/heads/main.zip
.venv/bin/python -m devcheck --help`,
};

const extractedInstallCommands: Record<InstallPlatform, string> = {
  windows: `py -m venv .venv
.\\.venv\\Scripts\\python.exe -m pip install .
.\\.venv\\Scripts\\python.exe -m devcheck --help`,
  unix: `python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/python -m devcheck --help`,
};

const trialCommands: Record<InstallPlatform, string> = {
  windows: `@('INFO startup complete', 'ERROR api_key=sk-demo-123456 password=samplepass') | Set-Content devcheck-demo.log
.\\.venv\\Scripts\\python.exe -m devcheck --log devcheck-demo.log --json
Remove-Item devcheck-demo.log
.\\.venv\\Scripts\\python.exe -m devcheck example.com --timeout 5`,
  unix: `printf '%s\\n' 'INFO startup complete' 'ERROR api_key=sk-demo-123456 password=samplepass' > devcheck-demo.log
.venv/bin/python -m devcheck --log devcheck-demo.log --json
rm devcheck-demo.log
.venv/bin/python -m devcheck example.com --timeout 5`,
};

const repositoryUrl = 'https://github.com/universalvish/devcheck';
const downloadUrl = `${repositoryUrl}/archive/refs/heads/main.zip`;

function App() {
  const [platform, setPlatform] = useState<InstallPlatform>(
    /windows/i.test(navigator.userAgent) ? 'windows' : 'unix',
  );
  const [copyMessage, setCopyMessage] = useState('');
  const [browserLogInput, setBrowserLogInput] = useState(browserSampleLog);
  const [browserAnalyses, setBrowserAnalyses] = useState<BrowserAnalysis[] | null>(null);
  const [browserLogNotice, setBrowserLogNotice] = useState('');
  const [browserLogError, setBrowserLogError] = useState('');
  const [siteHealthChecks, setSiteHealthChecks] = useState<SiteHealthCheck[] | null>(null);
  const [siteHealthLoading, setSiteHealthLoading] = useState(false);

  async function copyInstallCommand() {
    try {
      await navigator.clipboard.writeText(installCommands[platform]);
      setCopyMessage('Copied');
    } catch {
      setCopyMessage('Clipboard unavailable - select and copy the commands.');
    }

    window.setTimeout(() => setCopyMessage(''), 2600);
  }

  function runTroubleshootingHelper() {
    setBrowserLogError('');
    setBrowserLogNotice('');
    setBrowserAnalyses(analyzeBrowserInput(browserLogInput));
  }

  async function runSiteHealthCheck() {
    setSiteHealthLoading(true);
    setSiteHealthChecks(null);
    const siteUrl = new URL(import.meta.env.BASE_URL, window.location.origin);
    const resources = [
      {name: 'Website page', url: siteUrl},
      {name: 'DevCheck logo asset', url: new URL('devcheck-logo.svg', siteUrl)},
    ];

    const checks = await Promise.all(resources.map(async resource => {
      const controller = new AbortController();
      const timeoutId = window.setTimeout(() => controller.abort(), 5000);
      try {
        const response = await fetch(resource.url, {
          cache: 'no-store',
          credentials: 'omit',
          mode: 'same-origin',
          redirect: 'error',
          signal: controller.signal,
        });
        return {
          name: resource.name,
          ok: response.ok,
          detail: response.ok ? `HTTP ${response.status}` : `HTTP ${response.status} response`,
        };
      } catch (error) {
        return {
          name: resource.name,
          ok: false,
          detail: controller.signal.aborted
            ? 'Request timed out after 5 seconds.'
            : error instanceof Error ? error.message : String(error),
        };
      } finally {
        window.clearTimeout(timeoutId);
      }
    }));

    setSiteHealthChecks(checks);
    setSiteHealthLoading(false);
  }

  async function loadBrowserLogFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;

    setBrowserLogError('');
    setBrowserAnalyses(null);
    setBrowserLogNotice('');
    if (file.size > browserLogMaxChars) {
      setBrowserLogError('Choose a log file smaller than 1 MB for this browser demo.');
      event.target.value = '';
      return;
    }

    try {
      setBrowserLogInput(await file.text());
      setBrowserLogNotice(`Loaded ${file.name} locally. The file was not uploaded.`);
    } catch (error) {
      setBrowserLogError(`Could not read the selected file: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  return (
    <div className="site-shell">
      <header className="site-header">
        <a className="brand" href="#top" aria-label="DevCheck home">
          <img className="brand-mark" src={`${import.meta.env.BASE_URL}devcheck-logo.svg`} alt="" />
          <span>DEVCHECK<span className="brand-period">.</span></span>
        </a>
        <nav className="header-nav" aria-label="Main navigation">
          <a href="#features">What it does</a>
          <a href="#workflow">Flow</a>
          <a href="#try-it">Try it</a>
          <a href="#browser-tool">Web trial</a>
          <a href="#install">Install</a>
          <a className="github-link" href={repositoryUrl} target="_blank" rel="noreferrer">
            GitHub <span aria-hidden="true">↗</span>
          </a>
        </nav>
      </header>

      <main id="top">
        <section className="hero section-wrap">
          <div className="hero-copy">
            <p className="eyebrow"><span className="status-dot" /> OPEN-SOURCE CLI · PYTHON 3.10+</p>
            <h1>Find the fault.<br /><span>Skip the guesswork.</span></h1>
            <p className="hero-description">
              A small, local-first diagnostic tool for network checks and log files.
              Clear results in your terminal, with no API key needed for the essentials.
            </p>
            <div className="hero-actions">
              <a className="button button-primary" href="#install">Install DevCheck <span aria-hidden="true">↓</span></a>
              <a className="button button-secondary" href={downloadUrl} target="_blank" rel="noreferrer">
                Download full ZIP <span aria-hidden="true">↓</span>
              </a>
              <a className="button button-secondary" href={repositoryUrl} target="_blank" rel="noreferrer">
                View source <span aria-hidden="true">↗</span>
              </a>
            </div>
            <p className="hero-footnote">Free and open source · Python standard library for core checks</p>
          </div>

          <div className="terminal-card" aria-label="DevCheck workflow illustration">
            <div className="terminal-top">
              <div className="window-dots" aria-hidden="true"><i /><i /><i /></div>
              <span>TERMINAL / DIAGNOSTICS</span>
              <span className="terminal-version">v1.2</span>
            </div>
            <div className="terminal-body">
              <p className="terminal-command"><span>$</span> devcheck example.com</p>
              <div className="check-list">
                <div><span className="check-number">01</span><span className="check-name">DNS resolution</span><span className="check-state">LOOKUP</span></div>
                <div><span className="check-number">02</span><span className="check-name">TCP connection</span><span className="check-state">CONNECT</span></div>
                <div><span className="check-number">03</span><span className="check-name">HTTP response</span><span className="check-state">REQUEST</span></div>
              </div>
              <div className="terminal-footer"><span className="terminal-cursor" /> One step at a time. Useful details when it fails.</div>
            </div>
          </div>
        </section>

        <section className="trust-strip" aria-label="Project highlights">
          <div><span className="trust-symbol">01</span><span>Runs locally</span></div>
          <div><span className="trust-symbol">02</span><span>No runtime dependencies</span></div>
          <div><span className="trust-symbol">03</span><span>Secrets redacted by default</span></div>
          <div><span className="trust-symbol">04</span><span>AI help is optional</span></div>
        </section>

        <section className="features section-wrap" id="features">
          <div className="section-heading">
            <p className="eyebrow">A PRACTICAL TOOLKIT</p>
            <h2>Small tool. <span>Useful signals.</span></h2>
            <p>Run a check, understand what failed, and keep sensitive data out of the report.</p>
          </div>
          <div className="feature-grid">
            <article className="feature-card">
              <span className="feature-index">01 / NETWORK</span>
              <h3>Trace the connection</h3>
              <p>Check DNS, TCP, then HTTP in sequence. A failed stage stops the run and points to where to look.</p>
              <code>devcheck example.com</code>
            </article>
            <article className="feature-card">
              <span className="feature-index">02 / LOGS</span>
              <h3>Inspect logs locally</h3>
              <p>Read a bounded tail of a log file, surface recent errors, and redact sensitive values before display.</p>
              <code>devcheck --log app.log</code>
            </article>
            <article className="feature-card">
              <span className="feature-index">03 / OPTIONAL AI</span>
              <h3>Ask for an explanation</h3>
              <p>Bring your own provider if you want AI assistance. Each request asks for your approval first.</p>
              <code>devcheck --explain</code>
            </article>
          </div>
        </section>

        <section className="architecture-section section-wrap" id="workflow">
          <div className="section-heading">
            <p className="eyebrow">SOFTWARE FLOW &amp; ARCHITECTURE</p>
            <h2>How DevCheck <span>works.</span></h2>
            <p>Local diagnostics first. Redacted reporting by default. Optional AI only after your approval.</p>
          </div>
          <div className="architecture-grid" aria-label="DevCheck execution flow">
            <article className="architecture-card">
              <span className="architecture-index">01 / INPUT</span>
              <h3>CLI &amp; configuration</h3>
              <p><code>cli.py</code> parses a target, optional <code>--log</code>, output mode, and timeout.</p>
              <pre><code>devcheck example.com{'\n'}  --log app.log</code></pre>
              <span className="architecture-module">cli.py</span>
            </article>
            <article className="architecture-card">
              <span className="architecture-index">02 / CHECKS</span>
              <h3>Network &amp; local logs</h3>
              <div className="architecture-sequence"><span>DNS</span><b>→</b><span>TCP</span><b>→</b><span>HTTP GET</span></div>
              <p>Network checks stop at the first failure. Log files are read locally and filtered for recent errors.</p>
              <span className="architecture-module">core_checks.py</span>
              <span className="architecture-module">log_reader.py</span>
            </article>
            <article className="architecture-card">
              <span className="architecture-index">03 / SAFE REPORT</span>
              <h3>Redact &amp; format</h3>
              <p>Sensitive values are masked before terminal or JSON output, and before any optional AI request.</p>
              <pre><code>api_key=***REDACTED***</code></pre>
              <span className="architecture-module">security.py</span>
              <span className="architecture-module">reporting.py</span>
            </article>
            <article className="architecture-card architecture-card-ai">
              <span className="architecture-index">04 / OPTIONAL AI</span>
              <h3>Ask before sending</h3>
              <p><code>--explain</code> and <code>--chat</code> use your BYOK settings. Each request waits for explicit approval.</p>
              <div className="architecture-permission"><span>Permission</span><b>→</b><span>Action</span><b>→</b><span>Result</span></div>
              <span className="architecture-module">ai_assistant.py</span>
            </article>
          </div>
          <p className="architecture-privacy">
            Network checks contact the target you specify. Logs are processed locally.
            A BYOK request sends redacted diagnostic context to your configured AI endpoint only after approval.
          </p>
        </section>

        <section className="learning-section section-wrap" id="try-it">
          <div className="learning-copy">
            <p className="eyebrow">LEARN BY DOING</p>
            <h2>Understand each step.<br /><span>Try it on your machine.</span></h2>
            <p>
              DevCheck is for learning and practicing practical diagnostics. See how DNS,
              TCP, and HTTP checks fit together, or inspect a local log and see sensitive
              values redacted. The local log trial does not contact an external service.
            </p>
            <ol className="learning-steps">
              <li><span>01</span><strong>DNS</strong><small>Resolve the host name.</small></li>
              <li><span>02</span><strong>TCP</strong><small>Test the selected port.</small></li>
              <li><span>03</span><strong>HTTP GET</strong><small>Read the response status.</small></li>
            </ol>
          </div>
          <div className="trial-panel">
            <div className="trial-panel-heading">
              <div>
                <span className="panel-kicker">QUICK TRIAL · {platform === 'windows' ? 'POWERSHELL' : 'TERMINAL'}</span>
                <h3>Try the installed tool</h3>
              </div>
              <span className="safe-label"><span /> LOCAL FIRST</span>
            </div>
            <pre><code>{trialCommands[platform]}</code></pre>
            <p>
              The temporary sample log runs locally and shows automatic
              <code> ***REDACTED***</code> masking. The <code>example.com</code> check
              needs an internet connection; it does not require an API key.
            </p>
          </div>
        </section>

        <section className="browser-tool-section section-wrap" id="browser-tool">
          <div className="browser-tool-copy">
            <p className="eyebrow">ONLINE TROUBLESHOOTING HELPER</p>
            <h2>Find the cause.<br /><span>Get a safe next step.</span></h2>
            <p>
              Paste a DevCheck <code>--json</code> report or a log, then get likely causes
              and practical next steps. You can also choose a local text or JSON file.
            </p>
            <p className="browser-tool-limitation">
              Analysis stays in this browser; no report is uploaded. To run real DNS,
              TCP, and HTTP checks, use the CLI and paste its redacted JSON output here.
            </p>
          </div>
          <div className="browser-tool-card">
            <label className="browser-log-label" htmlFor="browser-log-input">DevCheck JSON report or log text</label>
            <textarea
              id="browser-log-input"
              value={browserLogInput}
              maxLength={browserLogMaxChars}
              onChange={event => {
                setBrowserLogInput(event.target.value);
                setBrowserAnalyses(null);
                setBrowserLogNotice('');
              }}
              spellCheck={false}
            />
            <div className="browser-tool-controls">
              <label className="file-picker">
                Choose local log
                <input type="file" accept=".log,.txt,.json,application/json,text/plain" onChange={event => void loadBrowserLogFile(event)} />
              </label>
              <button className="button button-primary" type="button" onClick={runTroubleshootingHelper}>Analyze locally</button>
              <button
                className="button button-secondary"
                type="button"
                onClick={() => {
                  setBrowserLogInput(browserSampleReport);
                  setBrowserAnalyses(null);
                  setBrowserLogError('');
                  setBrowserLogNotice('Loaded a sample TCP-failure report. No network request was made.');
                }}
              >
                Try sample report
              </button>
              <button
                className="button button-secondary"
                type="button"
                onClick={() => {
                  setBrowserLogInput(browserSampleLog);
                  setBrowserAnalyses(null);
                  setBrowserLogNotice('');
                  setBrowserLogError('');
                }}
              >
                Reset sample
              </button>
            </div>
            <p className="browser-tool-privacy">Local-only analysis · 1 MB maximum · No API key · No server request</p>
            {browserLogError && <p className="browser-tool-error" role="alert">{browserLogError}</p>}
            {browserLogNotice && <p className="browser-tool-status" aria-live="polite">{browserLogNotice}</p>}
            {browserAnalyses && (
              <div className="troubleshooting-results" aria-live="polite">
                {browserAnalyses.map((analysis, index) => (
                  <article className={`troubleshooting-result result-${analysis.kind}`} key={`${analysis.title}-${index}`}>
                    <span className="diagnosis-label">{analysis.kind === 'issue' ? 'POSSIBLE ISSUE' : analysis.kind === 'ok' ? 'CHECK PASSED' : 'ANALYSIS'}</span>
                    <h3>{analysis.title}</h3>
                    <p>{analysis.summary}</p>
                    <ol>
                      {analysis.steps.map(step => <li key={step}>{step}</li>)}
                    </ol>
                    {analysis.evidence.length > 0 && (
                      <pre className="browser-log-output"><code>{analysis.evidence.join('\n')}</code></pre>
                    )}
                  </article>
                ))}
              </div>
            )}
            <section className="site-health-panel" aria-labelledby="site-health-heading">
              <div>
                <h3 id="site-health-heading">Check this website</h3>
                <p>Tests only this site and its logo asset. No shell commands, uploads, or external targets.</p>
              </div>
              <button
                className="button button-secondary"
                type="button"
                onClick={() => void runSiteHealthCheck()}
                disabled={siteHealthLoading}
              >
                {siteHealthLoading ? 'Checking…' : 'Run site check'}
              </button>
              {siteHealthChecks && (
                <ul className="site-health-results" aria-live="polite">
                  {siteHealthChecks.map(check => (
                    <li className={check.ok ? 'site-health-ok' : 'site-health-fail'} key={check.name}>
                      <strong>{check.ok ? 'PASS' : 'CHECK'}</strong>
                      <span>{check.name}: {check.detail}</span>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </div>
        </section>

        <section className="install-section" id="install">
          <div className="install-layout section-wrap">
            <div className="install-copy">
              <p className="eyebrow">GET STARTED</p>
              <h2>Ready in a<br /><span>few commands.</span></h2>
              <p>Install the complete DevCheck Python package from GitHub into an isolated environment. No Git client or API key is required.</p>
              <div className="requirements">
                <span className="requirements-mark" aria-hidden="true">✓</span>
                <div><strong>Python 3.10 or newer</strong><small>Core diagnostics use Python's standard library.</small></div>
              </div>
              <a className="text-link" href={`${repositoryUrl}#readme`} target="_blank" rel="noreferrer">
                Read the full guide <span aria-hidden="true">↗</span>
              </a>
            </div>

            <div className="install-panel">
              <div className="install-panel-heading">
                <div>
                  <span className="panel-kicker">INSTALLATION</span>
                  <h3>Choose your system</h3>
                </div>
                <span className="safe-label"><span /> SAFE BY DEFAULT</span>
              </div>
              <div className="platform-tabs" role="tablist" aria-label="Choose operating system">
                <button
                  type="button"
                  role="tab"
                  aria-selected={platform === 'windows'}
                  className={platform === 'windows' ? 'platform-tab active' : 'platform-tab'}
                  onClick={() => { setPlatform('windows'); setCopyMessage(''); }}
                >
                  Windows
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={platform === 'unix'}
                  className={platform === 'unix' ? 'platform-tab active' : 'platform-tab'}
                  onClick={() => { setPlatform('unix'); setCopyMessage(''); }}
                >
                  macOS / Linux
                </button>
              </div>
              <div className="command-box" role="tabpanel">
                <pre><code>{installCommands[platform]}</code></pre>
                <button className="copy-button" type="button" onClick={() => void copyInstallCommand()}>
                  {copyMessage || 'Copy commands'}
                </button>
              </div>
              <p className="install-note">The virtual environment keeps DevCheck separate from your system Python. Activate it later to use <code>devcheck</code> directly.</p>
              <p className="download-note">The complete ZIP contains the Python package and install metadata. It does not bundle a standalone .exe; Python 3.10+ is required.</p>
              <details className="download-details">
                <summary>Installing from a downloaded ZIP</summary>
                <p>Extract the ZIP, open a terminal in the project folder, and run:</p>
                <pre><code>{extractedInstallCommands[platform]}</code></pre>
              </details>
              <a className="repo-note" href={repositoryUrl} target="_blank" rel="noreferrer">
                <span aria-hidden="true">⌘</span> Source code and releases on GitHub <span aria-hidden="true">↗</span>
              </a>
              <a className="repo-note download-link" href={downloadUrl} target="_blank" rel="noreferrer">
                <span aria-hidden="true">↓</span> Download complete DevCheck ZIP <span aria-hidden="true">↗</span>
              </a>
            </div>
          </div>
        </section>

        <section className="privacy-section section-wrap">
          <div className="privacy-icon" aria-hidden="true">✓</div>
          <div>
            <p className="eyebrow">YOUR MACHINE, YOUR CHOICE</p>
            <h2>Local first. <span>AI by permission.</span></h2>
            <p>Network checks and log inspection run on your machine. AI features are optional, require your own provider settings, and wait for explicit approval before a request.</p>
          </div>
          <a className="button button-secondary" href={`${repositoryUrl}#security--authorized-use-rules`} target="_blank" rel="noreferrer">
            Security details <span aria-hidden="true">↗</span>
          </a>
        </section>
      </main>

      <footer className="site-footer">
        <a className="brand" href="#top">
          <img className="brand-mark" src={`${import.meta.env.BASE_URL}devcheck-logo.svg`} alt="" />
          <span>DEVCHECK<span className="brand-period">.</span></span>
        </a>
        <span>Clear diagnostics. No unnecessary noise.</span>
        <a href={repositoryUrl} target="_blank" rel="noreferrer">Open source on GitHub <span aria-hidden="true">↗</span></a>
      </footer>
    </div>
  );
}

export default App;
