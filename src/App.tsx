import {useState} from 'react';

type InstallPlatform = 'windows' | 'unix';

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

  async function copyInstallCommand() {
    try {
      await navigator.clipboard.writeText(installCommands[platform]);
      setCopyMessage('Copied');
    } catch {
      setCopyMessage('Clipboard unavailable - select and copy the commands.');
    }

    window.setTimeout(() => setCopyMessage(''), 2600);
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
          <a href="#try-it">Try it</a>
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
