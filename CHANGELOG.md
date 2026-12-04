# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-11-26

### Added

- **Core Engine**: Zero-privilege active defense daemon with canary tripwire monitoring
- **Canary Deployer**: Deploys synthetic AWS credentials, Chrome cookies (SQLite), `.env` files, and system config tripwires
- **Platform Adapters**: Linux (`/proc` fd scanning + SIGSTOP), macOS (psutil + SIGSTOP), Windows (Restart Manager + NtSuspendProcess)
- **Forensics Extractor**: Bounded memory dumping (2MB limit), process lineage extraction, network socket snapshot, regex-based URL/IP/base64 extraction
- **Threat Mitigator**: Race-condition-safe process freezing with self-harm prevention, ownership verification, and async locking
- **Canary Monitor**: 10ms async polling loop with debouncing for sub-200ms detection latency
- **Slack Notifier**: Async Block Kit webhook integration for incident alerts
- **CLI**: `init`, `run`, `list-canaries`, `clean`, `dashboard` (`--system-proxy`), `connect-proxy` (`--yes`), `unproxy`, `protect-chrome`, `protect-firefox`, and `doctor` commands via Typer
- **OS System Proxy, Firefox & Permissions (`src/deceptenv/platform/proxy_config.py`, `web.py`, `dashboard.html`)**: Added `NetworkSecurityPermissions` first-run consent gating (`POST /api/permissions` + dashboard setup modal & Offline/Local-Only mode), full **Firefox** isolated proxy launch (`-no-remote -profile` + `0o600` `user.js` with `network.trr.mode=5`), `SystemProxyManager` (macOS `networksetup`/`scutil`/`launchctl` with `-60008` `AuthorizationCreate` sandbox detection & backup/restore, Windows `HKCU Internet Settings`, Linux GNOME `gsettings`), isolated Chrome/Brave/Edge `--proxy-server` + `--user-data-dir` launch, dynamic `/proxy.pac`, `POST /api/proxy/system`, `POST /api/browser/launch`, live per-rule `🧪 Verify Block` probing, periodic DNS A/AAAA IP refresh (`BlockerManager.refresh_stopped_ips()`), and consecutive `PROXY_BLOCKER` incident deduplication
- **Web Dashboard & Assets (`src/deceptenv/assets/`, `web.py`)**: Extracted embedded HTML/CSS/JS frontend into packaged `deceptenv.assets`, eliminated `innerHTML` DOM sinks via safe `createElement`/`textContent`/`replaceChildren()`, added unauthenticated `/healthz` liveness probe, slowloris client socket timeouts (`10s`), `Sec-Fetch-Site` + `Content-Type` CSRF enforcement, thread-safe config/adapter caches, off-loop async socket polling via `asyncio.to_thread`, and graceful `SIGTERM` teardown
- **Website Privacy Inspector & Filter Proxy (`privacy_inspector.py`, `proxy_blocker.py`)**: Added SSRF-safe website/URL/codebase tracker inspector, interactive Ask-Before-Stop vs Auto-Blocker rules, IP-pinned HTTP(S) fetching (`_PinnedHTTPConnection`/`_PinnedHTTPSConnection`) eliminating DNS-rebinding TOCTOU, and `FilterProxyController` (`127.0.0.1:8888`) with `300s` relay timeout, `512` concurrent connection slots, loopback/private upstream SSRF guards, CRLF injection rejection, and `1..65535` port bounds
- **Architecture, CLI & Packaging**: Consolidated `get_target_canary_paths()` and Tier 2 attribution into `PlatformAdapter`, unified canary deploy/discover/clean helpers in `canary/deployer.py`, added CLI `--version`/`-V` and `--port`/`--proxy-port` flags with non-zero `init` error exit codes, added `SECURITY.md`, removed permissive `ruff` lint ignores (`S110`, `S310`, `E402`, `F841`), raised CI coverage threshold to `75%`, and verified packaged wheel assets + `/healthz` Docker probe
- **Security Scanning & Unit Tests (`scanner.py`, `tests/unit/test_proxy_blocker.py`, `tests/unit/test_proxy_config.py`)**: Added 16-check real-time protection posture audit (`_scan_canaries`, `_scan_engine`, `_scan_website_protections` with `web_system_proxy` `-60008` awareness, `_scan_workspace_hygiene`) and expanded test suite to `119 passed` (`77.20%` coverage)
- **Verification Proof**: Added `VERIFICATION_PROOF.md` and sandboxed attacker neutralization + forensic capture E2E test in `tests/simulation/test_e2e.py`
- **Packaging**: Declared MIT license metadata (`license = { file = "LICENSE" }`), PyPI classifiers (`3.9`–`3.13`), project URLs, and wheel/sdist targets in `pyproject.toml`

### Fixed

- **APFS / relatime Continuous Detection (`deployer.py`, `monitor.py`)**: Armed canary timestamps (`st_atime < st_mtime`) upon deployment, monitor startup, and post-event re-arming with nanosecond `st_atime_ns`/`st_mtime_ns` tracking so real unmodified reads (even consecutive reads) always advance `st_atime` cleanly; tracked active callback tasks and dynamically synced registered paths
- **Symlink & SQLite Creation Prevention (`deployer.py`)**: Explicitly rejected symlink targets (`SecurityBoundaryViolation`) and used private `0o600` temp file + `os.replace()` for `deploy_chrome_cookies()`
- **Self-Harm & Python 3.9 Lock Safety (`mitigator.py`, `base.py`, `darwin.py`, `linux.py`, `windows.py`)**: Guarded full ancestor lineage against self-freeze, lazily initialized `asyncio.Lock` for Python 3.9 sync safety, added cycle protection to `get_process_lineage()`, and excluded `STATUS_STOPPED`/`STATUS_ZOMBIE` + ancestors from Tier 2 attribution
- **Forensic URL & Memory Region Extraction (`forensics.py`)**: Expanded `URL_REGEX` to retain full path/port/query parameters, skipped special kernel pages (`[vvar]`, `[vdso]`, `[vsyscall]`), and handled memory read errors per region instead of aborting the dump
- **Config, Web & CLI Lifecycle (`config.py`, `web.py`, `cli.py`)**: Enforced full HTTPS+host URL parsing on `slack_webhook_url`, ensured simulation subprocess teardown in `finally:` on web errors, checked auth in `do_HEAD`, registered `/api/init` paths, warmed `psutil.cpu_percent`, and cancelled/awaited tasks cleanly in `async_run()`

### Security

- Dashboard API endpoints enforce timing-safe (`secrets.compare_digest`) Bearer token authentication for both `config.dashboard_auth_token` and `DECEPTENV_DASHBOARD_TOKEN`, with browser UI session prompt support
- Platform adapters (`DarwinAdapter`, `LinuxAdapter`, `WindowsAdapter`), CLI, and Web Dashboard consistently honor `base_dir` fallback paths when `~/.aws` or `~/Library/Preferences` deny access
- Removed legacy tracked scratch artifacts (`scratch/*`, `test_atime.txt`, `test_file.txt`) from git tracking
- HMAC signing keys are now persistent per-deployment (not ephemeral per-call)
- All dynamic HTML values sanitized via `escapeHtml()` to prevent XSS
- Temporary simulation scripts use `NamedTemporaryFile` with cleanup to prevent predictable path attacks
- Comprehensive `try/except OSError` wrapping for all filesystem operations in sandboxed environments

### DevOps

- GitHub Actions CI pipeline with lint + typecheck + test matrix (Python 3.9, 3.11, 3.12)
- Pre-commit hooks for ruff and mypy
- Makefile with common development commands
- Dockerfile with multi-stage build and non-root runtime user
- PEP 561 `py.typed` marker file
