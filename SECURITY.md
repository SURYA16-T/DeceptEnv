# Security Policy

## Supported Versions

| Version | Supported | Security Updates |
| :--- | :--- | :--- |
| `0.1.x` (`main`) | Yes | Active maintenance |

---

## Threat Model & Architectural Security Guarantees

DeceptEnv is engineered as a **zero-privilege endpoint defense and privacy telemetry tool** built with defense-in-depth defaults:

1. **Privilege & Ownership Isolation:**
   - Never operates as root/Administrator (`UID == 0` is outside DeceptEnv's threat model).
   - Verifies strict OS process ownership (`UID` on POSIX, `SID` via `advapi32` on Windows) and excludes self (`os.getpid()`), `os.getppid()`, and full parent lineage (`get_process_lineage()`) before suspending or terminating any process.
   - Rejects system/broadcast PIDs (`-1`, `0`, `1` on POSIX).

2. **Filesystem & Canary Boundary Safety:**
   - Canonicalizes `canary_directory` via `Path.resolve()`, forbids critical OS roots (`/`, `/bin`, `/sbin`, `/etc`, `/usr`, `/var`, `/System`, `/Library`, `/boot`, `/dev`, `/proc`, `/sys`), and ignores untrusted config/state files that are symlinks, world-writable (`0o002`), oversized, or owned by another user.
   - Prevents symlink and multi-hardlink overwrite attacks (`O_NOFOLLOW`, `is_symlink()`, `st_nlink > 1`), creates canary files atomically via private `0o600` temporary files and `os.replace()`, and persists 32-byte HMAC keys (`O_EXCL | O_NOFOLLOW`, `0o600`).

3. **SSRF, Rebinding & Proxy Controls:**
   - **Website Privacy Inspector (`privacy_inspector.py`):** Validates scheme (`http`/`https`), resolves DNS safely blocking link-local/metadata (`169.254.169.254`), multicast, unspecified, reserved, and non-public/private targets on external hostnames, validates every HTTP redirect hop (`<= 3`), and connects via **IP-pinned sockets** (`_PinnedHTTPConnection` / `_PinnedHTTPSConnection`) preserving TLS v1.2+ SNI & hostname verification to eliminate DNS-rebinding TOCTOU.
   - **Local Filter Proxy (`proxy_blocker.py`):** Binds strictly to `127.0.0.1`, checks `1 <= port <= 65535`, guards against CRLF header injection and chunked smuggling, strips hop-by-hop headers, blocks upstream loopback/private SSRF pivoting and self-loop dashboard ports by default, and sets client/relay socket timeouts to mitigate Slowloris exhaustion.

4. **Web Dashboard Hardening (`web.py`):**
   - Binds strictly to `127.0.0.1`.
   - Enforces per-response random CSP nonces (`script-src 'nonce-...'`, `style-src 'nonce-...'`, zero `'unsafe-inline'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, and `Cache-Control: no-store`.
   - Guards against DNS rebinding via strict loopback `Host` header validation (`403`) and against CSRF via `Sec-Fetch-Site`, `Origin`/`Referer`, and `application/json` `Content-Type` enforcement (`403`/`415`).
   - Renders dashboard DOM exclusively through `document.createElement` / `textContent` / `replaceChildren()` (zero `innerHTML` sinks) and supports timing-safe (`secrets.compare_digest`) Bearer authentication via `DECEPTENV_DASHBOARD_TOKEN`.

---

## Out of Scope / Known Limitations

- **Unprivileged OS Visibility Limits:** On macOS (SIP / sandboxed helpers like `WebKit.Networking`) and tightened Linux/Windows namespaces, unprivileged `psutil` cannot inspect sockets or send signals to processes owned by system accounts or protected hardened entitlements. Real-time HTTP/HTTPS filtering for browsers therefore uses explicit proxy routing (`127.0.0.1:8888`) rather than privileged `/etc/hosts`, kernel extensions, or MITM root CA injection.
- **Root / Kernel-Level Attackers:** An adversary who already holds `root`/`SYSTEM`/kernel privileges can disable any user-space defense daemon.

---

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities in public GitHub issues or pull requests.

To report a security issue privately:
1. Use GitHub's private Security Advisory reporting feature on https://github.com/SURYA16-T/DeceptEnv/security/advisories (when enabled) or contact the repository maintainers directly.
2. Include reproduction steps, affected component/version, impact assessment, and any suggested remediation.
3. Allow reasonable coordinated disclosure time (typically up to 90 days) before public release.
