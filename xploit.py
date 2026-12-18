from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import closing
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

import requests
from requests.adapters import HTTPAdapter

from modules.ftp_tls_audit import audit_ftp_tls
from modules.session_rbac_check import run_rbac_matrix

try:
    import httpx  # type: ignore
except ImportError:
    httpx = None

try:
    from playwright.sync_api import sync_playwright  # type: ignore
except ImportError:
    sync_playwright = None

XPLOIT_BANNER = r"""
 __  __        ____  _     ___ ___ _____
 \ \/ /       |  _ \| |   / _ \_ _|_   _|
  \  /  _____ | |_) | |  | | | | |  | |
  /  \ |_____||  __/| |__| |_| | |  | |
 /_/\_\       |_|   |_____\___/___| |_|

  [ X-PLOIT Security Assessment Framework v4.7 ]
  [ Engineered by: DaddyG                       ]
"""

logging.basicConfig(
    level=logging.WARNING,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)

ALLOWED_SCHEMES = {"http", "https"}

DEFAULT_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 465, 587, 993, 995,
    1433, 1521, 2049, 2375, 2376, 3000, 3306, 3389, 5000, 5432, 5672, 6379,
    7001, 8000, 8080, 8443, 8888, 9000, 9200, 11211, 27017,
]

AUTH_PATHS = [
    "/",
    "/login",
    "/signin",
    "/auth",
    "/admin",
    "/admin/login",
    "/wp-login.php",
    "/wp-admin",
    "/wp-json",
    "/xmlrpc.php",
    "/dashboard",
    "/account",
    "/api/auth",
    "/oauth/authorize",
]

META_PATHS = [
    "/robots.txt",
    "/.well-known/security.txt",
]


@dataclass
class Finding:
    code: str
    severity: str  # info, low, medium, high
    target: str
    detail: str


@dataclass
class AssessmentReport:
    target: str = ""
    start_time: str = ""
    end_time: str = ""
    status: str = "pending"
    transport: str = "requests"
    total_checks: int = 0
    passed_checks: int = 0
    failed_checks: int = 0
    open_ports: List[int] = field(default_factory=list)
    ftp_probe: Optional[str] = None
    ftp_tls_audit: Dict[str, Any] = field(default_factory=dict)
    tls_info: Dict[str, Any] = field(default_factory=dict)
    allowed_methods: List[str] = field(default_factory=list)
    meta_artifacts: Dict[str, int] = field(default_factory=dict)
    auth_paths_found: List[str] = field(default_factory=list)
    cookies_audited: List[Dict[str, Any]] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    surface_checks: List[Dict[str, Any]] = field(default_factory=list)
    nmap_summary: Optional[str] = None
    errors: List[str] = field(default_factory=list)

    def generate_sha256(self) -> str:
        payload = json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def audit_set_cookie_headers(raw_headers: List[str]) -> List[Dict[str, Any]]:
    """Passive audit of Set-Cookie attributes (no hijacking or mutation)."""
    audited: List[Dict[str, Any]] = []
    for header in raw_headers:
        parts = [p.strip() for p in header.split(";") if p.strip()]
        if not parts:
            continue
        name = parts[0].split("=", 1)[0]
        attrs = {p.lower().split("=", 1)[0] for p in parts[1:]}
        audited.append({
            "name": name,
            "httponly": "httponly" in attrs,
            "secure": "secure" in attrs,
            "samesite": next(
                (p.split("=", 1)[1] for p in parts[1:] if p.lower().startswith("samesite=")),
                None,
            ),
        })
    return audited


class TargetValidator:
    """Validates and normalizes target URLs/hosts."""

    def validate_url(self, target: str) -> Tuple[bool, str]:
        cleaned = (target or "").strip()
        if not cleaned:
            return False, "Target cannot be empty"

        candidate = cleaned if "://" in cleaned else f"http://{cleaned}"

        try:
            parsed = urlsplit(candidate)
            scheme = parsed.scheme.lower()
            if scheme not in ALLOWED_SCHEMES:
                return False, f"Unsupported protocol. Allowed: {', '.join(sorted(ALLOWED_SCHEMES))}"

            if not parsed.hostname:
                return False, "Invalid host provided"

            normalized = urlunsplit((scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))
            return True, normalized
        except Exception as exc:
            return False, f"Parsing error: {exc}"


def probe_ftp_banner(host: str, port: int = 21, timeout: float = 2.5) -> Optional[str]:
    """Read-only FTP banner and TLS capability check (no auth attempts)."""
    try:
        with closing(socket.create_connection((host, port), timeout=timeout)) as sock:
            sock.settimeout(timeout)
            banner = sock.recv(512).decode("utf-8", errors="replace").strip()
            feats = ""
            try:
                sock.sendall(b"FEAT\r\n")
                feats = sock.recv(1024).decode("utf-8", errors="replace").strip()
            except OSError:
                pass
            combined = " | ".join(part for part in (banner, feats) if part)
            return combined or None
    except OSError:
        return None


def probe_tls_details(host: str, port: int = 443, timeout: float = 4.0) -> Dict[str, Any]:
    """Inspect TLS protocol, ALPN, cipher, and certificate metadata."""
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert() or {}
                sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
                cipher = tls_sock.cipher()
                not_after = cert.get("notAfter")
                days_left: Optional[int] = None
                if not_after:
                    exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (exp - datetime.now(timezone.utc)).days
                return {
                    "protocol": tls_sock.version(),
                    "alpn": tls_sock.selected_alpn_protocol(),
                    "cipher": cipher[0] if cipher else None,
                    "san_count": len(sans),
                    "expires_in_days": days_left,
                }
    except Exception as exc:
        return {"error": str(exc)}


def run_nmap_crosscheck(host: str, ports: List[int], timeout: float = 30.0) -> Optional[str]:
    """Optional external nmap TCP connect cross-check when installed."""
    nmap_bin = shutil.which("nmap")
    if not nmap_bin:
        return None
    port_arg = ",".join(str(p) for p in ports)
    cmd = [nmap_bin, "-Pn", "-sT", "--host-timeout", f"{int(timeout)}s", "-p", port_arg, host]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5)
        open_lines = [ln.strip() for ln in proc.stdout.splitlines() if "/tcp" in ln and "open" in ln]
        return "; ".join(open_lines) if open_lines else "no open tcp ports reported"
    except Exception as exc:
        return f"nmap error: {exc}"


def inspect_surface_playwright(url: str, timeout_ms: int = 5000) -> Dict[str, Any]:
    """Headless browser check for title, CMS/login markers, and cookie flags."""
    if sync_playwright is None:
        return {"url": url, "enabled": False, "reason": "playwright not installed"}

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            context = browser.new_context(ignore_https_errors=False)
            page = context.new_page()
            page.set_default_timeout(timeout_ms)
            resp = page.goto(url, wait_until="domcontentloaded")
            content = page.content().lower()
            markers = [
                m for m in ("wp-content", "wp-login", "wordpress", "admin", "login", "signin")
                if m in content
            ]
            cookies = [
                {
                    "name": c.get("name"),
                    "domain": c.get("domain"),
                    "httpOnly": c.get("httpOnly"),
                    "secure": c.get("secure"),
                    "sameSite": c.get("sameSite"),
                }
                for c in context.cookies()
            ]
            return {
                "url": url,
                "enabled": True,
                "status": resp.status if resp else None,
                "title": page.title(),
                "markers": markers,
                "cookies": cookies,
            }
        except Exception as exc:
            return {"url": url, "enabled": True, "error": str(exc)}
        finally:
            browser.close()


class XPLoitOrchestrator:
    """Core assessment orchestrator using a single persistent cookie jar."""

    def __init__(
        self,
        target_ports: Optional[List[int]] = None,
        scan_paths: Optional[List[str]] = None,
        request_timeout: float = 3.0,
        port_timeout: float = 1.2,
        concurrency: int = 8,
        live_stream: bool = True,
        use_playwright: bool = False,
        use_nmap: bool = False,
        audit_ftp: bool = True,
        allow_insecure_ftps: bool = False,
        json_out: Optional[str] = None,
    ) -> None:
        self.report = AssessmentReport()
        self.validator = TargetValidator()
        self.target_ports = list(target_ports) if target_ports is not None else list(DEFAULT_PORTS)
        self.scan_paths = list(scan_paths) if scan_paths is not None else list(AUTH_PATHS)
        self.request_timeout = request_timeout
        self.port_timeout = max(0.3, port_timeout)
        self.concurrency = max(1, concurrency)
        self.live_stream = live_stream
        self.use_playwright = use_playwright
        self.use_nmap = use_nmap
        self.audit_ftp = audit_ftp
        self.allow_insecure_ftps = allow_insecure_ftps
        self.json_out = json_out
        self._print_lock = threading.Lock()
        self._seen_finding_keys = set()

    def emit(self, message: str) -> None:
        if not self.live_stream:
            return
        with self._print_lock:
            print(message, flush=True)

    def add_finding(self, code: str, severity: str, target: str, detail: str) -> None:
        key = (code, severity, target, detail)
        if key in self._seen_finding_keys:
            return
        self._seen_finding_keys.add(key)
        finding = Finding(code=code, severity=severity, target=target, detail=detail)
        self.report.findings.append(asdict(finding))
        self.emit(f"  [finding:{severity}] {code} @ {target} — {detail}")

    def _record_cookie_findings(self, target_url: str, raw_headers: List[str], is_https: bool) -> None:
        audited = audit_set_cookie_headers(raw_headers)
        if not audited:
            return
        self.report.cookies_audited.extend(audited)
        for cookie in audited:
            name = cookie["name"]
            if name == "XSRF-TOKEN":
                self.add_finding("STACK_HINT_LARAVEL_XSRF", "info", target_url, "Laravel-style XSRF-TOKEN cookie observed")
            if not cookie["httponly"] and name != "XSRF-TOKEN":
                self.add_finding("COOKIE_MISSING_HTTPONLY", "medium", target_url, f"Cookie '{name}' lacks HttpOnly flag")
            if is_https and not cookie["secure"]:
                self.add_finding("COOKIE_MISSING_SECURE", "medium", target_url, f"Cookie '{name}' lacks Secure flag over HTTPS")
            if not cookie["samesite"]:
                self.add_finding("COOKIE_MISSING_SAMESITE", "low", target_url, f"Cookie '{name}' omits SameSite attribute")

    def _record_header_findings(self, target_url: str, headers: Dict[str, str], is_https: bool) -> None:
        lowered = {k.lower(): v for k, v in headers.items()}
        if is_https and "strict-transport-security" not in lowered:
            self.add_finding("MISSING_HSTS", "low", target_url, "Strict-Transport-Security header not set")
        if "content-security-policy" not in lowered:
            self.add_finding("MISSING_CSP", "info", target_url, "Content-Security-Policy header not set")
        if "x-frame-options" not in lowered:
            self.add_finding("MISSING_XFO", "info", target_url, "X-Frame-Options header not set")

    def _build_requests_session(self) -> requests.Session:
        session = requests.Session()
        adapter = HTTPAdapter(pool_connections=10, pool_maxsize=30, max_retries=2)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        session.headers.setdefault("User-Agent", "X-PLOIT/4.7")
        return session

    def _httpx_http2_available(self) -> bool:
        if httpx is None:
            return False
        try:
            import h2  # type: ignore  # noqa: F401
            return True
        except ImportError:
            return False

    def _resolve_ips(self, host: str) -> List[Tuple[int, str]]:
        ips: List[Tuple[int, str]] = []
        seen = set()
        for family, _, _, _, sockaddr in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM):
            ip = sockaddr[0]
            if (family, ip) not in seen:
                seen.add((family, ip))
                ips.append((family, ip))
        return ips

    def run_assessment(self, url: str) -> None:
        is_valid, normalized_or_err = self.validator.validate_url(url)
        if not is_valid:
            self.emit(f"[error] Validation Failed: {normalized_or_err}")
            logger.warning(normalized_or_err)
            self.report.status = "error"
            self.report.errors.append(normalized_or_err)
            return

        normalized_url = normalized_or_err
        self.report.target = normalized_url
        self.report.start_time = time.strftime("%Y-%m-%d %H:%M:%S")
        parsed = urlsplit(normalized_url)
        host = parsed.hostname or ""

        self._safe_port_scan(normalized_url)

        if self.use_nmap and host:
            self.emit("[+] Running nmap TCP cross-check...")
            nmap_res = run_nmap_crosscheck(host, self.target_ports)
            self.report.nmap_summary = nmap_res
            self.emit(f"  [nmap] {nmap_res or 'nmap binary not found'}")

        if host and 21 in self.report.open_ports:
            self.emit("[+] Probing FTP banner & TLS capabilities...")
            banner = probe_ftp_banner(host, 21, timeout=min(self.request_timeout, 3.0))
            self.report.ftp_probe = banner
            self.emit(f"  [ftp] {banner or 'no banner / closed'}")
            if banner and "AUTH TLS" not in banner:
                self.add_finding("FTP_NO_AUTH_TLS", "high", f"{host}:21", "FTP banner did not advertise AUTH TLS")
            elif banner:
                self.add_finding("FTP_PORT_21_EXPOSED", "low", f"{host}:21", "FTP port 21 reachable (AUTH TLS advertised)")

            if self.audit_ftp:
                self.emit("[+] Auditing FTPS negotiation (AUTH TLS / PBSZ / PROT P)...")
                ftp_audit = audit_ftp_tls(
                    host,
                    21,
                    timeout=max(self.request_timeout, 4.0),
                    allow_unverified_cert=self.allow_insecure_ftps,
                )
                self.report.ftp_tls_audit = asdict(ftp_audit)
                self.emit(
                    f"  [ftps] handshake={ftp_audit.tls_handshake_ok} verified={ftp_audit.cert_verified} "
                    f"proto={ftp_audit.tls_protocol} cipher={ftp_audit.tls_cipher} "
                    f"pbsz={ftp_audit.pbsz_ok} prot_p={ftp_audit.prot_p_ok} err={ftp_audit.error}"
                )
                if not ftp_audit.cert_verified:
                    self.add_finding(
                        "FTPS_UNVERIFIED_CERT",
                        "high",
                        f"{host}:21",
                        ftp_audit.error or "FTPS certificate failed CA verification",
                    )
                elif not ftp_audit.tls_handshake_ok:
                    self.add_finding(
                        "FTPS_HANDSHAKE_FAILED",
                        "high",
                        f"{host}:21",
                        ftp_audit.error or "TLS handshake failed",
                    )

        if host and (parsed.scheme == "https" or 443 in self.report.open_ports):
            self.emit("[+] Probing TLS / ALPN / Certificate...")
            tls_info = probe_tls_details(host, parsed.port or 443, timeout=max(self.request_timeout, 4.0))
            self.report.tls_info = tls_info
            if "error" not in tls_info:
                self.emit(
                    f"  [tls] {tls_info.get('protocol')} | ALPN={tls_info.get('alpn')} | "
                    f"SANs={tls_info.get('san_count')} | exp={tls_info.get('expires_in_days')}d"
                )
                days = tls_info.get("expires_in_days")
                if isinstance(days, int) and days <= 14:
                    self.add_finding("TLS_CERT_EXPIRING", "medium", host, f"Certificate expires in {days} days")

        if self._httpx_http2_available():
            self.report.transport = "httpx-http2"
            asyncio.run(self._async_path_scanner_httpx(normalized_url))
        else:
            self.report.transport = "requests"
            session = self._build_requests_session()
            try:
                self._sync_path_scanner_requests(normalized_url, session)
            finally:
                session.close()

        for path in self.report.auth_paths_found:
            if path in ("/admin", "/admin/login", "/wp-admin", "/wp-login.php"):
                self.add_finding("ADMIN_SURFACE_200", "info", path, "Administrative or login endpoint returned 2xx/3xx")

        if self.use_playwright and self.report.auth_paths_found:
            self.emit(f"\n[+] Running Playwright surface checks ({len(self.report.auth_paths_found)} hits)...")
            base = f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"
            for path in self.report.auth_paths_found:
                info = inspect_surface_playwright(f"{base}{path}")
                self.report.surface_checks.append(info)
                title = info.get("title") or info.get("reason") or info.get("error") or "n/a"
                self.emit(f"  [pw] {path} -> {title} (cookies={len(info.get('cookies', []))})")

        self.report.end_time = time.strftime("%Y-%m-%d %H:%M:%S")
        self.report.status = "completed" if not self.report.errors else "completed_with_warnings"
        self._print_summary()

        if self.json_out:
            with open(self.json_out, "w", encoding="utf-8") as fh:
                json.dump(asdict(self.report), fh, indent=2)
            self.emit(f"[ok] Report saved to {self.json_out}")

    def _print_summary(self) -> None:
        counts = Counter(f["severity"] for f in self.report.findings)
        digest = self.report.generate_sha256()
        self.emit("\n--- X-PLOIT Summary ---")
        self.emit(f"Target     : {self.report.target}")
        self.emit(f"Transport  : {self.report.transport}")
        self.emit(f"Open Ports : {self.report.open_ports or 'none'}")
        self.emit(f"Hits       : {self.report.auth_paths_found or 'none'}")
        self.emit(
            f"Findings   : total={len(self.report.findings)} "
            f"(high={counts.get('high', 0)}, med={counts.get('medium', 0)}, "
            f"low={counts.get('low', 0)}, info={counts.get('info', 0)})"
        )
        self.emit(f"SHA-256    : {digest}")

    def _safe_port_scan(self, url: str) -> None:
        parsed = urlsplit(url)
        host = parsed.hostname
        if not host:
            self.report.errors.append("Missing hostname for port scan")
            return

        try:
            endpoints = self._resolve_ips(host)
        except OSError as exc:
            self.report.errors.append(f"DNS resolution failed: {exc}")
            return

        ports_to_scan = list(self.target_ports)
        if parsed.scheme == "http":
            ports_to_scan = [p for p in ports_to_scan if p != 443]
        elif parsed.scheme == "https":
            ports_to_scan = [p for p in ports_to_scan if p != 80]

        self.emit(f"\n[+] Initiating Port Scan ({len(ports_to_scan)} ports, timeout={self.port_timeout}s)...")

        def check_port(port: int) -> Optional[int]:
            for family, ip in endpoints:
                try:
                    addr = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
                    with closing(socket.socket(family, socket.SOCK_STREAM)) as sock:
                        sock.settimeout(self.port_timeout)
                        if sock.connect_ex(addr) == 0:
                            return port
                except OSError:
                    continue
            return None

        open_ports: List[int] = []
        completed = 0
        total = len(ports_to_scan)

        with ThreadPoolExecutor(max_workers=14) as executor:
            futures = {executor.submit(check_port, port): port for port in ports_to_scan}
            for future in as_completed(futures):
                completed += 1
                port = future.result()
                if port is not None:
                    open_ports.append(port)
                    self.emit(f"  [port] OPEN {port} ({completed}/{total})")

        self.report.open_ports = sorted(set(open_ports))
        self.emit(f"[+] Port Scan done: {len(self.report.open_ports)} open")

    async def _async_path_scanner_httpx(self, url: str) -> None:
        parsed = urlsplit(url)
        is_https = parsed.scheme == "https"
        base = f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"
        total = len(self.scan_paths)
        self.emit(f"\n[+] Initiating Async HTTP/2 Path Assessment ({total} paths)...")

        sem = asyncio.Semaphore(self.concurrency)
        cookies = httpx.Cookies()  # Single persistent cookie jar for the run.
        found: List[str] = []
        failed = 0
        completed = 0
        lock = asyncio.Lock()

        async with httpx.AsyncClient(
            http2=True,
            cookies=cookies,
            follow_redirects=True,
            timeout=self.request_timeout,
            headers={"User-Agent": "X-PLOIT/4.7"},
        ) as client:
            try:
                opt = await client.options(f"{base}/")
                allow = opt.headers.get("allow", "")
                if allow:
                    self.report.allowed_methods = [m.strip() for m in allow.split(",") if m.strip()]
                    if any(m in self.report.allowed_methods for m in ("PUT", "DELETE", "TRACE")):
                        self.add_finding("HTTP_RISKY_METHODS", "medium", f"{base}/", f"Allow: {allow}")
            except Exception:
                pass

            for meta in META_PATHS:
                try:
                    mresp = await client.get(f"{base}{meta}")
                    self.report.meta_artifacts[meta] = mresp.status_code
                except Exception:
                    self.report.meta_artifacts[meta] = -1

            baseline_len: Optional[int] = None
            try:
                probe = await client.get(f"{base}/__xploit_soft404_check__")
                baseline_len = len(probe.content)
            except Exception:
                baseline_len = None

            async def check_one(path: str) -> None:
                nonlocal failed, completed
                norm = path if path.startswith("/") else f"/{path}"
                full_url = f"{base}{norm}"
                async with sem:
                    try:
                        resp = await client.get(full_url)
                        status = resp.status_code
                        final_url = str(resp.url)
                        is_soft_404 = (
                            norm != "/"
                            and status == 200
                            and baseline_len is not None
                            and abs(len(resp.content) - baseline_len) <= 32
                        )
                        is_hit = (200 <= status < 400) and not is_soft_404
                        raw_cookies = resp.headers.get_list("set-cookie")
                        hdr_dict = dict(resp.headers)
                        async with lock:
                            completed += 1
                            if norm == "/":
                                self._record_header_findings(full_url, hdr_dict, is_https)
                            if raw_cookies:
                                self._record_cookie_findings(full_url, raw_cookies, is_https)
                            if is_hit:
                                found.append(norm)
                                redir = f" -> {final_url}" if final_url != full_url else ""
                                self.emit(f"  [path] {status}  {norm}{redir} ({completed}/{total})")
                            else:
                                failed += 1
                                tag = f"{status}*" if is_soft_404 else str(status)
                                self.emit(f"  [path] {tag}  {norm} ({completed}/{total})")
                    except Exception as exc:
                        logger.debug("Async request failed for %s: %s", full_url, exc)
                        async with lock:
                            completed += 1
                            failed += 1
                            self.emit(f"  [path] ERR  {norm} ({completed}/{total})")

            await asyncio.gather(*(check_one(p) for p in self.scan_paths))

        unique_found = sorted(set(found))
        self.report.auth_paths_found = unique_found
        self.report.passed_checks += len(unique_found)
        self.report.failed_checks += failed
        self.report.total_checks += total
        self.emit(f"[+] Path Assessment done: {len(unique_found)} hits, {failed} misses/errors")

    def _sync_path_scanner_requests(self, url: str, session: requests.Session) -> None:
        parsed = urlsplit(url)
        is_https = parsed.scheme == "https"
        base = f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"
        total = len(self.scan_paths)
        self.emit(f"\n[+] Initiating Sync Path Assessment ({total} paths)...")

        def check_path(path: str) -> Tuple[str, Optional[int], str, bool]:
            norm = path if path.startswith("/") else f"/{path}"
            full_url = f"{base}{norm}"
            try:
                resp = session.get(full_url, allow_redirects=True, timeout=self.request_timeout, stream=True)
                try:
                    raw_headers = getattr(resp.raw, "headers", None)
                    raw_cookies = raw_headers.getlist("Set-Cookie") if raw_headers and hasattr(raw_headers, "getlist") else []
                    if raw_cookies:
                        self._record_cookie_findings(full_url, list(raw_cookies), is_https)
                    if norm == "/":
                        self._record_header_findings(full_url, dict(resp.headers), is_https)
                    return norm, resp.status_code, resp.url, (200 <= resp.status_code < 400)
                finally:
                    resp.close()
            except requests.RequestException:
                return norm, None, full_url, False

        found: List[str] = []
        failed = 0
        completed = 0

        with ThreadPoolExecutor(max_workers=self.concurrency) as executor:
            futures = [executor.submit(check_path, p) for p in self.scan_paths]
            for future in as_completed(futures):
                completed += 1
                path, status, final_url, is_hit = future.result()
                if status is None:
                    failed += 1
                    self.emit(f"  [path] ERR  {path} ({completed}/{total})")
                elif is_hit:
                    found.append(path)
                    redir = f" -> {final_url}" if final_url != f"{base}{path}" else ""
                    self.emit(f"  [path] {status}  {path}{redir} ({completed}/{total})")
                else:
                    failed += 1
                    self.emit(f"  [path] {status}  {path} ({completed}/{total})")

        unique_found = sorted(set(found))
        self.report.auth_paths_found = unique_found
        self.report.passed_checks += len(unique_found)
        self.report.failed_checks += failed
        self.report.total_checks += total
        self.emit(f"[+] Path Assessment done: {len(unique_found)} hits, {failed} misses/errors")


def print_banner(stream: Any = sys.stdout) -> None:
    if hasattr(stream, "isatty") and stream.isatty():
        print(XPLOIT_BANNER.strip(), flush=True)


def _add_recon_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("target", help="Target URL or host to assess")
    parser.add_argument("--ports", "-p", type=int, nargs="+", default=None, help="Custom ports to scan")
    parser.add_argument("--paths", nargs="+", default=None, help="Specific paths to check")
    parser.add_argument("--timeout", type=float, default=3.0, help="HTTP timeout in seconds")
    parser.add_argument("--port-timeout", type=float, default=1.2, help="TCP port connect timeout in seconds")
    parser.add_argument("--concurrency", "-c", type=int, default=8, help="Max concurrent HTTP checks")
    parser.add_argument("--nmap", action="store_true", help="Cross-check ports with nmap if installed")
    parser.add_argument("--playwright", action="store_true", help="Verify hits with headless Chromium")
    parser.add_argument("--no-ftp-audit", action="store_true", help="Skip FTPS AUTH TLS handshake audit")
    parser.add_argument("--allow-insecure-ftps", action="store_true", help="Fallback to unverified FTPS handshake for diagnostics")
    parser.add_argument("--json-out", default=None, help="Write JSON report to file")
    parser.add_argument("--quiet", "-q", action="store_true", help="Suppress live output")


def parse_arguments(argv: Optional[List[str]] = None) -> argparse.Namespace:
    raw = sys.argv[1:] if argv is None else argv
    subcommands = {"recon", "ftp-audit", "rbac-verify"}
    if raw and not raw[0].startswith("-") and raw[0] not in subcommands:
        raw = ["recon", *raw]

    parser = argparse.ArgumentParser(description="X-PLOIT Security Assessment Framework")
    subparsers = parser.add_subparsers(dest="command", required=True)

    recon_p = subparsers.add_parser("recon", help="Port, TLS, FTP, and HTTP/2 surface assessment")
    _add_recon_flags(recon_p)

    ftp_p = subparsers.add_parser("ftp-audit", help="Dedicated FTPS AUTH TLS / PBSZ / PROT P audit")
    ftp_p.add_argument("host", help="Target hostname or IP")
    ftp_p.add_argument("--port", "-p", type=int, default=21, help="FTP port (default: 21)")
    ftp_p.add_argument("--timeout", type=float, default=4.0, help="Socket timeout in seconds")
    ftp_p.add_argument("--allow-insecure-ftps", action="store_true", help="Fallback to unverified FTPS handshake for diagnostics")
    ftp_p.add_argument("--json-out", default=None, help="Write JSON result to file")
    ftp_p.add_argument("--quiet", "-q", action="store_true", help="Suppress banner")

    rbac_p = subparsers.add_parser("rbac-verify", help="Authorized RBAC session matrix replay")
    rbac_p.add_argument("target", help="Base URL (staging/lab)")
    rbac_p.add_argument("--config", required=True, help="JSON file with roles/cookies and paths")
    rbac_p.add_argument("--timeout", type=float, default=5.0, help="Request timeout in seconds")
    rbac_p.add_argument("--json-out", default=None, help="Write JSON result to file")
    rbac_p.add_argument("--quiet", "-q", action="store_true", help="Suppress banner")

    return parser.parse_args(raw)


def main() -> None:
    args = parse_arguments()
    if not getattr(args, "quiet", False):
        print_banner()

    if args.command == "recon":
        orchestrator = XPLoitOrchestrator(
            target_ports=args.ports,
            scan_paths=args.paths,
            request_timeout=args.timeout,
            port_timeout=args.port_timeout,
            concurrency=args.concurrency,
            live_stream=not args.quiet,
            use_playwright=args.playwright,
            use_nmap=args.nmap,
            audit_ftp=not args.no_ftp_audit,
            allow_insecure_ftps=args.allow_insecure_ftps,
            json_out=args.json_out,
        )
        orchestrator.run_assessment(args.target)

    elif args.command == "ftp-audit":
        res = audit_ftp_tls(
            args.host,
            port=args.port,
            timeout=args.timeout,
            allow_unverified_cert=args.allow_insecure_ftps,
        )
        payload = asdict(res)
        print(json.dumps(payload, indent=2), flush=True)
        if args.json_out:
            with open(args.json_out, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2)

    elif args.command == "rbac-verify":
        with open(args.config, "r", encoding="utf-8") as fh:
            cfg = json.load(fh)
        results = run_rbac_matrix(
            base_url=args.target,
            roles=cfg.get("roles", {}),
            paths=cfg.get("paths", AUTH_PATHS),
            timeout=args.timeout,
        )
        alerts = 0
        for item in results:
            flag = "ALERT" if item.unexpected_access else "OK"
            if item.unexpected_access:
                alerts += 1
            print(f"[{flag}] role={item.role} path={item.path} status={item.status} loc={item.location}", flush=True)
        if args.json_out:
            with open(args.json_out, "w", encoding="utf-8") as fh:
                json.dump([asdict(r) for r in results], fh, indent=2)
        if alerts:
            sys.exit(2)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[info] Assessment interrupted by user.", flush=True)
        sys.exit(0)
    except Exception as exc:
        logger.exception("Unhandled Error: %s", exc)
        sys.exit(1)