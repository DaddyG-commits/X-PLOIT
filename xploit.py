from __future__ import annotations

import argparse
import hashlib
import json
import logging
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import closing
from dataclasses import asdict, dataclass, field
from typing import Any, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

import requests
from requests.adapters import HTTPAdapter

XPLOIT_BANNER = r"""
 __  __        ____  _     ___ ___ _____
 \ \/ /       |  _ \| |   / _ \_ _|_   _|
  \  /  _____ | |_) | |  | | | | |  | |
  /  \ |_____||  __/| |__| |_| | |  | |
 /_/\_\       |_|   |_____\___/___| |_|

  [ X-PLOIT Security Assessment Framework v4.2 ]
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
    "/dashboard",
    "/account",
    "/api/auth",
    "/oauth/authorize",
]


@dataclass
class AssessmentReport:
    target: str = ""
    start_time: str = ""
    end_time: str = ""
    status: str = "pending"
    total_checks: int = 0
    passed_checks: int = 0
    failed_checks: int = 0
    open_ports: List[int] = field(default_factory=list)
    auth_paths_found: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def generate_sha256(self) -> str:
        payload = json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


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

            host = parsed.hostname
            if not host:
                return False, "Invalid host provided"

            normalized = urlunsplit((scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))
            return True, normalized
        except Exception as exc:
            return False, f"Parsing error: {exc}"


class XPLoitOrchestrator:
    """Core logic for managing the assessment lifecycle with persistent cookies."""

    def __init__(
        self,
        target_ports: Optional[List[int]] = None,
        scan_paths: Optional[List[str]] = None,
        request_timeout: float = 3.0,
        live_stream: bool = True,
    ) -> None:
        self.report = AssessmentReport()
        self.validator = TargetValidator()
        self.target_ports = list(target_ports) if target_ports is not None else list(DEFAULT_PORTS)
        self.scan_paths = list(scan_paths) if scan_paths is not None else list(AUTH_PATHS)
        self.request_timeout = request_timeout
        self.live_stream = live_stream
        self._print_lock = threading.Lock()

    def emit(self, message: str) -> None:
        if not self.live_stream:
            return
        with self._print_lock:
            print(message, flush=True)

    def _build_persistent_session(self) -> requests.Session:
        """Create one session that retains cookies across all requests (no rotation)."""
        session = requests.Session()
        adapter = HTTPAdapter(pool_connections=10, pool_maxsize=30, max_retries=2)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        session.headers.setdefault("User-Agent", "X-PLOIT/4.2")
        return session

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

        session = self._build_persistent_session()
        try:
            self._safe_port_scan(normalized_url)
            self._safe_path_scanner(normalized_url, session)
        finally:
            session.close()

        self.report.end_time = time.strftime("%Y-%m-%d %H:%M:%S")
        self.report.status = "completed" if not self.report.errors else "completed_with_warnings"
        self.emit(f"[ok] Assessment Complete | SHA-256: {self.report.generate_sha256()}")

    def _safe_port_scan(self, url: str) -> None:
        parsed = urlsplit(url)
        host = parsed.hostname
        if not host:
            self.report.errors.append("Missing hostname for port scan")
            return

        ports_to_scan = list(self.target_ports)
        if parsed.scheme == "http":
            ports_to_scan = [p for p in ports_to_scan if p != 443]
        elif parsed.scheme == "https":
            ports_to_scan = [p for p in ports_to_scan if p != 80]

        self.emit(f"\n[+] Initiating Port Scan ({len(ports_to_scan)} ports)...")

        def check_port(port: int) -> Optional[int]:
            try:
                infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except OSError:
                return None

            for family, socktype, proto, _, sockaddr in infos:
                try:
                    with closing(socket.socket(family, socktype, proto)) as sock:
                        sock.settimeout(1.0)
                        if sock.connect_ex(sockaddr) == 0:
                            return port
                except OSError:
                    continue
            return None

        open_ports: List[int] = []
        completed = 0
        total = len(ports_to_scan)

        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = {executor.submit(check_port, port): port for port in ports_to_scan}
            for future in as_completed(futures):
                completed += 1
                port = future.result()
                if port is not None:
                    open_ports.append(port)
                    self.emit(f"  [port] OPEN {port} ({completed}/{total})")

        self.report.open_ports = sorted(set(open_ports))
        self.emit(f"[+] Port Scan done: {len(self.report.open_ports)} open")
        logger.info("Found %d open ports", len(self.report.open_ports))

    def _safe_path_scanner(self, url: str, session: requests.Session) -> None:
        parsed = urlsplit(url)
        base_path = parsed.path.rstrip("/")
        base = f"{parsed.scheme}://{parsed.netloc}{base_path}"
        total = len(self.scan_paths)

        self.emit(f"\n[+] Initiating Path Assessment ({total} paths)...")

        def check_path(path: str) -> Tuple[str, Optional[int], str, bool]:
            normalized_path = path if path.startswith("/") else f"/{path}"
            full_url = f"{base}{normalized_path}"

            try:
                # Keep the same session cookie jar; do not rotate or clear cookies.
                resp = session.get(
                    full_url,
                    allow_redirects=True,
                    timeout=self.request_timeout,
                    stream=True,
                )
                try:
                    status = resp.status_code
                    final_url = resp.url
                    is_hit = 200 <= status < 400
                    return normalized_path, status, final_url, is_hit
                finally:
                    resp.close()
            except requests.RequestException as exc:
                logger.debug("Request failed for %s: %s", full_url, exc)
                return normalized_path, None, full_url, False

        found: List[str] = []
        failed = 0
        completed = 0

        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = [executor.submit(check_path, p) for p in self.scan_paths]
            for future in as_completed(futures):
                completed += 1
                path, status, final_url, is_hit = future.result()
                if status is None:
                    failed += 1
                    self.emit(f"  [path] ERR  {path} ({completed}/{total})")
                elif is_hit:
                    found.append(path)
                    redirect_note = f" -> {final_url}" if final_url != f"{base}{path}" else ""
                    self.emit(f"  [path] {status}  {path}{redirect_note} ({completed}/{total})")
                else:
                    failed += 1
                    self.emit(f"  [path] {status}  {path} ({completed}/{total})")

        unique_found = sorted(set(found))
        self.report.auth_paths_found = unique_found
        self.report.passed_checks += len(unique_found)
        self.report.failed_checks += failed
        self.report.total_checks += total
        self.emit(f"[+] Path Assessment done: {len(unique_found)} hits, {failed} misses/errors")
        logger.info("Found %d potential auth paths", len(unique_found))


def print_banner(stream: Any = sys.stdout) -> None:
    if hasattr(stream, "isatty") and stream.isatty():
        print(XPLOIT_BANNER.strip(), flush=True)


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="X-PLOIT Security Assessment")
    parser.add_argument("target", help="Target URL or host to assess")
    parser.add_argument(
        "--ports", "-p", type=int, nargs="+", default=None,
        help="Custom ports to scan (overrides defaults)",
    )
    parser.add_argument(
        "--paths", nargs="+", default=None,
        help="Specific paths to check",
    )
    parser.add_argument(
        "--timeout", type=float, default=3.0,
        help="HTTP request timeout in seconds (default: 3.0)",
    )
    parser.add_argument(
        "--quiet", "-q", action="store_true",
        help="Suppress live streaming output",
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_arguments()
    if not args.quiet:
        print_banner()

    orchestrator = XPLoitOrchestrator(
        target_ports=args.ports,
        scan_paths=args.paths,
        request_timeout=args.timeout,
        live_stream=not args.quiet,
    )

    try:
        orchestrator.run_assessment(args.target)
    except KeyboardInterrupt:
        print("\n[info] Assessment interrupted by user.", flush=True)
        sys.exit(0)
    except Exception as exc:
        logger.exception("Unhandled Error: %s", exc)
        sys.exit(1)
