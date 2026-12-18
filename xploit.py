from __future__ import annotations

import argparse
import copy
import hashlib
import ipaddress
import json
import logging
import os
import socket
import sys
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import closing
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

import requests
from requests.adapters import HTTPAdapter

# --- CONFIGURATION CONSTANTS (Preserved from v4.1) ---
XPLOIT_BANNER = r"""
 __  __        ____  _     ___ ___ _____
 \ \/ /       |  _ \| |   / _ \_ _|_   _|
  \  /  _____ | |_) | |  | | | | |  | |
  /  \ |_____||  __/| |__| |_| | |  | |
 /_/\_\       |_|   |_____\___/___| |_|

  [ X-PLOIT Security Assessment Framework v4.1 ]
  [ Engineered by: DaddyG                       ]

"""

# Custom Logger Setup (Robust & Silent by default)
logging.basicConfig(
    level=logging.WARNING,  # Default to less verbose for performance
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)

ALLOWED_SCHEMES = {"http", "https"}

DEFAULT_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 465, 587, 993, 995,
    1433, 1521, 2049, 2375, 2376, 3000, 3306, 3389, 5000, 5432, 5672, 6379,
    7001, 8000, 8080, 8443, 8888, 9000, 9200, 11211, 27017,
]

# --- ORCHESTRATOR CLASS (New Robust Architecture) ---
@dataclass
class AssessmentReport:
    target: str = ""
    start_time: str = ""
    end_time: str = ""
    status: str = "pending"  # pending, completed, error
    total_checks: int = 0
    passed_checks: int = 0
    failed_checks: int = 0
    open_ports: List[int] = field(default_factory=list)
    auth_paths_found: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def generate_sha256(self) -> str:
        # Deterministic hash for integrity verification of results
        report_dict = asdict(self)
        return hashlib.sha256(str(report_dict).encode()).hexdigest()[:16]

class TargetValidator:
    """Validates target input to prevent injection errors."""

    def validate_url(self, url: str) -> Tuple[bool, str]:
        if not url:
            return False, "Target cannot be empty"

        try:
            parsed = urlsplit(url)

            # Scheme Check
            scheme = parsed.scheme.lower()
            if scheme and scheme not in ALLOWED_SCHEMES:
                return False, f"Unsupported protocol. Allowed: {', '.join(ALLOWED_SCHEMES)}"

            # Authority (Host) Check
            host = parsed.hostname or "localhost"

            # Validate Hostname is safe (no weird chars that cause regex issues)
            if not host:
                return False, "Invalid host provided"

            return True, urlunsplit(parsed)
        except Exception as e:
            return False, f"Parsing error: {str(e)}"

class XPLoitOrchestrator:
    """Core logic for managing the assessment lifecycle."""

    def __init__(self,
                 target_ports: Optional[List[int]] = None,
                 scan_paths: Optional[List[str]] = None):
        self.report = AssessmentReport()
        self.validator = TargetValidator()
        # Allow user to override default configs
        self.target_ports = target_ports or DEFAULT_PORTS.copy()
        self.scan_paths = scan_paths or AUTH_PATHS

    def run_assessment(self, url: str) -> None:
        """Main entry point for running the assessment."""

        # 1. Validate Target
        is_valid, error_msg = self.validator.validate_url(url)
        if not is_valid:
            print(f"[red] Validation Failed: {error_msg}")
            logger.warning(error_msg)
            self.report.status = "error"
            return

        self.report.target = url
        self.report.start_time = time.strftime("%Y-%m-%d %H:%M:%S")

        # 2. Setup Connection Pool
        session = requests.Session()
        # Configure Adapter for connection reuse and timeouts (Robustness)
        adapter = HTTPAdapter(pool_connections=10, pool_maxsize=30, max_retries=3)
        session.mount('http://', adapter)
        session.mount('https://', adapter)

        # 3. Safe Port Scanning
        self._safe_port_scan(session, url)

        # 4. Safe Path Assessment (Web Logic)
        self._safe_path_scanner(url, session)

        # 5. Finalize
        self.report.end_time = time.strftime("%Y-%m-%d %H:%M:%S")
        self.report.status = "completed" if not self.report.errors else "completed_with_warnings"
        print(f"[green] Assessment Complete | SHA-256: {self.report.generate_sha256()}")

    def _safe_port_scan(self, session: requests.Session, url: str) -> None:
        """Scan ports safely with timeout handling."""
        print("\n[+] Initiating Port Scan...")

        # Filter ports based on scheme if possible (e.g., no 443 on http)
        parsed_url = urlsplit(url)
        if parsed_url.scheme == "http":
            self.target_ports = [p for p in self.target_ports if p not in [443, 80]]

        # Parallel scanning using thread pool (Robust against blocking)
        def check_port(port: int):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1.0) # Short timeout per port
                result = sock.connect_ex((parsed_url.hostname or "localhost", port))
                sock.close()
                return (port, True) if result == 0 else None
            except:
                return None

        results = []

        # Note: ThreadPoolExecutor with many small tasks can be overhead.
        # For robustness here, we limit parallelism to avoid DNS storms.
        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = [executor.submit(check_port, port) for port in self.target_ports]

            for future in as_completed(futures):
                res = future.result()
                if res:
                    results.append(res[0])

        self.report.open_ports.extend(results)
        logger.info(f"Found {len(self.report.open_ports)} open ports")

    def _safe_path_scanner(self, url: str, session: requests.Session) -> None:
        """Test common auth paths with timeout handling."""
        print("\n[+] Initiating Path Assessment...")

        # Ensure we have a base path without the trailing slash
        base_url = f"{parsed_url.scheme if 'parsed_url' in dir() else ''}{url.split('://')[1]}.com"
        # Simpler approach for safety:
        parsed_base = urlsplit(url)
        base = f"{parsed_base.scheme}://{parsed_base.netloc}{parsed_base.path}"

        def safe_request(path: str):
            try:
                full_path = f"{base.rstrip('/')}/{path.lstrip('/')}" if path not in ["/", "/"] else path

                # Use HEAD first for speed, GET only if needed/expected
                response = session.head(full_path, allow_redirects=True, timeout=2.0)

                # Check common auth indicators
                if 200 <= response.status_code < 400:
                    # Basic heuristic: if it returns headers like 'Login' in title or status
                    return path, True
                else:
                    return path, False
            except requests.RequestException:
                return None

        print("Checking endpoints...")

        results = []

        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = [executor.submit(safe_request, p) for p in self.scan_paths]

            for future in as_completed(futures):
                res = future.result()
                if res and res[1]:
                    results.append(res[0])

        # Duplicates removal
        unique_results = list(dict.fromkeys(results))

        self.report.auth_paths_found = unique_results
        self.report.passed_checks += len(unique_results)
        self.report.total_checks += len(self.scan_paths)
        logger.info(f"Found {len(unique_results)} potential auth paths")

# --- MAIN SCRIPT & BANNER ---

def print_banner(stream: Any = sys.stdout) -> None:
    """Prints the X-PLOIT ASCII banner."""
    if hasattr(stream, 'isatty') and stream.isatty():
        print(XPLOIT_BANNER.strip())
    else:
        # If piped to file (e.g., redirecting output), keep it clean
        pass

def parse_arguments() -> argparse.Namespace:
    """Standard CLI argument parsing."""
    parser = argparse.ArgumentParser(description='X-PLOIT Security Assessment')
    parser.add_argument('target', help='Target URL/IP to assess')
    parser.add_argument('--ports', '-p', type=int, nargs='+', default=None,
                        help='Custom ports to scan (Overrides defaults)')
    parser.add_argument('--paths', nargs='+', default=None,
                        help='Specific auth paths to check')
    return parser.parse_args()

if __name__ == "__main__":
    # 1. Intro
    print_banner()

    args = parse_arguments()

    # Initialize Orchestrator with robust defaults
    orchestrator = XPLoitOrchestrator(
        target_ports=args.ports,
        scan_paths=args.paths if args.paths else AUTH_PATHS
    )

    try:
        # Run Main Orchestration Logic
        orchestrator.run_assessment(args.target)
    except KeyboardInterrupt:
        print("\n[info] Assessment interrupted by user.")
        sys.exit(0)
    except Exception as e:
        # Critical robustness: Log error but exit gracefully
        logger.exception(f"Unhandled Error: {e}")
        sys.exit(1)
