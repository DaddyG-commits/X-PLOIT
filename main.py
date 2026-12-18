#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
X-PLOIT — Security Assessment Framework (v4.1)
Engineered by: DaddyG
Description: Modular assessment runner with live terminal activity streaming,
strict URL/authority parsing, IPv4/IPv6 port scanning, configurable cookie
redaction/metadata, consistent execution tracking, SHA-256 report verification,
state reset, and safe diagnostic checks.
"""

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

XPLOIT_BANNER = r"""
 __  __        ____  _     ___ ___ _____
 \ \/ /       |  _ \| |   / _ \_ _|_   _|
  \  /  _____ | |_) | |  | | | | |  | |
  /  \ |_____||  __/| |__| |_| | |  | |
 /_/\_\       |_|   |_____\___/___| |_|

  [ X-PLOIT Security Assessment Framework v4.1 ]
  [ Engineered by: DaddyG                       ]
"""

logging.basicConfig(
    level=logging.INFO,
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
    # Original entries
    "/login",
    "/signin",
    "/admin",
    "/ftp-login",
    "/auth",
    "/oauth/authorize",
    "/sso",
    "/admin/login",
    "/api/auth/login",
    "/api/login",
    "/session",
    "/account/login",
    "/wp-login.php",
    "/user/login",
    # General web & account flows
    "/sign-in",
    "/log-in",
    "/logout",
    "/signout",
    "/register",
    "/signup",
    "/sign-up",
    "/account",
    "/account/signin",
    "/account/oauth",
    "/auth/login",
    "/auth/signin",
    "/auth/register",
    "/portal",
    "/portal/login",
    "/dashboard/login",
    "/webmail",
    "/cpanel",
    "/plesk",
    # Admin & infrastructure panels
    "/administrator",
    "/admin/signin",
    "/admin/auth",
    "/admin.php",
    "/backend",
    "/backend/login",
    "/manage",
    "/management",
    "/console",
    "/staff/login",
    "/moderator/login",
    "/phpmyadmin",
    "/pma",
    # Identity, OAuth, OIDC & SSO
    "/oauth",
    "/oauth/token",
    "/oauth2/authorize",
    "/oauth2/token",
    "/oidc/auth",
    "/saml/login",
    "/saml/sso",
    "/cas/login",
    "/adfs/ls",
    "/connect/authorize",
    "/connect/token",
    "/.well-known/openid-configuration",
    # API & token endpoints
    "/api/v1/auth/login",
    "/api/v1/login",
    "/api/v2/auth/login",
    "/api/v2/login",
    "/api/signin",
    "/api/session",
    "/api/token",
    "/api/auth/token",
    "/api/auth/session",
    "/api/oauth/token",
    "/auth/token",
    "/graphql",
    # Password reset, MFA & verification
    "/forgot-password",
    "/reset-password",
    "/password/reset",
    "/recover",
    "/mfa",
    "/2fa",
    "/otp",
    "/verify",
    "/challenge",
    # CMS, frameworks & enterprise apps
    "/user",
    "/user/signin",
    "/users/sign_in",
    "/users/login",
    "/wp-admin",
    "/administrator/index.php",
    "/joomla/administrator",
    "/drupal/user/login",
    "/magento/admin",
    "/typo3",
    "/umbraco",
    "/ghost/#/signin",
    "/jenkins/login",
    "/gitlab/users/sign_in",
    "/grafana/login",
    "/kibana/login",
    "/sonar/sessions/new",
    "/airflow/login",
]


def print_banner(stream: Any = sys.stdout) -> None:
    """Prints the X-PLOIT ASCII banner to the target output stream."""
    stream.write(XPLOIT_BANNER.lstrip("\n") + "\n")


def redact_value(value: str, visible_chars: int = 2) -> str:
    """Redacts sensitive cookie/session values while preserving minimal prefix hints."""
    if not value:
        return "<empty>"
    if len(value) <= visible_chars:
        return "*" * len(value)
    return f"{value[:visible_chars]}{'*' * (len(value) - visible_chars)}"


def format_cookie_value(value: str, redact: bool = True, visible_chars: int = 2) -> str:
    """Returns raw cookie value when unredacted, or a redacted representation when enabled."""
    if not redact:
        return value
    return redact_value(value, visible_chars=visible_chars)


class TimeoutHTTPAdapter(HTTPAdapter):
    """Enforces a default timeout on all requests dispatched through an adapter."""

    def __init__(self, timeout: float = 5.0, *args: Any, **kwargs: Any) -> None:
        self._default_timeout = timeout
        super().__init__(*args, **kwargs)

    def send(self, request: requests.PreparedRequest, **kwargs: Any) -> requests.Response:
        if kwargs.get("timeout") is None:
            kwargs["timeout"] = self._default_timeout
        return super().send(request, **kwargs)


@dataclass
class Finding:
    """Structured representation of an assessment observation or check result."""

    id: str
    category: str
    severity: str  # 'info', 'low', 'medium', 'high', 'critical'
    title: str
    description: str
    target_url: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ExecutionResult:
    """Structured record for every check/module execution."""

    check_name: str
    status: str  # 'passed', 'failed', 'skipped', 'error'
    finding: Optional[Finding] = None
    error: Optional[str] = None
    duration_sec: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "check_name": self.check_name,
            "status": self.status,
            "finding": self.finding.to_dict() if self.finding else None,
            "error": self.error,
            "duration_sec": round(self.duration_sec, 6),
        }


class AssessmentFramework:
    """Modular assessment runner with live streaming, strict validation, locking, and integrity checks."""

    def __init__(
        self,
        target_url: str,
        timeout: float = 5.0,
        max_workers: int = 16,
        min_request_interval: float = 0.0,
        redact_cookies: bool = True,
        stream_live: bool = True,
        on_event: Optional[Callable[[str, str], None]] = None,
    ) -> None:
        self.raw_target_url: str = target_url
        self.target_url: str = target_url
        self.timeout: float = float(timeout)
        self.max_workers: int = max(1, min(int(max_workers), 64))
        self.min_request_interval: float = max(0.0, float(min_request_interval))
        self.redact_cookies: bool = bool(redact_cookies)
        self.stream_live: bool = bool(stream_live)
        self.on_event = on_event

        self._lock = threading.RLock()
        self._rate_lock = threading.Lock()
        self._stream_lock = threading.Lock()
        self._last_request_ts: float = 0.0
        self.session: Optional[requests.Session] = None

        self.scheme: str = ""
        self.hostname: str = ""
        self.base_url: str = ""
        self.target_port: int = 0
        self.last_duration_sec: float = 0.0

        self.reset()

    def _emit(self, tag: str, message: str) -> None:
        """Streams live activity lines to stdout and any attached callback."""
        ts = time.strftime("%H:%M:%S")
        line = f"[{ts}] [{tag:<6}] {message}"
        if self.on_event is not None:
            self.on_event(tag, message)
        if self.stream_live:
            with self._stream_lock:
                sys.stdout.write(line + "\n")
                sys.stdout.flush()

    def reset(self) -> None:
        """Resets all mutable assessment state cleanly for a new run."""
        with self._lock:
            self.target_url = self.raw_target_url
            self.scheme = ""
            self.hostname = ""
            self.base_url = ""
            self.target_port = 0
            self.last_duration_sec = 0.0

            self.execution_stats: Dict[str, Any] = {
                "total_checks": 0,
                "passed": 0,
                "failed": 0,
                "skipped": 0,
                "errors": 0,
                "executions": [],
            }
            self.findings: List[Finding] = []
            self.open_ports: List[int] = []
            self.closed_ports: List[int] = []
            self.sessions_list: List[Dict[str, Any]] = []
            self._raw_sessions_list: List[Dict[str, Any]] = []
            self.accounts_found: List[Dict[str, Any]] = []
            self.post_exploitation_diagnostics: Dict[str, Any] = {}

    def _throttle(self) -> None:
        """Applies optional pacing across threads to avoid overwhelming target services."""
        if self.min_request_interval <= 0:
            return
        with self._rate_lock:
            now = time.monotonic()
            elapsed = now - self._last_request_ts
            if elapsed < self.min_request_interval:
                time.sleep(self.min_request_interval - elapsed)
            self._last_request_ts = time.monotonic()

    def _record_execution(
        self,
        check_name: str,
        status: str,
        duration_sec: float = 0.0,
        finding: Optional[Finding] = None,
        error: Optional[str] = None,
    ) -> ExecutionResult:
        """Atomically records a check outcome, counters, finding, and execution entry."""
        rec = ExecutionResult(
            check_name=check_name,
            status=status,
            finding=finding,
            error=error,
            duration_sec=duration_sec,
        )
        with self._lock:
            self.execution_stats["total_checks"] += 1
            if status == "passed":
                self.execution_stats["passed"] += 1
            elif status == "failed":
                self.execution_stats["failed"] += 1
            elif status == "skipped":
                self.execution_stats["skipped"] += 1
            elif status == "error":
                self.execution_stats["errors"] += 1

            if finding is not None:
                self.findings.append(finding)

            self.execution_stats["executions"].append(rec.to_dict())
        return rec

    def _extract_hostname_from_netloc(self, netloc: str) -> str:
        """Extracts hostname/IP cleanly from URL authority (userinfo@host:port or [ipv6]:port)."""
        authority = netloc.strip()
        if "@" in authority:
            authority = authority.rsplit("@", 1)[1]

        if authority.startswith("["):
            end_bracket = authority.find("]")
            if end_bracket == -1:
                raise ValueError(f"Malformed IPv6 bracket in authority: {netloc}")
            host = authority[1:end_bracket]
            remainder = authority[end_bracket + 1 :]
            if remainder and not remainder.startswith(":"):
                raise ValueError(f"Unexpected characters after IPv6 host: {netloc}")
            ipaddress.IPv6Address(host.split("%", 1)[0])
            return host

        if ":" in authority:
            host, sep, port_part = authority.rpartition(":")
            if sep and port_part.isdigit():
                return host
            raise ValueError(f"Ambiguous colon or invalid port in authority: {netloc}")

        return authority

    def _extract_port_from_netloc(self, netloc: str, scheme: str) -> int:
        """Extracts and validates port (1-65535) or falls back to scheme default."""
        authority = netloc.strip()
        if "@" in authority:
            authority = authority.rsplit("@", 1)[1]

        port: Optional[int] = None
        if authority.startswith("["):
            end_bracket = authority.find("]")
            if end_bracket == -1:
                raise ValueError(f"Malformed IPv6 bracket in authority: {netloc}")
            remainder = authority[end_bracket + 1 :]
            if remainder:
                if not remainder.startswith(":") or not remainder[1:].isdigit():
                    raise ValueError(f"Invalid IPv6 port specification: {netloc}")
                port = int(remainder[1:])
        elif ":" in authority:
            _, _, port_str = authority.rpartition(":")
            if not port_str.isdigit():
                raise ValueError(f"Non-numeric port in authority: {netloc}")
            port = int(port_str)

        if port is None:
            port = 443 if scheme == "https" else 80

        if not (1 <= port <= 65535):
            raise ValueError(f"Port out of valid range (1-65535): {port}")
        return port

    def _format_host_for_url(self, host: str) -> str:
        """Wraps bare IPv6 literals in brackets when formatting URLs."""
        clean = host.split("%", 1)[0]
        try:
            ipaddress.IPv6Address(clean)
            return f"[{host}]"
        except ValueError:
            return host

    def validate_target(self) -> bool:
        """Validates scheme, hostname, and port, preserving query, fragment, and custom port."""
        t0 = time.monotonic()
        try:
            if not isinstance(self.raw_target_url, str) or not self.raw_target_url.strip():
                raise ValueError("Target URL must be a non-empty string")

            split = urlsplit(self.raw_target_url.strip())
            scheme = (split.scheme or "").lower()
            if scheme not in ALLOWED_SCHEMES:
                raise ValueError(f"Unsupported URL scheme '{split.scheme}'; allowed: {sorted(ALLOWED_SCHEMES)}")
            if not split.netloc:
                raise ValueError("Missing network authority (host) in URL")

            host = self._extract_hostname_from_netloc(split.netloc)
            if not host:
                raise ValueError("Empty hostname in URL authority")

            port = self._extract_port_from_netloc(split.netloc, scheme)
            url_host = self._format_host_for_url(host)

            is_default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
            authority_with_port = url_host if is_default_port else f"{url_host}:{port}"

            with self._lock:
                self.scheme = scheme
                self.hostname = host
                self.target_port = port
                self.base_url = f"{scheme}://{authority_with_port}"
                self.target_url = urlunsplit((scheme, authority_with_port, split.path or "/", split.query, split.fragment))

            self._record_execution(
                check_name="validate_target",
                status="passed",
                duration_sec=time.monotonic() - t0,
            )
            self._emit("TARGET", f"Validated {self.target_url} (port {self.target_port})")
            logger.info("Target validated: %s (port %d)", self.target_url, self.target_port)
            return True
        except Exception as exc:
            logger.error("Target validation failed: %s", exc)
            self._emit("TARGET", f"Validation failed: {exc}")
            self._record_execution(
                check_name="validate_target",
                status="failed",
                duration_sec=time.monotonic() - t0,
                error=str(exc),
            )
            return False

    def setup_session(self) -> None:
        """Initializes a reusable requests.Session with a timeout-enforcing adapter."""
        t0 = time.monotonic()
        if self.session is not None:
            self._record_execution("setup_session", "skipped", duration_sec=time.monotonic() - t0)
            return

        try:
            sess = requests.Session()
            adapter = TimeoutHTTPAdapter(
                timeout=self.timeout,
                pool_connections=self.max_workers,
                pool_maxsize=self.max_workers,
            )
            sess.mount("http://", adapter)
            sess.mount("https://", adapter)
            sess.headers.update(
                {
                    "User-Agent": "X-PLOIT/4.1",
                    "Accept": "*/*",
                    "Accept-Language": "en-US,en;q=0.9",
                    "Connection": "keep-alive",
                }
            )
            with self._lock:
                self.session = sess
            self._record_execution("setup_session", "passed", duration_sec=time.monotonic() - t0)
            self._emit("HTTP", "Session initialized with timeout adapter")
        except Exception as exc:
            logger.error("Session initialization failed: %s", exc)
            self._record_execution(
                check_name="setup_session",
                status="error",
                duration_sec=time.monotonic() - t0,
                error=str(exc),
            )

    def _get(self, url: str, allow_redirects: bool = True) -> requests.Response:
        """Centralized HTTP GET helper enforcing pacing and timeout."""
        if self.session is None:
            self.setup_session()
        assert self.session is not None
        self._throttle()
        return self.session.get(url, timeout=self.timeout, allow_redirects=allow_redirects)

    def port_scan(self, ports: Optional[List[int]] = None) -> List[ExecutionResult]:
        """Scans TCP ports across IPv4/IPv6 addresses using getaddrinfo and ThreadPoolExecutor."""
        t0 = time.monotonic()
        if not self.base_url or not self.hostname:
            self._record_execution("port_scan", "skipped", duration_sec=time.monotonic() - t0)
            return []

        ports_to_scan = ports if ports is not None else DEFAULT_PORTS
        for p in ports_to_scan:
            if not (1 <= p <= 65535):
                raise ValueError(f"Invalid port in scan list: {p}")

        self._emit("PORT", f"Scanning {len(ports_to_scan)} TCP ports on {self.hostname}...")
        host_literal = self.hostname.split("%", 1)[0]
        try:
            addr_info = socket.getaddrinfo(host_literal, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        except socket.gaierror as exc:
            logger.error("DNS/address resolution failed for %s: %s", host_literal, exc)
            self._record_execution(
                check_name="port_scan",
                status="error",
                duration_sec=time.monotonic() - t0,
                error=str(exc),
            )
            return []

        endpoints: List[Tuple[int, Tuple[Any, ...]]] = []
        seen_sockaddrs = set()
        for family, socktype, proto, _, sockaddr in addr_info:
            if sockaddr not in seen_sockaddrs:
                seen_sockaddrs.add(sockaddr)
                endpoints.append((family, sockaddr))

        def _probe_port(port: int) -> Tuple[int, str, Optional[str], Optional[str], float]:
            p_t0 = time.monotonic()
            last_err: Optional[str] = None
            any_error = False
            for family, base_addr in endpoints:
                target_addr = (base_addr[0], port) + base_addr[2:]
                try:
                    with closing(socket.socket(family, socket.SOCK_STREAM)) as sock:
                        sock.settimeout(self.timeout)
                        rc = sock.connect_ex(target_addr)
                        if rc == 0:
                            addr_family_name = "IPv6" if family == socket.AF_INET6 else "IPv4"
                            return (port, "open", addr_family_name, None, time.monotonic() - p_t0)
                except Exception as exc:
                    any_error = True
                    last_err = str(exc)
            if any_error:
                return (port, "error", None, last_err, time.monotonic() - p_t0)
            return (port, "closed", None, None, time.monotonic() - p_t0)

        results: List[ExecutionResult] = []
        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            future_map = {pool.submit(_probe_port, p): p for p in ports_to_scan}
            for fut in as_completed(future_map):
                port_num = future_map[fut]
                try:
                    port, status, addr_family, err, p_dur = fut.result()
                    if status == "open":
                        with self._lock:
                            if port not in self.open_ports:
                                self.open_ports.append(port)
                        finding = Finding(
                            id=f"PORT_OPEN_{port}",
                            category="Network Exposure",
                            severity="low",
                            title=f"TCP Port {port} Open",
                            description=f"Port {port} accepted connections on {self.hostname} ({addr_family}).",
                            target_url=self.target_url,
                            evidence={"hostname": self.hostname, "port": port, "family": addr_family},
                        )
                        results.append(self._record_execution(f"port_{port}", "passed", duration_sec=p_dur, finding=finding))
                        self._emit("PORT", f"OPEN  {self.hostname}:{port} ({addr_family}) [{p_dur:.3f}s]")
                    elif status == "closed":
                        with self._lock:
                            if port not in self.closed_ports:
                                self.closed_ports.append(port)
                        results.append(self._record_execution(f"port_{port}", "failed", duration_sec=p_dur))
                    else:
                        results.append(self._record_execution(f"port_{port}", "error", duration_sec=p_dur, error=err))
                        self._emit("PORT", f"ERROR {self.hostname}:{port} -> {err}")
                except Exception as exc:
                    logger.error("Future error on port %d: %s", port_num, exc)
                    results.append(self._record_execution(f"port_{port_num}", "error", error=str(exc)))

        return results

    def _inspect_cookie_attributes(self, cookie_obj: Any, name: str, raw_value: str) -> Dict[str, Any]:
        """Extracts cookie security metadata (Secure, HttpOnly, SameSite, expires) with configurable redaction."""
        rest = getattr(cookie_obj, "_rest", {}) or {}
        has_httponly = any(k.lower() == "httponly" for k in rest.keys())
        samesite_val = None
        for k, v in rest.items():
            if k.lower() == "samesite":
                samesite_val = v if v is not None else "Present"
                break

        expires_ts = getattr(cookie_obj, "expires", None)
        is_expired = bool(expires_ts is not None and expires_ts <= time.time())

        entry: Dict[str, Any] = {
            "name": name,
            "value": format_cookie_value(raw_value, redact=self.redact_cookies),
            "redacted": self.redact_cookies,
            "value_length": len(raw_value),
            "domain": getattr(cookie_obj, "domain", None),
            "path": getattr(cookie_obj, "path", "/"),
            "secure": bool(getattr(cookie_obj, "secure", False)),
            "httponly": has_httponly,
            "samesite": samesite_val,
            "expires": expires_ts,
            "expired": is_expired,
        }
        if self.redact_cookies:
            entry["redacted_value"] = redact_value(raw_value)
        return entry

    def extract_cookies(self) -> Optional[Dict[str, str]]:
        """Fetches target URL, records cookie metadata, and returns cookie map (redacted by default)."""
        t0 = time.monotonic()
        if not self.base_url:
            self._record_execution("extract_cookies", "skipped", duration_sec=time.monotonic() - t0)
            return None

        try:
            resp = self._get(self.base_url, allow_redirects=True)
            cookie_jar_map: Dict[str, Any] = {}
            for c in resp.cookies:
                cookie_jar_map[c.name] = c
            if self.session is not None:
                for c in self.session.cookies:
                    if c.name not in cookie_jar_map:
                        cookie_jar_map[c.name] = c

            raw_dict = resp.cookies.get_dict()
            if self.session is not None:
                for k, v in self.session.cookies.get_dict().items():
                    raw_dict.setdefault(k, v)

            if not raw_dict:
                finding = Finding(
                    id="NO_COOKIES",
                    category="Session Management",
                    severity="info",
                    title="No Cookies Set",
                    description="Target response did not set cookies.",
                    target_url=self.target_url,
                    evidence={"status_code": resp.status_code},
                )
                self._record_execution(
                    "extract_cookies",
                    "failed",
                    duration_sec=time.monotonic() - t0,
                    finding=finding,
                )
                self._emit("COOKIE", f"No cookies returned (HTTP {resp.status_code})")
                return None

            inspected_entries: List[Dict[str, Any]] = []
            raw_entries: List[Dict[str, Any]] = []
            cookie_map: Dict[str, str] = {}
            weak_cookies: List[str] = []

            if not self.redact_cookies:
                logger.warning("Cookie unredaction is enabled; raw session values will be retained in memory/reports.")

            for name, val in raw_dict.items():
                val_str = str(val)
                cookie_map[name] = format_cookie_value(val_str, redact=self.redact_cookies)
                cookie_obj = cookie_jar_map.get(name)
                meta = self._inspect_cookie_attributes(cookie_obj, name, val_str)
                source = "response" if name in resp.cookies else "session"
                meta["source"] = source
                inspected_entries.append(meta)
                raw_entries.append({"name": name, "raw_value": val_str, "source": source})

                if self.scheme == "https" and (not meta["secure"] or not meta["httponly"]):
                    weak_cookies.append(name)
                self._emit(
                    "COOKIE",
                    f"{name} len={len(val_str)} secure={meta['secure']} httponly={meta['httponly']} samesite={meta['samesite']}",
                )

            with self._lock:
                self.sessions_list = inspected_entries
                self._raw_sessions_list = raw_entries

            severity = "medium" if weak_cookies else "info"
            redaction_note = "values redacted" if self.redact_cookies else "raw values unredacted"
            finding = Finding(
                id="COOKIE_METADATA_AUDIT",
                category="Session Management",
                severity=severity,
                title="Cookie Attributes & Session Snapshot",
                description=f"Inspected {len(inspected_entries)} cookie(s); {redaction_note}.",
                target_url=self.target_url,
                evidence={
                    "cookie_count": len(inspected_entries),
                    "redacted": self.redact_cookies,
                    "cookies": inspected_entries,
                    "missing_flags_over_https": weak_cookies,
                },
            )
            self._record_execution(
                "extract_cookies",
                "passed",
                duration_sec=time.monotonic() - t0,
                finding=finding,
            )
            return cookie_map
        except Exception as exc:
            logger.error("Cookie extraction failed: %s", exc)
            self._record_execution(
                check_name="extract_cookies",
                status="error",
                duration_sec=time.monotonic() - t0,
                error=str(exc),
            )
            return None

    def session_pool(self) -> List[Finding]:
        """Evaluates session/cookie entries for shared/identical raw values across distinct keys."""
        t0 = time.monotonic()
        with self._lock:
            raw_entries = list(self._raw_sessions_list)
            fallback_entries = list(self.sessions_list)

        if not raw_entries and not fallback_entries:
            self._record_execution("session_pool", "skipped", duration_sec=time.monotonic() - t0)
            return []

        value_to_keys: Dict[str, List[str]] = defaultdict(list)
        if raw_entries:
            for item in raw_entries:
                value_to_keys[str(item.get("raw_value", ""))].append(str(item.get("name", "")))
        else:
            for item in fallback_entries:
                value_to_keys[str(item.get("value", item.get("redacted_value", "")))].append(str(item.get("name", "")))

        shared_groups = {
            format_cookie_value(rv, redact=self.redact_cookies): keys
            for rv, keys in value_to_keys.items()
            if len(keys) > 1
        }
        if shared_groups:
            finding = Finding(
                id="SESSION_SHARED_VALUES",
                category="Session Management",
                severity="medium",
                title="Identical Values Across Multiple Cookie Names",
                description="Multiple distinct cookie names share identical raw values, warranting session-handling review.",
                target_url=self.target_url,
                evidence={"redacted": self.redact_cookies, "shared_value_groups": shared_groups},
            )
            self._record_execution("session_pool", "passed", duration_sec=time.monotonic() - t0, finding=finding)
            self._emit("POOL", f"Shared raw values detected across {len(shared_groups)} group(s)")
            return [finding]

        finding = Finding(
            id="SESSION_POOL_NORMAL",
            category="Session Management",
            severity="info",
            title="Distinct Session Cookie Values",
            description="No identical raw values shared across multiple cookie names.",
            target_url=self.target_url,
            evidence={"redacted": self.redact_cookies, "inspected_count": len(raw_entries or fallback_entries)},
        )
        self._record_execution("session_pool", "passed", duration_sec=time.monotonic() - t0, finding=finding)
        self._emit("POOL", "All observed cookies have distinct raw values")
        return [finding]

    def auth_header_audit(self, endpoints: Optional[List[str]] = None) -> List[Finding]:
        """Probes authentication endpoints and assesses basic transport/header posture."""
        t0 = time.monotonic()
        if not self.base_url:
            self._record_execution("auth_header_audit", "skipped", duration_sec=time.monotonic() - t0)
            return []

        paths = endpoints if endpoints is not None else AUTH_PATHS
        findings: List[Finding] = []

        for path in paths:
            ep = path if path.startswith("/") else f"/{path}"
            url = f"{self.base_url}{ep}"
            ep_t0 = time.monotonic()
            try:
                resp = self._get(url, allow_redirects=False)
                headers_lower = {k.lower(): v for k, v in resp.headers.items()}
                has_www_auth = "www-authenticate" in headers_lower
                has_hsts = "strict-transport-security" in headers_lower
                has_csp = "content-security-policy" in headers_lower

                if resp.status_code >= 500:
                    self._record_execution(
                        f"auth_probe:{ep}",
                        "error",
                        duration_sec=time.monotonic() - ep_t0,
                        error=f"HTTP {resp.status_code}",
                    )
                    self._emit("AUTH", f"{ep:<20} -> HTTP {resp.status_code} (error)")
                    continue

                status = "passed"
                severity = "info"
                if self.scheme == "http" and resp.status_code in (200, 301, 302):
                    severity = "medium"
                elif self.scheme == "https" and not has_hsts and resp.status_code in (200, 301, 302):
                    severity = "low"

                finding = Finding(
                    id=f"AUTH_SURFACE{ep.replace('/', '_').replace('.', '_').upper()}",
                    category="Authentication Posture",
                    severity=severity,
                    title=f"Auth Endpoint {ep} (HTTP {resp.status_code})",
                    description=(
                        f"Endpoint {ep} returned HTTP {resp.status_code}; transport/header checks inspect "
                        "scheme, HSTS, CSP, and WWW-Authenticate presence (does not verify credential/session logic)."
                    ),
                    target_url=url,
                    evidence={
                        "status_code": resp.status_code,
                        "scheme": self.scheme,
                        "hsts_present": has_hsts,
                        "csp_present": has_csp,
                        "www_authenticate_present": has_www_auth,
                        "client_error_4xx": 400 <= resp.status_code < 500,
                    },
                )
                findings.append(finding)
                self._record_execution(
                    f"auth_probe:{ep}",
                    status,
                    duration_sec=time.monotonic() - ep_t0,
                    finding=finding,
                )
                self._emit("AUTH", f"{ep:<20} -> HTTP {resp.status_code} (hsts={has_hsts}, csp={has_csp})")
            except Exception as exc:
                logger.warning("Auth endpoint probe failed for %s: %s", ep, exc)
                self._record_execution(
                    f"auth_probe:{ep}",
                    "error",
                    duration_sec=time.monotonic() - ep_t0,
                    error=str(exc),
                )
                self._emit("AUTH", f"{ep:<20} -> ERROR {exc}")

        if not findings:
            self._record_execution("auth_header_audit", "failed", duration_sec=time.monotonic() - t0)
        return findings

    def account_discovery(self) -> List[Finding]:
        """Checks public metadata/header hints for non-sensitive service/account identifiers."""
        t0 = time.monotonic()
        if not self.base_url:
            self._record_execution("account_discovery", "skipped", duration_sec=time.monotonic() - t0)
            return []

        try:
            resp = self._get(self.base_url, allow_redirects=True)
            discovered: List[Dict[str, Any]] = []
            for hdr in ("server", "x-powered-by", "x-aspnet-version"):
                if hdr in resp.headers:
                    discovered.append({"source": f"header:{hdr}", "value": resp.headers[hdr]})

            with self._lock:
                self.accounts_found = discovered

            finding = Finding(
                id="SERVICE_BANNER_DISCOVERY",
                category="Reconnaissance",
                severity="info",
                title="Public Service Header Identifiers",
                description="Recorded public banner/version headers without brute-force enumeration.",
                target_url=self.target_url,
                evidence={"identifiers": discovered},
            )
            self._record_execution(
                "account_discovery",
                "passed",
                duration_sec=time.monotonic() - t0,
                finding=finding,
            )
            banners = ", ".join(f"{d['source']}={d['value']}" for d in discovered) or "none"
            self._emit("BANNER", banners)
            return [finding]
        except Exception as exc:
            self._record_execution(
                "account_discovery",
                "error",
                duration_sec=time.monotonic() - t0,
                error=str(exc),
            )
            return []

    def local_health_probe(self, wait_timeout_sec: float = 0.25) -> Dict[str, Any]:
        """Binds a local loopback socket, verifies an actual client connect/exchange, and stops cleanly."""
        t0 = time.monotonic()
        stop_event = threading.Event()
        ready_event = threading.Event()
        port_holder: List[int] = []
        server_err: List[str] = []

        def _loopback_server() -> None:
            try:
                with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as srv:
                    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    srv.bind(("127.0.0.1", 0))
                    srv.listen(1)
                    srv.settimeout(0.05)
                    port_holder.append(srv.getsockname()[1])
                    ready_event.set()

                    while not stop_event.is_set():
                        try:
                            conn, _ = srv.accept()
                            with closing(conn):
                                conn.settimeout(0.2)
                                payload = conn.recv(64)
                                if payload:
                                    conn.sendall(b"OK")
                        except socket.timeout:
                            continue
            except Exception as exc:
                server_err.append(str(exc))
                ready_event.set()

        thread = threading.Thread(target=_loopback_server, name="loopback-health-probe", daemon=True)
        thread.start()

        client_verified = False
        try:
            if ready_event.wait(timeout=1.0) and port_holder:
                port = port_holder[0]
                with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as cli:
                    cli.settimeout(0.5)
                    cli.connect(("127.0.0.1", port))
                    cli.sendall(b"PING")
                    ack = cli.recv(16)
                    client_verified = ack == b"OK"
            stop_event.wait(timeout=wait_timeout_sec)
        finally:
            stop_event.set()
            thread.join(timeout=1.0)

        still_alive = thread.is_alive()
        probe_info = {
            "host": "127.0.0.1",
            "port": port_holder[0] if port_holder else None,
            "client_connected_and_verified": client_verified,
            "thread_alive_after_join": still_alive,
            "server_error": server_err[0] if server_err else None,
        }

        if still_alive:
            logger.warning("Loopback probe thread still alive after join timeout")
            self._record_execution(
                "local_health_probe",
                "error",
                duration_sec=time.monotonic() - t0,
                error="Probe thread did not terminate within join timeout",
            )
            self._emit("PROBE", "Loopback thread remained alive after join timeout")
        elif client_verified:
            self._record_execution("local_health_probe", "passed", duration_sec=time.monotonic() - t0)
            self._emit("PROBE", f"Loopback verified on 127.0.0.1:{probe_info['port']}")
        else:
            self._record_execution(
                "local_health_probe",
                "failed",
                duration_sec=time.monotonic() - t0,
                error=server_err[0] if server_err else "Client connection verification failed",
            )
            self._emit("PROBE", "Loopback verification failed")
        return probe_info

    def post_exploitation_readiness_check(self) -> Dict[str, Any]:
        """Non-intrusive diagnostic check of local execution context (no persistence/lateral/privesc actions)."""
        t0 = time.monotonic()
        try:
            uid = os.geteuid() if hasattr(os, "geteuid") else None
            cwd_writable = os.access(os.getcwd(), os.W_OK)
            diagnostics = {
                "mode": "safe_read_only_diagnostic",
                "uid": uid,
                "privileged_uid_zero": uid == 0 if uid is not None else False,
                "cwd_writable": cwd_writable,
                "persistence_actions_performed": False,
                "lateral_movement_performed": False,
                "privilege_escalation_performed": False,
            }
            with self._lock:
                self.post_exploitation_diagnostics = diagnostics

            finding = Finding(
                id="POST_EXPLOIT_READINESS",
                category="Post-Exploitation Readiness",
                severity="info",
                title="Local Runtime & Privilege Context Diagnostic",
                description="Captured read-only runtime privilege and workspace writeability context without executing C2, persistence, lateral movement, or privilege escalation.",
                target_url=self.target_url,
                evidence=diagnostics,
            )
            self._record_execution(
                "post_exploitation_readiness",
                "passed",
                duration_sec=time.monotonic() - t0,
                finding=finding,
            )
            self._emit("DIAG", f"uid={uid} root={uid == 0} cwd_writable={cwd_writable}")
            return diagnostics
        except Exception as exc:
            self._record_execution(
                "post_exploitation_readiness",
                "error",
                duration_sec=time.monotonic() - t0,
                error=str(exc),
            )
            return {}

    def dumper(self) -> Dict[str, Any]:
        """Produces a thread-safe deep-copied snapshot of assessment state and statistics."""
        with self._lock:
            stats_copy = copy.deepcopy(self.execution_stats)
            findings_copy = [f.to_dict() for f in self.findings]
            open_ports_copy = list(self.open_ports)
            closed_ports_copy = list(self.closed_ports)
            sessions_copy = copy.deepcopy(self.sessions_list)
            accounts_copy = copy.deepcopy(self.accounts_found)
            diag_copy = copy.deepcopy(self.post_exploitation_diagnostics)
            target_url = self.target_url
            base_url = self.base_url
            target_port = self.target_port
            duration = self.last_duration_sec
            cookies_redacted = self.redact_cookies

        return {
            "framework": "X-PLOIT",
            "engineered_by": "DaddyG",
            "cookies_redacted": cookies_redacted,
            "target": target_url,
            "base_url": base_url,
            "target_port": target_port,
            "duration_sec": round(duration, 6),
            "execution_stats": stats_copy,
            "open_ports": open_ports_copy,
            "closed_ports": closed_ports_copy,
            "session_count": len(sessions_copy),
            "sessions": sessions_copy,
            "findings_summary": {
                "critical": sum(1 for f in findings_copy if f["severity"] == "critical"),
                "high": sum(1 for f in findings_copy if f["severity"] == "high"),
                "medium": sum(1 for f in findings_copy if f["severity"] == "medium"),
                "low": sum(1 for f in findings_copy if f["severity"] == "low"),
                "info": sum(1 for f in findings_copy if f["severity"] == "info"),
            },
            "findings_count": len(findings_copy),
            "accounts_found": accounts_copy,
            "post_exploitation_diagnostics": diag_copy,
            "timestamp": time.time(),
        }

    def parser(self, payload: Optional[str] = None) -> Dict[str, Any]:
        """Parses and validates required keys and field data types for JSON assessment payloads."""
        try:
            raw_json = payload if payload is not None else json.dumps(self.dumper())
            parsed = json.loads(raw_json)
            if not isinstance(parsed, dict):
                return {"status": "error", "reason": "Root JSON value must be an object", "data": None}

            type_errors: List[str] = []
            if "target" not in parsed or not isinstance(parsed["target"], str):
                type_errors.append("'target' must be a present str")
            if "execution_stats" not in parsed or not isinstance(parsed["execution_stats"], dict):
                type_errors.append("'execution_stats' must be a present dict")
            else:
                stats = parsed["execution_stats"]
                for counter_key in ("total_checks", "passed", "failed", "skipped", "errors"):
                    if counter_key not in stats or not isinstance(stats[counter_key], int) or isinstance(stats[counter_key], bool):
                        type_errors.append(f"'execution_stats.{counter_key}' must be an int")
                if "executions" not in stats or not isinstance(stats["executions"], list):
                    type_errors.append("'execution_stats.executions' must be a list")

            if type_errors:
                for err in type_errors:
                    logger.warning("Schema validation error: %s", err)
                return {
                    "status": "partial",
                    "data": parsed,
                    "validation_passed": False,
                    "errors": type_errors,
                }

            return {
                "status": "success",
                "data": parsed,
                "validation_passed": True,
                "errors": [],
            }
        except json.JSONDecodeError as exc:
            logger.error("JSON parsing error: %s", exc)
            return {"status": "error", "reason": str(exc), "data": None}

    def generate_summary(self, findings_list: Optional[List[Finding]] = None) -> Dict[str, Any]:
        """Generates a structured summary with a deep copy of execution_stats (without duplicating executions)."""
        with self._lock:
            items = list(self.findings) if findings_list is None else list(findings_list)
            stats_deep = copy.deepcopy(self.execution_stats)
            stats_deep.pop("executions", None)
            target_url = self.target_url
            base_url = self.base_url
            duration = self.last_duration_sec
            cookies_redacted = self.redact_cookies

        severity_counts: Dict[str, int] = defaultdict(int)
        for item in items:
            severity_counts[item.severity] += 1

        return {
            "framework": "X-PLOIT",
            "engineered_by": "DaddyG",
            "cookies_redacted": cookies_redacted,
            "target": target_url,
            "base_url": base_url,
            "duration_sec": round(duration, 6),
            "execution_stats": stats_deep,
            "summary_statistics": {
                "total_findings": len(items),
                "by_severity": dict(severity_counts),
            },
            "high_priority": [f.to_dict() for f in items if f.severity in ("critical", "high")],
            "timestamp": time.time(),
            "version": "4.1",
        }

    def validate_consistency(self, report_obj: Dict[str, Any]) -> Tuple[bool, List[str]]:
        """Verifies internal consistency across counters, execution records, and findings."""
        issues: List[str] = []
        stats = report_obj.get("snapshot", {}).get("execution_stats", {})
        executions = stats.get("executions", [])
        findings = report_obj.get("findings", [])

        total_checks = stats.get("total_checks", 0)
        passed = stats.get("passed", 0)
        failed = stats.get("failed", 0)
        skipped = stats.get("skipped", 0)
        errors = stats.get("errors", 0)

        if passed + failed + skipped + errors != total_checks:
            issues.append(
                f"Counter sum mismatch: passed({passed})+failed({failed})+skipped({skipped})+errors({errors}) != total_checks({total_checks})"
            )

        if len(executions) != total_checks:
            issues.append(f"Executions count ({len(executions)}) != total_checks ({total_checks})")

        exec_finding_ids = [
            e["finding"]["id"] for e in executions if isinstance(e, dict) and isinstance(e.get("finding"), dict)
        ]
        report_finding_ids = [f.get("id") for f in findings if isinstance(f, dict)]
        if exec_finding_ids != report_finding_ids:
            issues.append("Findings in report do not match findings recorded in execution_stats.executions")

        summary_total = report_obj.get("summary", {}).get("summary_statistics", {}).get("total_findings")
        if summary_total is not None and summary_total != len(findings):
            issues.append(f"Summary total_findings ({summary_total}) != findings list length ({len(findings)})")

        return (len(issues) == 0, issues)

    @staticmethod
    def _compute_report_sha256(report_without_hash: Dict[str, Any]) -> str:
        """Computes canonical SHA-256 digest over the report dictionary excluding 'sha256'."""
        canonical = json.dumps(report_without_hash, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @classmethod
    def verify_report_integrity(cls, report_obj: Dict[str, Any]) -> bool:
        """Verifies SHA-256 digest by stripping 'sha256' and recomputing over the remaining payload."""
        if not isinstance(report_obj, dict):
            return False
        stored_digest = report_obj.get("sha256")
        if not isinstance(stored_digest, str) or not stored_digest:
            return False
        payload_without_hash = {k: v for k, v in report_obj.items() if k != "sha256"}
        expected_digest = cls._compute_report_sha256(payload_without_hash)
        return hashlib.compare_digest(stored_digest, expected_digest)

    def persist_results(
        self,
        all_findings: Optional[List[Finding]] = None,
        output_path: Optional[str] = None,
        fallback_path: Optional[str] = None,
    ) -> Optional[str]:
        """Atomically writes a consistent JSON report with SHA-256 integrity hash and error fallback."""
        with self._lock:
            snapshot = self.dumper()
            items = self.findings if all_findings is None else all_findings
            findings_serialized = [f.to_dict() for f in items]
            summary = self.generate_summary(items)

        report_payload: Dict[str, Any] = {
            "framework": "X-PLOIT",
            "engineered_by": "DaddyG",
            "cookies_redacted": snapshot["cookies_redacted"],
            "duration_sec": snapshot["duration_sec"],
            "summary": summary,
            "snapshot": snapshot,
            "findings": findings_serialized,
        }
        consistent, consistency_issues = self.validate_consistency(report_payload)
        report_payload["consistency_check"] = {
            "passed": consistent,
            "issues": consistency_issues,
        }
        report_payload["sha256"] = self._compute_report_sha256(report_payload)

        primary_target = output_path or f"xploit_report_{int(time.time())}.json"
        candidates = [primary_target]
        if fallback_path and fallback_path != primary_target:
            candidates.append(fallback_path)
        default_fallback = os.path.join("/tmp", os.path.basename(primary_target))
        if default_fallback not in candidates:
            candidates.append(default_fallback)

        for target_file in candidates:
            try:
                parent_dir = os.path.dirname(os.path.abspath(target_file))
                os.makedirs(parent_dir, exist_ok=True)
                tmp_file = f"{target_file}.tmp.{os.getpid()}.{threading.get_ident()}"
                with open(tmp_file, "w", encoding="utf-8") as handle:
                    json.dump(report_payload, handle, indent=2, ensure_ascii=False)
                os.replace(tmp_file, target_file)
                logger.info("Persisted verified report to %s", target_file)
                return target_file
            except (PermissionError, OSError) as exc:
                logger.warning("Cannot write report to '%s': %s", target_file, exc)

        logger.error("Failed to persist report to any candidate path: %s", candidates)
        return None

    def run(
        self,
        persist: bool = True,
        output_path: Optional[str] = None,
        run_probe: bool = True,
        post_exploit_diag: bool = True,
    ) -> Optional[Dict[str, Any]]:
        """Executes a clean assessment workflow, records timing, and returns the final summary."""
        self.reset()
        t_start = time.monotonic()

        steps: List[Tuple[str, Callable[[], Any]]] = [
            ("setup_session", self.setup_session),
            ("port_scan", self.port_scan),
            ("extract_cookies", self.extract_cookies),
            ("session_pool", self.session_pool),
            ("auth_header_audit", self.auth_header_audit),
            ("account_discovery", self.account_discovery),
        ]
        if run_probe:
            steps.append(("local_health_probe", self.local_health_probe))
        if post_exploit_diag:
            steps.append(("post_exploitation_readiness", self.post_exploitation_readiness_check))

        if not self.validate_target():
            with self._lock:
                self.last_duration_sec = time.monotonic() - t_start
                for name, _ in steps:
                    self._record_execution(name, "skipped", error="Target validation failed")
            return self.generate_summary()

        for _step_name, fn in steps:
            fn()

        with self._lock:
            self.last_duration_sec = time.monotonic() - t_start

        final_summary = self.generate_summary()
        if persist:
            self.persist_results(output_path=output_path)

        logger.info(
            "Done target=%s checks=%d passed=%d failed=%d skipped=%d errors=%d findings=%d duration=%.2fs",
            final_summary["target"],
            final_summary["execution_stats"]["total_checks"],
            final_summary["execution_stats"]["passed"],
            final_summary["execution_stats"]["failed"],
            final_summary["execution_stats"]["skipped"],
            final_summary["execution_stats"]["errors"],
            final_summary["summary_statistics"]["total_findings"],
            final_summary["duration_sec"],
        )
        return final_summary


def main() -> None:
    parser = argparse.ArgumentParser(description="X-PLOIT Security Assessment Framework v4.1")
    parser.add_argument("target", help="Target URL (e.g., https://example.com:8443/app?env=prod#sec)")
    parser.add_argument("--timeout", type=float, default=5.0, help="Socket/HTTP timeout in seconds")
    parser.add_argument("--workers", type=int, default=16, help="Max worker threads")
    parser.add_argument("--interval", type=float, default=0.0, help="Min seconds between HTTP requests")
    parser.add_argument("--output", type=str, default=None, help="Output JSON report path")
    parser.add_argument("--no-persist", action="store_true", help="Skip writing report file")
    parser.add_argument("--no-probe", action="store_true", help="Skip local loopback health probe")
    parser.add_argument("--no-diag", action="store_true", help="Skip post-exploitation readiness diagnostic")
    parser.add_argument("--no-banner", action="store_true", help="Suppress ASCII banner output")
    parser.add_argument("--quiet", action="store_true", help="Disable live terminal activity streaming")
    parser.add_argument(
        "--unredact-cookies",
        action="store_true",
        help="Include raw session cookie values in findings and reports (authorized assessments only)",
    )
    args = parser.parse_args()

    if not args.no_banner:
        print_banner()

    fw = AssessmentFramework(
        target_url=args.target,
        timeout=args.timeout,
        max_workers=args.workers,
        min_request_interval=args.interval,
        redact_cookies=not args.unredact_cookies,
        stream_live=not args.quiet,
    )
    fw.run(
        persist=not args.no_persist,
        output_path=args.output,
        run_probe=not args.no_probe,
        post_exploit_diag=not args.no_diag,
    )


if __name__ == "__main__":
    main()