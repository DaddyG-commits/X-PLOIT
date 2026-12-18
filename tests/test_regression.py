from __future__ import annotations

import http.cookies
import json
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional, Tuple

from modules.ftp_tls_audit import audit_ftp_tls
from modules.session_rbac_check import run_rbac_matrix
from xploit import TargetValidator, XPLoitOrchestrator, audit_set_cookie_headers


class _ControlledHttpHandler(BaseHTTPRequestHandler):
    """Minimal local HTTP app for RBAC, cookie-audit, and orchestrator tests."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        return

    def _cookies(self) -> http.cookies.SimpleCookie:
        jar = http.cookies.SimpleCookie()
        raw = self.headers.get("Cookie", "")
        if raw:
            jar.load(raw)
        return jar

    def _role(self) -> str:
        jar = self._cookies()
        if "role" in jar:
            return jar["role"].value
        return "guest"

    def _send_json(
        self,
        status: int,
        payload: dict,
        extra_headers: Optional[list[Tuple[str, str]]] = None,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.send_header("Set-Cookie", "XSRF-TOKEN=abc; Path=/; SameSite=Lax")
        self.send_header("Set-Cookie", "jbfx_session=sess1; Path=/; HttpOnly; Secure; SameSite=Lax")
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        role = self._role()

        if path == "/":
            self._send_json(200, {"service": "local-test-app", "role": role})
        elif path == "/login":
            self._send_json(200, {"login": True})
        elif path == "/dashboard":
            if role == "guest":
                self._send_json(302, {"redirect": "/login"}, [("Location", "/login")])
            else:
                self._send_json(200, {"dashboard": True, "role": role})
        elif path == "/admin":
            if role == "admin":
                self._send_json(200, {"admin": True, "role": role})
            else:
                self._send_json(403, {"error": "forbidden", "role": role})
        else:
            self._send_json(404, {"error": "not_found"})


class _LocalHttpServer:
    def __init__(self) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _ControlledHttpHandler)
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "_LocalHttpServer":
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.server.shutdown()
        self.server.server_close()


class _ControlledFtpServer:
    """Controlled local FTP server supporting FEAT and optional AUTH TLS."""

    def __init__(self, ssl_context: Optional[ssl.SSLContext] = None, reject_auth_tls: bool = False) -> None:
        self.ssl_context = ssl_context
        self.reject_auth_tls = reject_auth_tls
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(5)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break

            with conn:
                conn.settimeout(2.0)
                conn.sendall(b"220 Local Controlled FTP Ready\r\n")
                active_conn: socket.socket = conn

                while not self._stop.is_set():
                    try:
                        data = active_conn.recv(1024)
                    except (TimeoutError, OSError, ssl.SSLError):
                        break
                    if not data:
                        break

                    cmd = data.decode("utf-8", errors="ignore").strip().upper()
                    if cmd == "FEAT":
                        active_conn.sendall(
                            b"211-Extensions supported:\r\nAUTH TLS\r\nPBSZ\r\nPROT\r\n211 End.\r\n"
                        )
                    elif cmd == "AUTH TLS":
                        if self.reject_auth_tls or self.ssl_context is None:
                            active_conn.sendall(b"534 Policy requires SSL\r\n")
                            break
                        active_conn.sendall(b"234 Proceed with negotiation.\r\n")
                        try:
                            tls_conn = self.ssl_context.wrap_socket(conn, server_side=True)
                        except ssl.SSLError:
                            break
                        active_conn = tls_conn
                    elif cmd.startswith("PBSZ"):
                        active_conn.sendall(b"200 PBSZ=0 OK.\r\n")
                    elif cmd.startswith("PROT"):
                        active_conn.sendall(b"200 PROT OK.\r\n")
                    elif cmd == "QUIT":
                        active_conn.sendall(b"221 Goodbye.\r\n")
                        break
                    else:
                        active_conn.sendall(b"502 Command not implemented.\r\n")

                if active_conn is not conn:
                    try:
                        active_conn.close()
                    except OSError:
                        pass

    def __enter__(self) -> "_ControlledFtpServer":
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self._stop.set()
        self._sock.close()
        self._thread.join(timeout=2.0)


def _generate_self_signed_cert(tmpdir: str) -> Tuple[str, str]:
    cert_path = os.path.join(tmpdir, "cert.pem")
    key_path = os.path.join(tmpdir, "key.pem")
    openssl = shutil.which("openssl")
    if not openssl:
        raise unittest.SkipTest("openssl not available for local FTPS cert generation")

    subprocess.run(
        [
            openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key_path, "-out", cert_path, "-days", "1",
            "-subj", "/CN=127.0.0.1",
            "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert_path, key_path


class XPloitRegressionTests(unittest.TestCase):
    def test_validator_and_cookie_audit(self) -> None:
        validator = TargetValidator()
        ok, norm = validator.validate_url("127.0.0.1:8080")
        self.assertTrue(ok)
        self.assertEqual(norm, "http://127.0.0.1:8080/")

        audited = audit_set_cookie_headers([
            "XSRF-TOKEN=abc; Path=/; SameSite=Lax",
            "jbfx_session=sess1; Path=/; HttpOnly; Secure; SameSite=Lax",
        ])
        self.assertEqual(len(audited), 2)
        self.assertTrue(audited[1]["httponly"])
        self.assertTrue(audited[1]["secure"])

    def test_rbac_matrix_detects_privilege_boundary(self) -> None:
        with _LocalHttpServer() as srv:
            roles = {
                "guest": {},
                "user": {"role": "user"},
                "admin": {"role": "admin"},
            }
            results = run_rbac_matrix(srv.url, roles, ["/", "/dashboard", "/admin"], timeout=2.0)
            by_key = {(r.role, r.path): r for r in results}

            self.assertEqual(by_key[("guest", "/dashboard")].status, 302)
            self.assertEqual(by_key[("guest", "/admin")].status, 403)
            self.assertFalse(by_key[("guest", "/admin")].unexpected_access)
            self.assertEqual(by_key[("user", "/dashboard")].status, 200)
            self.assertEqual(by_key[("user", "/admin")].status, 403)
            self.assertEqual(by_key[("admin", "/admin")].status, 200)
            self.assertFalse(by_key[("admin", "/admin")].unexpected_access)

    def test_orchestrator_sync_path_scan_against_local_http(self) -> None:
        with _LocalHttpServer() as srv:
            orch = XPLoitOrchestrator(
                target_ports=[srv.port],
                scan_paths=["/", "/dashboard", "/admin", "/missing"],
                request_timeout=2.0,
                live_stream=False,
                audit_ftp=False,
            )
            session = orch._build_requests_session()
            try:
                orch._sync_path_scanner_requests(srv.url, session)
            finally:
                session.close()

            self.assertIn("/", orch.report.auth_paths_found)
            self.assertIn("/dashboard", orch.report.auth_paths_found)
            self.assertNotIn("/missing", orch.report.auth_paths_found)
            self.assertEqual(orch.report.total_checks, 4)

    def test_ftp_audit_rejects_missing_auth_tls(self) -> None:
        with _ControlledFtpServer(reject_auth_tls=True) as ftp:
            res = audit_ftp_tls("127.0.0.1", port=ftp.port, timeout=2.0)
            self.assertTrue(res.reachable)
            self.assertTrue(res.auth_tls_supported)
            self.assertFalse(res.tls_handshake_ok)
            self.assertIsNotNone(res.error)

    def test_ftps_self_signed_strict_vs_diagnostic(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cert_path, key_path = _generate_self_signed_cert(tmpdir)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)

            with _ControlledFtpServer(ssl_context=ctx) as ftps:
                strict_res = audit_ftp_tls(
                    "127.0.0.1",
                    port=ftps.port,
                    timeout=2.0,
                    allow_unverified_cert=False,
                )
                self.assertFalse(strict_res.cert_verified)
                self.assertFalse(strict_res.tls_handshake_ok)

                diag_res = audit_ftp_tls(
                    "127.0.0.1",
                    port=ftps.port,
                    timeout=2.0,
                    allow_unverified_cert=True,
                )
                self.assertFalse(diag_res.cert_verified)
                self.assertTrue(diag_res.tls_handshake_ok, msg=f"diag error: {diag_res.error}")
                self.assertTrue(diag_res.pbsz_ok)
                self.assertTrue(diag_res.prot_p_ok)


if __name__ == "__main__":
    unittest.main()
