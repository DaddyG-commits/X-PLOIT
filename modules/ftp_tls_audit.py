from __future__ import annotations

import socket
import ssl
from contextlib import closing
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class FtpTlsAuditResult:
    host: str
    port: int = 21
    reachable: bool = False
    banner: str = ""
    features: List[str] = field(default_factory=list)
    auth_tls_supported: bool = False
    tls_handshake_ok: bool = False
    tls_protocol: Optional[str] = None
    tls_cipher: Optional[str] = None
    pbsz_ok: bool = False
    prot_p_ok: bool = False
    error: Optional[str] = None


def _recv_line(sock: socket.socket, bufsize: int = 2048) -> str:
    try:
        data = sock.recv(bufsize)
        return data.decode("utf-8", errors="replace").strip()
    except OSError:
        return ""


def audit_ftp_tls(host: str, port: int = 21, timeout: float = 4.0) -> FtpTlsAuditResult:
    """Non-intrusive FTPS negotiation audit (FEAT, AUTH TLS, PBSZ, PROT P; no auth attempts)."""
    result = FtpTlsAuditResult(host=host, port=port)

    try:
        with closing(socket.create_connection((host, port), timeout=timeout)) as sock:
            sock.settimeout(timeout)
            result.reachable = True
            result.banner = _recv_line(sock)

            sock.sendall(b"FEAT\r\n")
            feat_raw = _recv_line(sock)
            features = [ln.strip() for ln in feat_raw.splitlines() if ln.strip()]
            result.features = features
            feat_blob = " ".join(features).upper()
            result.auth_tls_supported = "AUTH TLS" in feat_blob or "AUTH SSL" in feat_blob

            sock.sendall(b"AUTH TLS\r\n")
            auth_resp = _recv_line(sock)
            if not auth_resp.startswith(("234", "334")):
                result.error = f"AUTH TLS rejected or unexpected: {auth_resp or 'empty'}"
                return result

            ctx = ssl.create_default_context()
            tls_sock = ctx.wrap_socket(sock, server_hostname=host)
            try:
                result.tls_handshake_ok = True
                result.tls_protocol = tls_sock.version()
                cipher = tls_sock.cipher()
                result.tls_cipher = cipher[0] if cipher else None

                tls_sock.sendall(b"PBSZ 0\r\n")
                pbsz_resp = _recv_line(tls_sock)
                result.pbsz_ok = pbsz_resp.startswith("200")

                tls_sock.sendall(b"PROT P\r\n")
                prot_resp = _recv_line(tls_sock)
                result.prot_p_ok = prot_resp.startswith("200")

                try:
                    tls_sock.sendall(b"QUIT\r\n")
                except OSError:
                    pass
            finally:
                tls_sock.close()

    except Exception as exc:
        result.error = str(exc)

    return result
