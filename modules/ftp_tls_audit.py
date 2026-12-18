from __future__ import annotations

import socket
import ssl
from contextlib import closing
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class FtpTlsAuditResult:
    host: str
    port: int = 21
    reachable: bool = False
    banner: str = ""
    features: List[str] = field(default_factory=list)
    auth_tls_supported: bool = False
    tls_handshake_ok: bool = False
    cert_verified: bool = False
    tls_protocol: Optional[str] = None
    tls_cipher: Optional[str] = None
    cert_info: Dict[str, Any] = field(default_factory=dict)
    pbsz_ok: bool = False
    prot_p_ok: bool = False
    error: Optional[str] = None


def _recv_line(sock: socket.socket, bufsize: int = 2048) -> str:
    try:
        data = sock.recv(bufsize)
        return data.decode("utf-8", errors="replace").strip()
    except OSError:
        return ""


def _extract_cert_info(tls_sock: ssl.SSLSocket) -> Dict[str, Any]:
    cert = tls_sock.getpeercert()
    if not cert:
        return {}
    subject = {
        k: v
        for rdn in cert.get("subject", ())
        for k, v in rdn
    }
    issuer = {
        k: v
        for rdn in cert.get("issuer", ())
        for k, v in rdn
    }
    sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    return {
        "subject": subject,
        "issuer": issuer,
        "sans": sans,
        "not_before": cert.get("notBefore"),
        "not_after": cert.get("notAfter"),
    }


def _build_ssl_context(allow_unverified_cert: bool) -> ssl.SSLContext:
    if allow_unverified_cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return ssl.create_default_context()


def audit_ftp_tls(
    host: str,
    port: int = 21,
    timeout: float = 4.0,
    allow_unverified_cert: bool = False,
) -> FtpTlsAuditResult:
    """Non-intrusive FTPS audit (FEAT, AUTH TLS, PBSZ, PROT P; no auth attempts).

    When ``allow_unverified_cert`` is False (default), strict CA verification is
    enforced and any trust error is reported in ``error``. When True, a
    fallback TLS handshake is attempted only after a verification failure so
    self-signed certificate diagnostics are still captured while keeping
    ``cert_verified=False``.
    """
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

            strict_ctx = _build_ssl_context(allow_unverified_cert=False)
            tls_sock: Optional[ssl.SSLSocket] = None
            verify_error: Optional[str] = None

            try:
                tls_sock = strict_ctx.wrap_socket(sock, server_hostname=host)
                result.cert_verified = True
            except ssl.SSLError as exc:
                verify_error = str(exc)
                if not allow_unverified_cert:
                    result.error = verify_error
                    return result

                # Reconnect cleanly for diagnostic inspection of an unverified cert.
                with closing(socket.create_connection((host, port), timeout=timeout)) as diag_sock:
                    diag_sock.settimeout(timeout)
                    _recv_line(diag_sock)
                    diag_sock.sendall(b"AUTH TLS\r\n")
                    diag_auth = _recv_line(diag_sock)
                    if not diag_auth.startswith(("234", "334")):
                        result.error = f"{verify_error}; retry AUTH TLS failed: {diag_auth or 'empty'}"
                        return result

                    diag_ctx = _build_ssl_context(allow_unverified_cert=True)
                    tls_sock = diag_ctx.wrap_socket(diag_sock, server_hostname=host)
                    result.cert_verified = False
                    result.error = verify_error

            try:
                result.tls_handshake_ok = True
                result.tls_protocol = tls_sock.version()
                cipher = tls_sock.cipher()
                result.tls_cipher = cipher[0] if cipher else None
                result.cert_info = _extract_cert_info(tls_sock)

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
