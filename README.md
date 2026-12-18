# X-PLOIT
```text
 __  __        ____  _     ___ ___ _____
 \ \/ /       |  _ \| |   / _ \_ _|_   _|
  \  /  _____ | |_) | |  | | | | |  | |
  /  \ |_____||  __/| |__| |_| | |  | |
 /_/\_\       |_|   |_____\___/___| |_|

  [ X-PLOIT Security Assessment Framework v4.1 ]
  [ Engineered by: DaddyG                       ]

Modular Python security assessment runner with live terminal streaming, strict URL/authority validation, IPv4/IPv6 concurrent TCP port scanning, cookie metadata inspection (with optional unredaction), authentication endpoint header posture checks, consistent execution tracking, and SHA-256 verified JSON reporting.
Features
• Live Terminal Streaming: Streams [TARGET], [HTTP], [PORT], [COOKIE], [POOL], [AUTH], [BANNER], [PROBE], and [DIAG] activity in real time.
• Strict URL & Authority Parsing: Validates http/https schemes and port ranges (1–65535), handling IPv4, bracketed IPv6, custom ports, queries, and fragments.
• Concurrent IPv4/IPv6 Port Scanning: Resolves targets with socket.getaddrinfo(..., AF_UNSPEC) and scans 37 common TCP ports with per-port timing.
• Cookie Metadata & Configurable Redaction: Inspects Secure, HttpOnly, SameSite, Domain, Path, and expiration; evaluates raw cookie values internally in session_pool() to avoid false-positive collisions.
• Authentication Surface Audit: Probes common authentication endpoints and checks status codes, scheme, HSTS, CSP, and WWW-Authenticate headers.
• Consistent Reporting & Integrity: Atomically writes JSON reports with internal consistency verification and canonical SHA-256 digests (verify_report_integrity()).
Requirements
• Python 3.9+
• requests>=2.31.0,<3.0.0

# INSTALLATION:
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Usage
# Basic run with live terminal output and JSON report persistence
python main.py [https://example.com](https://example.com)

# Custom port, concurrency, and timeout
python main.py [https://example.com:8443/app](https://example.com:8443/app) --workers 24 --timeout 3.0

# Rate-paced scan with custom output path
python main.py [https://example.com](https://example.com) --interval 0.2 --output report.json

# Include raw (unredacted) session cookies (authorized assessments only)
python main.py [https://example.com](https://example.com) --unredact-cookies

# Quiet mode without ASCII banner or report file
python main.py [https://example.com](https://example.com) --quiet --no-banner --no-persist



