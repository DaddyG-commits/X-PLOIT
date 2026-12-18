from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List
import requests


@dataclass
class RoleCheckResult:
    role: str
    path: str
    status: int
    location: str
    unexpected_access: bool


def run_rbac_matrix(
    base_url: str,
    roles: Dict[str, Dict[str, str]],
    paths: List[str],
    timeout: float = 5.0,
    user_agent: str = "X-PLOIT-RBAC/4.6",
) -> List[RoleCheckResult]:
    """Replay authorized test sessions against routes to detect broken access control."""
    base = base_url.rstrip("/")
    results: List[RoleCheckResult] = []

    for role, cookies in roles.items():
        with requests.Session() as session:
            session.headers.setdefault("User-Agent", user_agent)
            if cookies:
                session.cookies.update(cookies)

            for path in paths:
                norm = path if path.startswith("/") else f"/{path}"
                resp = session.get(f"{base}{norm}", allow_redirects=False, timeout=timeout)
                location = resp.headers.get("Location", "")
                is_admin_route = norm.startswith("/admin") or "/admin" in norm
                unexpected = role.lower() != "admin" and resp.status_code == 200 and is_admin_route
                results.append(
                    RoleCheckResult(
                        role=role,
                        path=norm,
                        status=resp.status_code,
                        location=location,
                        unexpected_access=unexpected,
                    )
                )

    return results
