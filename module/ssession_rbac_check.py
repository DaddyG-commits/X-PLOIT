from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Dict, List
import requests


@dataclass
class RoleCheckResult:
    role: str
    path: str
    status: int
    unexpected_access: bool


def run_rbac_matrix(base_url: str, roles: Dict[str, Dict[str, str]], paths: List[str], timeout: float = 5.0) -> List[RoleCheckResult]:
    """Replay authorized test sessions against routes to detect broken access control."""
    base = base_url.rstrip("/")
    results: List[RoleCheckResult] = []

    for role, cookies in roles.items():
        with requests.Session() as session:
            session.cookies.update(cookies)
            for path in paths:
                norm = path if path.startswith("/") else f"/{path}"
                resp = session.get(f"{base}{norm}", allow_redirects=False, timeout=timeout)
                is_admin_route = norm.startswith("/admin") or "admin" in norm
                unexpected = role != "admin" and resp.status_code == 200 and is_admin_route
                results.append(RoleCheckResult(role=role, path=norm, status=resp.status_code, unexpected_access=unexpected))

    return results


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Authorized RBAC route matrix check")
    parser.add_argument("target", help="Base URL (staging/lab)")
    parser.add_argument("--config", required=True, help="JSON file with {'roles': {'user': {'cookie': 'val'}}}, 'paths': [...]}")
    args = parser.parse_args()

    with open(args.config, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)

    for item in run_rbac_matrix(args.target, cfg["roles"], cfg["paths"]):
        flag = "ALERT" if item.unexpected_access else "OK"
        print(f"[{flag}] role={item.role} path={item.path} status={item.status}")
