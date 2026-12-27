"""Demo traffic: accountants issuing, browsing and downloading invoices.

Feeds the Grafana dashboard with realistic business activity (and, with ``--suspicious``,
an occasional mistake or snooping attempt that the security panels should show):

    INVOICE_DEMO_PASSWORD=... python demo/generate_traffic.py --url http://127.0.0.1:8000
    make demo-traffic

Standard library only. Use it ONLY against your own local instance. The pace stays below
the API's rate limits (30 invoices/min per user, 20 logins/min per IP).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import random
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

USERS = ("anna", "bartek", "celina")

BUYERS = (
    ("Gamma Software Sp. z o.o.", "ul. Długa 1\n80-827 Gdańsk"),
    ("Delta Retail Sp. j.", "ul. Piotrkowska 120\n90-006 Łódź"),
    ("Epsilon Transport S.A.", "al. Jerozolimskie 44\n00-024 Warszawa"),
    ("Zeta Medical Sp. z o.o.", "ul. Grunwaldzka 15\n60-780 Poznań"),
    ("Kawiarnia Pod Żurawiem", "ul. Ogarna 7\n80-826 Gdańsk"),
    ("Jan Kowalski", "ul. Słoneczna 3/5\n31-130 Kraków"),
)

CATALOG = (
    ("Audyt bezpieczeństwa aplikacji", "usł.", "4500.00", "23"),
    ("Konsultacje DevSecOps", "h", "250.00", "23"),
    ("Szkolenie OWASP Top 10", "os.", "1200.00", "23"),
    ("Licencja oprogramowania - 12 mies.", "szt.", "899.99", "23"),
    ("Transport krajowy", "km", "3.20", "8"),
    ("Podręcznik bezpiecznego kodowania", "szt.", "79.00", "5"),
    ("Usługa medyczna", "usł.", "300.00", "zw"),
)


def _nip() -> str:
    """Random, checksum-valid NIP (fictional)."""
    weights = (6, 5, 7, 2, 3, 4, 5, 6, 7)
    while True:
        digits = [random.randint(1, 9)] + [random.randint(0, 9) for _ in range(8)]
        check = sum(w * d for w, d in zip(weights, digits, strict=True)) % 11
        if check != 10:
            return "".join(map(str, digits)) + str(check)


def forged_token() -> str:
    """Unsigned JWT (alg=none) - built at runtime, the API must reject it with 401."""

    def b64url(part: dict[str, str]) -> str:
        return base64.urlsafe_b64encode(json.dumps(part).encode()).rstrip(b"=").decode()

    return f"{b64url({'alg': 'none'})}.{b64url({'sub': 'admin'})}."


@dataclass
class Session:
    base_url: str
    password: str
    tokens: dict[str, str] = field(default_factory=dict)
    companies: dict[str, list[str]] = field(default_factory=dict)
    invoices: dict[str, list[str]] = field(default_factory=dict)
    stats: dict[str, int] = field(default_factory=dict)

    def request(
        self, method: str, path: str, *, user: str | None = None, body: Any = None, token: str | None = None
    ) -> tuple[int, bytes]:
        headers = {"Content-Type": "application/json"}
        bearer = token if token is not None else (self.tokens.get(user) if user else None)
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base_url + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    def count(self, key: str) -> None:
        self.stats[key] = self.stats.get(key, 0) + 1

    def login(self, user: str, password: str | None = None) -> int:
        """Log in and remember the token and companies; returns the HTTP status (200 = logged in)."""
        status, body = self.request(
            "POST", "/api/v1/auth/login", body={"username": user, "password": password or self.password}
        )
        if status != 200:
            return status
        self.tokens[user] = json.loads(body)["access_token"]
        status, body = self.request("GET", "/api/v1/auth/me", user=user)
        self.companies[user] = [c["id"] for c in json.loads(body)["companies"]]
        return 200

    def call(self, method: str, path: str, user: str, body: Any = None) -> tuple[int, bytes]:
        """Authenticated call; logs in again once if the 15-minute token expired."""
        status, data = self.request(method, path, user=user, body=body)
        if status == 401 and self.login(user) == 200:
            status, data = self.request(method, path, user=user, body=body)
        return status, data

    # ----------------------------------------------------------------- activities ---

    def issue_invoice(self, user: str) -> None:
        name, address = random.choice(BUYERS)
        items = [
            {
                "description": d,
                "unit": u,
                "quantity": str(random.randint(1, 12)),
                "unit_price_net": p,
                "vat_rate": v,
            }
            for d, u, p, v in random.sample(CATALOG, k=random.randint(1, 4))
        ]
        payload = {
            "company_id": random.choice(self.companies[user]),
            "buyer": {"name": name, "address": address, "nip": None if name == "Jan Kowalski" else _nip()},
            "payment_days": random.choice((7, 14, 30)),
            "payment_method": random.choice(("transfer", "transfer", "card", "cash")),
            "items": items,
        }
        status, body = self.call("POST", "/api/v1/invoices", user, payload)
        if status == 201:
            invoice = json.loads(body)
            self.invoices.setdefault(user, []).append(invoice["id"])
            self.count("wystawione faktury")
            print(f"  {user:7} wystawia {invoice['number']:18} {invoice['totals']['gross']:>12} PLN  {name}")
        else:
            self.count(f"POST /invoices -> {status}")

    def download_pdf(self, user: str) -> None:
        if not self.invoices.get(user):
            return
        invoice_id = random.choice(self.invoices[user])
        status, body = self.call("GET", f"/api/v1/invoices/{invoice_id}/pdf", user)
        if status == 200 and body.startswith(b"%PDF-"):
            self.count("pobrane PDF")
        else:
            self.count(f"GET pdf -> {status}")

    def browse(self, user: str) -> None:
        query = random.choice(("", "?q=Sp.", "?q=Gamma", "?q=FV%2F", "?limit=5"))
        status, _ = self.call("GET", f"/api/v1/invoices{query}", user)
        self.count("przeglądanie listy" if status == 200 else f"GET list -> {status}")

    def suspicious(self) -> None:
        """Something the security panels should show - all of it is blocked by the API."""
        roll = random.random()
        if roll < 0.4 and self.invoices.get("anna"):
            # bartek (Beta only) tries an invoice of Alfa by its real id: IDOR -> 404 + authz.denied
            invoice_id = random.choice(self.invoices["anna"])
            status, _ = self.call("GET", f"/api/v1/invoices/{invoice_id}", "bartek")
            self.count(f"próba IDOR -> {status}")
            print(f"  ! bartek próbuje odczytać fakturę firmy Alfa -> HTTP {status}")
        elif roll < 0.7:
            status, _ = self.request(
                "POST", "/api/v1/auth/login", body={"username": "anna", "password": "zle-haslo"}
            )
            self.count(f"złe hasło -> {status}")
            print(f"  ! logowanie anny złym hasłem -> HTTP {status}")
        else:
            status, _ = self.request("GET", "/api/v1/auth/me", token=forged_token())
            self.count(f"sfałszowany token -> {status}")
            print(f"  ! token z alg=none -> HTTP {status}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--url", default="http://127.0.0.1:8000", help="base URL of the secure API")
    parser.add_argument("--duration", type=int, default=180, help="seconds to run (default 180)")
    parser.add_argument("--pace", type=float, default=1.5, help="mean pause between actions in seconds")
    parser.add_argument("--suspicious", action="store_true", help="add occasional blocked attack attempts")
    args = parser.parse_args()

    password = os.environ.get("INVOICE_DEMO_PASSWORD")
    if not password:
        print("Set INVOICE_DEMO_PASSWORD (make secrets prints it; `make demo-traffic` sets it for you).")
        return 2

    session = Session(base_url=args.url.rstrip("/"), password=password)
    for user in USERS:
        try:
            status = session.login(user)
        except urllib.error.URLError as exc:
            print(f"Cannot connect to {args.url} ({exc.reason}) - is the API running?")
            return 1
        if status == 429:
            print(f"Login of {user} is rate limited (HTTP 429), e.g. after the attacks. Retry in a minute.")
            return 1
        if status != 200:
            print(
                f"Login of {user} failed (HTTP {status}) - check INVOICE_DEMO_PASSWORD and that the API "
                "runs with demo data (INVOICE_SEED_DEMO_DATA)."
            )
            return 1

    print(f"Ruch demo przez {args.duration} s na {args.url} (Ctrl+C przerywa)")
    deadline = time.monotonic() + args.duration
    try:
        while time.monotonic() < deadline:
            user = random.choice(USERS)
            action = random.choices(
                (session.issue_invoice, session.download_pdf, session.browse), weights=(4, 3, 3)
            )[0]
            action(user)
            if args.suspicious and random.random() < 0.08:
                session.suspicious()
            time.sleep(random.uniform(0.3, 2 * args.pace - 0.3))
    except KeyboardInterrupt:
        print("\nprzerwano")

    print("\nPodsumowanie:")
    for key, value in sorted(session.stats.items()):
        print(f"  {key:28} {value}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
