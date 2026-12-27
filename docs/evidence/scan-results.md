# Wyniki skanów bezpieczeństwa (dowody)

Wszystkie wyniki pochodzą z rzeczywistych uruchomień narzędzi w wersjach przypiętych
w [`Makefile`](../../Makefile) i [pipeline CI](../../.github/workflows/devsecops.yml).
Te same skany wykonuje automatycznie pipeline — raporty są dostępne jako artefakty
każdego uruchomienia (`sast-reports`, `mvp-baseline-reports`, `image-reports`).

## 1. SAST — MVP z Fazy 1 (`phase1-vulnerable/invoice_mvp.py`)

### Semgrep 1.183.0 (`p/python`, `p/owasp-top-ten`, `p/security-audit`, `p/jwt`, `p/secrets`, 239 reguł)

| Linia | Ważność | Reguła | Ocena po weryfikacji |
|---:|---|---|---|
| 35 | WARNING | `wildcard-cors` | **TP** — `allow_origins=["*"]` + `allow_credentials=True` (V-12) |
| 58 | ERROR | `jwt-python-hardcoded-secret` | **TP** — klucz `secret123` w kodzie, łamany słownikiem (V-08) |
| 75 | WARNING | `insecure-hash-algorithm-md5` | **TP** — hasła jako MD5 bez soli (V-09) |
| 75 | WARNING | `md5-used-as-password` | **TP** — j.w. (V-09) |
| 108 | WARNING | `dynamic-urllib-use-detected` | **TP** — `urlopen(logo_url)` = SSRF / `file://` (V-06) |
| 276 | WARNING | `insecure-hash-algorithm-md5` | **TP** — seed haseł MD5 (V-09) |

**Semgrep nie wykrył**: SQL injection (zapytania budowane f-stringami w `sqlite3`),
IDOR, path traversal, mass assignment, braku limitów logowania ani wycieku ścieżek.

### Bandit 1.9.4

| Linia | Test | Ważność / pewność | Ocena po weryfikacji |
|---:|---|---|---|
| 29 | B105 hardcoded_password_string | LOW / MEDIUM | **TP** — `SECRET_KEY = "secret123"` (V-08) |
| 75 | B324 hashlib (MD5) | HIGH / HIGH | **TP** (V-09) |
| 77 | B608 SQL z f-stringa — logowanie | MEDIUM / LOW | **TP, krytyczne** — obejście logowania `admin' --` (V-04) |
| 81 | B105 hardcoded_password_string | LOW / MEDIUM | **FP** — `"token_type": "bearer"` to nie hasło |
| 96 | B608 — `get_company` | MEDIUM / MEDIUM | FP w praktyce — `company_id: int` walidowany przez FastAPI (zła praktyka, poprawione) |
| 108 | B310 urllib urlopen | MEDIUM / HIGH | **TP** — SSRF (V-06) |
| 116 | B608 — nazwa kolumny w `UPDATE` | MEDIUM / MEDIUM | FP — nazwa pola ze stałej krotki |
| 123 | B608 — `get_company_logo` | MEDIUM / MEDIUM | FP w praktyce — parametr `int` |
| 142 | B110 try/except/pass | LOW / HIGH | informacyjne — ciche połykanie błędów logo |
| 196 | B608 — `COUNT(*)` przy numeracji | MEDIUM / MEDIUM | **TP** — `company_id` pochodzi z JSON-a klienta (blind SQLi) |
| 219 | B608 — odczyt po `lastrowid` | MEDIUM / MEDIUM | FP — wartość generowana przez bazę |
| 221 | B608 — odczyt firmy przy wystawianiu | MEDIUM / MEDIUM | **TP** — `company_id` z JSON-a klienta |
| 223 | B608 — `UPDATE … pdf_path` | MEDIUM / MEDIUM | FP — ścieżka generowana przez serwer |
| 232 | B608 — wyszukiwarka (admin) | MEDIUM / LOW | **TP** — `UNION SELECT` (V-05) |
| 235 | B608 — wyszukiwarka (księgowy) | MEDIUM / LOW | **TP** — `UNION SELECT` → hashe haseł (V-05) |
| 251 | B608 — `get_invoice` | MEDIUM / MEDIUM | FP w praktyce — parametr `int` |
| 261 | B608 — `get_invoice_pdf` | MEDIUM / MEDIUM | FP w praktyce — parametr `int` |
| 276 | B324 hashlib (MD5) | HIGH / HIGH | **TP** (V-09) |

Podsumowanie: **18 znalezisk Bandita (2 HIGH, 13 MEDIUM, 3 LOW) + 6 Semgrepa**.
Po weryfikacji: 15 trafnych (TP), 8 fałszywych w praktyce (FP), 1 informacyjne.
Żadne narzędzie SAST nie wykryło najgroźniejszych dla scenariusza luk logicznych
(IDOR, mass assignment, path traversal) — znalazł je dopiero przegląd „Wirtualnego Red
Teamera” i potwierdziły testy dynamiczne (`redteam/attack_demo.py`).

## 2. SAST — wersja bezpieczna (`app/`)

| Narzędzie | Wynik |
|---|---|
| Semgrep 1.183.0 (te same zestawy reguł, 240 reguł 13.12.2026) | **0 znalezisk** (po poprawce P-256 → P-384 w `app/ksef/crypto.py`) |
| Bandit 1.9.4 | **0 znalezisk** (po poprawce opisanej niżej) |
| Ruff z regułami `flake8-bandit` (`S`) | 0 |
| mypy `--strict` | 0 błędów w 34 plikach |

Bandit przy pierwszym skanie wersji bezpiecznej zgłosił **B613 (Trojan Source, HIGH)**
w `app/schemas.py:37`: lista zakazanych znaków sterujących Unicode została zapisana
dosłownymi znakami bidi zamiast sekwencji `\u202e`. Kod był poprawny funkcjonalnie, ale
plik źródłowy zawierał niewidoczne znaki zmieniające kierunek tekstu — klasyczny wektor
ukrywania logiki przed recenzentem. Znaki zamieniono na jawne sekwencje ucieczki, a
ten sam problem pojawił się później jeszcze dwa razy (w testach i dokumentacji, których
Bandit nie skanuje). Dlatego pipeline ma osobną bramkę
[`tools/check_invisible_chars.py`](../../tools/check_invisible_chars.py), która sprawdza
**wszystkie** śledzone pliki tekstowe — kod, testy, dokumentację i konfigurację.

## 3. Sekrety, zależności, IaC, workflow

| Narzędzie | Zakres | Wynik |
|---|---|---|
| Gitleaks 8.30.1 | cała historia git + pliki repozytorium | **brak wycieków** |
| pip-audit | `requirements.txt` (32 pakiety z hashami SHA-256) | **0 znanych podatności** (13.12.2026); od 22.12.2026 jedna bez poprawki, CVE-2026-137940 w Pillow — zaakceptowana, [RAPORT 5.5](../RAPORT.md#55-wyniki-skanów-i-akceptacja-ryzyka) |
| Trivy 0.76.2 `fs` | lock-file, sekrety, `Dockerfile` | **0 / 0 / 0** |
| Trivy 0.76.2 `config` | `Dockerfile` | **0 błędów konfiguracji** |
| Hadolint 2.15.1 | `Dockerfile` | **0 ostrzeżeń** |
| zizmor 1.31.1 | `.github/workflows/*.yml` | **0** (tryb `auditor`: 1 uwaga LOW — brak komentarza przy `packages: write`, poprawione) |

## 4. Obraz kontenera — Trivy 0.76.2 (`image`)

| Kategoria | Wynik |
|---|---|
| Podatności w zależnościach aplikacji (Python) | **0** |
| Sekrety w warstwach obrazu | **0** |
| Podatności z dostępną poprawką (dowolna ważność) | **0** → bramka `--ignore-unfixed --severity HIGH,CRITICAL` przechodzi |
| Podatności bez poprawki w pakietach Debiana 13 obrazu bazowego | 34 HIGH, 122 MEDIUM, 57 LOW, 14 UNKNOWN (Debian 13.8, 13.12.2026; wcześniej 89 HIGH, 130 MEDIUM, 58 LOW, 9 UNKNOWN) |

Podatności bez poprawki dotyczą bibliotek systemowych dystrybucji, dla których Debian nie
wydał jeszcze łatek. Ryzyko jest świadomie zaakceptowane i ograniczone kontrolami
kompensującymi (brak powłoki i menedżera pakietów, read-only rootfs, brak capabilities,
użytkownik nieuprzywilejowany, brak ruchu wychodzącego w chmurze), a cotygodniowy
skan w CI i Dependabot (aktualizacja digestów obrazów bazowych) wychwytują poprawki
w dniu ich publikacji. Szczegóły: [RAPORT.md, sekcja 5.5](../RAPORT.md#55-wyniki-skanów-i-akceptacja-ryzyka).

## 5. Weryfikacja utwardzenia uruchomionego kontenera

Wynik poleceń wykonanych wewnątrz kontenera uruchomionego przez `docker compose up`:

```text
uid/gid: 65532 65532
CapEff: 0000000000000000 | CapBnd: 0000000000000000 | NoNewPrivs: 1
write /opt/service/app/pwned.py -> Read-only file system
write /etc/pwned -> Read-only file system
write /data/ok.txt -> ALLOWED            (wolumen danych)
write /tmp/ok.txt -> ALLOWED             (tmpfs: noexec, nosuid, nodev, 16 MB)
secrets: ['invoice_demo_password', 'invoice_jwt_secret']
db perms: 0o600
--- shell?
exec: "sh": executable file not found in $PATH
stat /bin/bash: no such file or directory
--- nagłówki: brak "server", obecne CSP i nosniff; /docs -> 404
```

## 6. Testy dynamiczne (DAST) — red team

Pełny wynik: [`redteam-mvp-vs-secure.txt`](redteam-mvp-vs-secure.txt) —
**13/13 ataków skutecznych na MVP, 13/13 zablokowanych w wersji bezpiecznej**.
Przykładowe zdarzenia bezpieczeństwa zarejestrowane przez wersję bezpieczną podczas
ataku: [`security-events-sample.jsonl`](security-events-sample.jsonl).

## 7. KSeF — wysyłka do środowiska testowego (13.12.2026)

| Próba | Wynik |
|---|---|
| Faktura 23% + zw, worker lokalnie | przyjęta, numer `8452971628-20261213-5AC111000000-BD`, UPO pobrane |
| Ten sam dokument wysłany drugi raz po symulowanej utracie wyniku | KSeF zgłosił duplikat, przejęty ten sam numer |
| Faktura ze wszystkimi stawkami (23/8/5/0/zw), nabywca bez NIP-u | przyjęta, numer `8452971628-20261213-5ACA91000000-B7` |
| Faktura wysłana z utwardzonych kontenerów (`make compose-up-ksef`) | przyjęta, numer `9648602999-20261213-5AF902400000-C8` |
| Przejście instrukcji [TESTOWANIE.md](../TESTOWANIE.md), logowanie kluczem P-384 | przyjęte, numery `9158418716-20261213-5E6882400000-76` i `9158418716-20261213-5E7811000000-57` (druga po zatrzymaniu i wznowieniu workera) |
| Strona weryfikacyjna Ministerstwa dla pierwszej faktury i faktury z instrukcji | „Faktura znajduje się w KSeF” |

Dokumenty pierwszej próby: [FA(3)](ksef-faktura-fa3.xml) i [UPO](ksef-upo.xml). Wszystkie dane
są fikcyjne, NIP-y losowe. Strona weryfikacyjna:
[qr-test.ksef.mf.gov.pl](https://qr-test.ksef.mf.gov.pl/invoice/8452971628/13-12-2026/EkmYlnOZ_O8XqnaGNWS4a8lV-r-Qa-Nqi4fYBnVy8Jg).
