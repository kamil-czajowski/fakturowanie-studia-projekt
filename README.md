# 🧾 Invoice Service — bezpieczny System Bilingowy

**Projekt „AI-Driven DevSecOps” — Scenariusz 2: System Bilingowy (Invoice Generator).**
Mikroserwis dla księgowości, który wystawia faktury VAT, generuje i przechowuje ich PDF-y
i udostępnia API do ich pobierania — przeprowadzony przez trzy fazy: wygenerowane przez AI
MVP z lukami (**Dev**), audyt i remediacja (**Sec**), utwardzony kontener, pipeline CI/CD
i architektura chmurowa (**Ops**).

> Fokus bezpieczeństwa scenariusza: **IDOR** (księgowy firmy A nie może, zmieniając ID
> w URL, dostać się do faktur firmy B) oraz **SSRF w generatorze PDF**.

| | MVP z Fazy 1 | Wersja bezpieczna |
|---|---|---|
| Ataki red team (13 scenariuszy) | ✗ 13 skutecznych | ✓ 13/13 zablokowanych |
| Znaleziska SAST (Semgrep + Bandit) | 24 | 0 |
| Testy | 3 dymne | 267 (funkcjonalne + regresja bezpieczeństwa), pokrycie 97% |
| Niezależne przeglądy kodu | — | 8 + 6 znalezisk (DoS, integralność dokumentu, obraz, pipeline) — naprawione i pokryte testami |
| Obraz kontenera | — | distroless, non-root, read-only, 0 capabilities, 0 podatności z dostępną poprawką |

📄 **Raport Architektoniczny DevSecOps:** [docs/RAPORT.md](docs/RAPORT.md) — sekcja Sec
(luki z Fazy 1, wektory ataku, mechanizmy naprawy) i sekcja Ops (kontener, pipeline,
podsieci, WAF, sekrety w chmurze).

🧪 **Jak to przetestować krok po kroku:** [docs/TESTOWANIE.md](docs/TESTOWANIE.md)
· 🏛️ **Integracja z KSeF:** [docs/KSEF.md](docs/KSEF.md)

<p align="center">
  <img src="docs/img/faktura-bezpieczna.png" alt="Faktura VAT wygenerowana przez Invoice Service" width="560">
</p>

---

## Wymagania zaliczeniowe → repozytorium

| # | Wymaganie | Gdzie |
|---|---|---|
| 1 | Działający, bezpieczny kod aplikacji (po Fazie 2) | [`app/`](app) + testy [`tests/`](tests) |
| 2 | Bezpieczny Dockerfile (least privilege) | [`Dockerfile`](Dockerfile), [`docker-compose.yml`](docker-compose.yml) |
| 3 | Pipeline CI/CD (.yaml) — skany przed zbudowaniem obrazu | [`.github/workflows/devsecops.yml`](.github/workflows/devsecops.yml) |
| 4 | Raport Architektoniczny DevSecOps (Sec + Ops) | [`docs/RAPORT.md`](docs/RAPORT.md) |
| + | Kod z Fazy 1 (przed poprawkami, **celowo podatny**) | [`phase1-vulnerable/`](phase1-vulnerable) |
| + | Wirtualny Red Teamer — ataki na obie wersje | [`redteam/attack_demo.py`](redteam/attack_demo.py) |
| + | Dziennik pracy z AI (prompty, błędy AI wykryte przy weryfikacji) | [`docs/ai-workflow.md`](docs/ai-workflow.md) |
| + | Instrukcja testowania z oczekiwanymi wynikami | [`docs/TESTOWANIE.md`](docs/TESTOWANIE.md) |
| + | Integracja z KSeF (środowisko testowe) | [`docs/KSEF.md`](docs/KSEF.md), [`app/ksef/`](app/ksef) |
| + | Dowody: wyniki skanów, atak, logi bezpieczeństwa | [`docs/evidence/`](docs/evidence) |

## Szybki start

Wymagania: Python 3.13, Docker, `make`.

```bash
make install       # .venv + zależności weryfikowane hashami SHA-256
make test          # 267 testów + raport pokrycia
make compose-up    # utwardzony kontener na http://127.0.0.1:8000 (dane demo)
```

`make compose-up` (i `make secrets`) wypisze hasło kont demonstracyjnych `anna` (firma Alfa),
`bartek` (firma Beta) i `celina` (biuro rachunkowe obsługujące obie firmy). Sekrety trafiają
do git-ignorowanego katalogu `secrets/` i są montowane w kontenerze jako pliki.

Dokumentacja interaktywna API (Swagger) jest dostępna tylko w trybie deweloperskim:

```bash
make dev           # http://127.0.0.1:8000/docs
```

### Wysyłka do KSeF (środowisko testowe)

Wystawioną fakturę można wysłać do publicznego środowiska **TEST** Krajowego Systemu e-Faktur
(API 2.0, struktura FA(3)). Nie potrzeba do tego konta, tokenu ani prawdziwego NIP-u. W dwóch
terminalach:

```bash
make dev-ksef      # API z włączonym KSeF: http://127.0.0.1:8000/docs, firmy z losowymi NIP-ami
```

```bash
make ksef-worker   # osobny proces, który wysyła faktury z kolejki
```

1. `POST /api/v1/invoices/{id}/ksef` odkłada fakturę do kolejki.
2. `GET /api/v1/invoices/{id}/ksef` pokazuje status, a po przyjęciu — numer KSeF i link do
   strony Ministerstwa Finansów potwierdzającej, że faktura jest w systemie.
3. `GET /api/v1/invoices/{id}/ksef/upo` pobiera UPO (urzędowe poświadczenie odbioru).

Dokładna instrukcja: [docs/TESTOWANIE.md](docs/TESTOWANIE.md#4-wysyłka-do-ksef). To samo
w kontenerach: `make compose-up-ksef`. Przykład przyjętej faktury:
[FA(3)](docs/evidence/ksef-faktura-fa3.xml) i [UPO](docs/evidence/ksef-upo.xml).

> ⚠️ Środowisko TEST jest publiczne: każdy może zalogować się na dowolny NIP i odczytać jego
> faktury. Wysyłaj tam **wyłącznie dane fikcyjne**. Integracja jest domyślnie wyłączona,
> a z `INVOICE_APP_ENV=production` aplikacja odmówi startu z włączonym KSeF TEST.

### Demo: ten sam atak na MVP i na wersję bezpieczną

W trzech terminalach:

```bash
make vuln-run      # MVP z Fazy 1 na :8001 — tylko lokalnie!
```

```bash
make run           # wersja bezpieczna na :8000
```

```bash
make redteam       # 13 ataków × 2 wersje, tabela + dowody
```

Wynik przykładowego uruchomienia: [docs/evidence/redteam-mvp-vs-secure.txt](docs/evidence/redteam-mvp-vs-secure.txt).

### Monitoring w Grafanie i prezentacja

```bash
make monitoring-up # API + Loki + Alloy + Grafana na http://127.0.0.1:3000
make demo-traffic  # ruch biura rachunkowego: faktury, PDF-y, przeglądanie
make demo-attacks  # 13 ataków red team na wersję bezpieczną
```

Pulpit **„Invoice Service — bezpieczeństwo i działanie”** pokazuje stan usługi, wystawione
i pobrane faktury (dziennik audytu) oraz wykryte i zablokowane ataki (IDOR, brute force,
sfałszowane tokeny, złośliwe pliki, integralność PDF). Dane pochodzą wyłącznie z logów JSON
aplikacji. Scenariusz prezentacji krok po kroku, z komendami `curl` do wystawiania
i pobierania faktur: [docs/DEMO.md](docs/DEMO.md).

## API (wersja bezpieczna)

| Metoda | Ścieżka | Opis |
|---|---|---|
| `POST` | `/api/v1/auth/login` | token Bearer (JWT, 15 min) — limit prób |
| `POST` | `/api/v1/auth/logout` | unieważnienie tokenu |
| `GET` | `/api/v1/auth/me` | użytkownik i przypisane firmy |
| `GET` | `/api/v1/companies[/{id}]` | firmy, do których mam dostęp |
| `PUT` / `DELETE` | `/api/v1/companies/{id}/logo` | upload logo (PNG/JPEG, walidowane i przekodowane) |
| `GET` | `/api/v1/invoices?company_id=&q=&limit=&offset=` | lista i wyszukiwanie |
| `POST` | `/api/v1/invoices` | wystawienie faktury (numer, sumy i PDF liczone przez serwer) |
| `GET` | `/api/v1/invoices/{id}` | szczegóły faktury |
| `GET` | `/api/v1/invoices/{id}/pdf` | pobranie PDF (weryfikacja SHA-256) |
| `POST` / `GET` | `/api/v1/invoices/{id}/ksef` | wysłanie do KSeF TEST (kolejka) / status i numer KSeF |
| `GET` | `/api/v1/invoices/{id}/ksef/upo` | pobranie UPO |
| `GET` | `/health`, `/ready` | sondy |

Każdy obiekt jest dostępny wyłącznie dla księgowych przypisanych do firmy — cudza
i nieistniejąca faktura dają identyczne `404`, a próba zostaje zapisana jako zdarzenie
bezpieczeństwa `authz.denied`.

## Bezpieczeństwo w skrócie

- **Izolacja firm w zapytaniach SQL** (autoryzacja obiektowa nie do „zapomnienia”), UUIDv4,
  uprawnienia zawsze z bazy, nigdy z tokenu.
- **API nie wykonuje żądań wychodzących**: logo przesyłane i przekodowywane zamiast pobierania
  z URL; generator PDF z wyłączonym dostępem do sieci i plików. Z KSeF łączy się wyłącznie
  osobny worker — ze stałym adresem docelowym i bez dostępu do klucza JWT.
- Argon2id, JWT z przypiętym algorytmem i obowiązkowymi claimami, rate limiting,
  statyczne zapytania parametryzowane, walidacja wejścia (Pydantic, `extra="forbid"`),
  nagłówki bezpieczeństwa, generyczne błędy, logi JSON zdarzeń bezpieczeństwa i audytu.
- Łańcuch dostaw: lock-file z hashami, obrazy i akcje przypięte po digeście/SHA,
  Dependabot z opóźnieniem nowych wydań, SBOM i atestacje provenance.

Polityka zgłaszania podatności: [SECURITY.md](SECURITY.md).

## Pipeline

`test` · `sast` (Semgrep, Bandit) · `secrets` (Gitleaks) · `sca-iac` (pip-audit, Trivy fs,
Hadolint, zizmor) → **`build-image`** (Trivy image, SBOM, utwardzony kontener + atak DAST)
→ `publish` (GHCR, tylko `main`). Opis bramek: [RAPORT.md, rozdział 5.3](docs/RAPORT.md#53-pipeline-cicd).

Te same skany lokalnie (narzędzia z obrazów przypiętych po digeście):

```bash
make lint sast sca secret-scan iac-scan docker-scan
```

## Struktura

```text
app/                    wersja bezpieczna (FastAPI)
  routers/              auth, companies, invoices, ksef, health
  ksef/                 FA(3), szyfrowanie i podpis XAdES, klient API, worker
  security/             hasła (Argon2id), JWT, rate limiting, middleware nagłówków
  services/             faktury (VAT), PDF (fpdf2), magazyn plików, walidacja obrazów
  assets/fonts/         Noto Sans (SIL OFL 1.1) — polskie znaki w PDF
  assets/ksef/          oficjalne schematy XSD FA(3)
tests/                  267 testów: funkcjonalne + IDOR, SSRF, SQLi, JWT, upload, nagłówki, DoS, integralność PDF, KSeF, pulpit Grafany
phase1-vulnerable/      MVP z Fazy 1 — celowo podatne, tylko lokalnie
redteam/                Wirtualny Red Teamer (biblioteka standardowa, bez zależności)
tools/                  strażnik Trojan Source (niewidoczne / dwukierunkowe znaki)
monitoring/             Grafana (pulpit), Loki, Alloy, proxy Dockera tylko do odczytu
demo/                   generator ruchu, przykładowa faktura i logo do prezentacji
docs/                   raport, instrukcja testowania i prezentacji, opis KSeF, dziennik AI, dowody, ilustracje
.github/                pipeline DevSecOps, Dependabot
```

---

Dane w projekcie (firmy, NIP-y, osoby, rachunki) są **fikcyjne**. Czcionki Noto Sans:
© The Noto Project Authors, licencja [SIL Open Font License 1.1](app/assets/fonts/OFL.txt).
Schematy FA(3): © Ministerstwo Finansów, [MIT](app/assets/ksef/LICENSE.txt).
