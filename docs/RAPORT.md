# Raport Architektoniczny DevSecOps

## System Bilingowy — „Invoice Service” (Scenariusz 2)

| | |
|---|---|
| **Przedmiot** | Cyberbezpieczeństwo — projekt „AI-Driven DevSecOps” (metoda projektowa) |
| **Scenariusz** | 2 — System Bilingowy (Invoice Generator) |
| **Zespół** | Kamil Czajowski, Mateusz Niejadlik, Maciej Sołowij, Krzysztof Sypniewski |
| **Repozytorium** | ten katalog: kod, `Dockerfile`, pipeline `.github/workflows/devsecops.yml`, dokumentacja `docs/` |
| **Narzędzie AI** | Claude (Anthropic) w rolach Dev, Red Team (Sec) i Cloud Engineer (Ops) — dziennik: [ai-workflow.md](ai-workflow.md) |
| **Stan na** | 27.12.2026 |

---

### Spis treści

1. [Streszczenie](#1-streszczenie)
2. [Scenariusz, zakres i metodyka](#2-scenariusz-zakres-i-metodyka)
3. [Faza 1 — DEV: MVP wygenerowane przez AI](#3-faza-1--dev-mvp-wygenerowane-przez-ai)
4. [Faza 2 — SEC: audyt, model zagrożeń i remediacja](#4-faza-2--sec-audyt-model-zagrożeń-i-remediacja) ← **Sekcja Sec**
5. [Faza 3 — OPS: bezpieczny kontener i pipeline CI/CD](#5-faza-3--ops-bezpieczny-kontener-i-pipeline-cicd)
6. [Docelowe środowisko chmurowe (AWS)](#6-docelowe-środowisko-chmurowe-aws) ← **Sekcja Ops**
7. [Ryzyka rezydualne i dalsze kroki](#7-ryzyka-rezydualne-i-dalsze-kroki)
8. [Jak samodzielnie zweryfikować wyniki](#8-jak-samodzielnie-zweryfikować-wyniki)

---

## 1. Streszczenie

Zespół wygenerował z pomocą AI mikroserwis księgowy, który wystawia faktury VAT,
generuje i przechowuje ich PDF-y oraz udostępnia API do ich pobierania. Celowo „szybkie”
MVP (Faza 1) zawierało **15 klas podatności**, w tym obie wskazane w scenariuszu:
**IDOR między firmami** oraz **SSRF w generatorze PDF**. Po audycie i remediacji (Faza 2)
powstała wersja produkcyjna `app/`, a w Fazie 3 — utwardzony obraz kontenera i pipeline,
który przed zbudowaniem obrazu uruchamia skanery bezpieczeństwa.

| Miara | MVP (Faza 1) | Wersja bezpieczna (Faza 2/3) |
|---|---|---|
| Ataki z zestawu red team (13 scenariuszy) | **13 skutecznych** | **0 skutecznych** (13/13 zablokowanych) |
| Znaleziska SAST (Semgrep + Bandit) | 24 (15 trafnych po weryfikacji) | **0** |
| Testy automatyczne | 3 testy dymne | **267 testów** (funkcjonalne + regresja bezpieczeństwa, spójność pulpitu Grafany), pokrycie **97%** |
| Niezależne przeglądy kodu | — | 8 potwierdzonych znalezisk (głównie DoS, [4.7](#47-niezależny-przegląd-bezpieczeństwa-druga-para-oczu)) + 6 w drugim przeglądzie (integralność dokumentu, obraz, pipeline, [4.8](#48-drugi-przegląd-bezpieczeństwa-grudzień-2026)) — wszystkie naprawione |
| Hasła | MD5 bez soli, konto `admin/admin` | Argon2id, min. 15 znaków, brak kont domyślnych |
| Zapytania SQL | f-stringi z danymi użytkownika | 100% statycznych zapytań parametryzowanych |
| Podatności z dostępną poprawką w obrazie (Trivy) | — (brak obrazu) | **0** |
| Kontener | — | distroless, UID 65532, read-only rootfs, 0 capabilities, bez powłoki |

![Faktura wygenerowana przez wersję bezpieczną](img/faktura-bezpieczna.png)

---

## 2. Scenariusz, zakres i metodyka

### 2.1 Scenariusz 2 — System Bilingowy

- **Funkcja:** mikroserwis dla księgowości generujący i przechowujący faktury VAT dla
  klientów, z endpointem API do ich pobierania.
- **Kluczowe wektory ataku:** *Insecure Direct Object Reference* — księgowy przypisany do
  firmy A nie może, modyfikując parametr w URL, uzyskać dostępu do faktur firmy B;
  podatności w generatorze PDF (np. SSRF).

Model dziedziny: **firmy** (najemcy, *tenants*), **księgowi** przypisani do jednej lub wielu
firm (relacja wiele-do-wielu — np. biuro rachunkowe obsługujące kilku klientów),
**faktury** wystawiane w imieniu firmy (sprzedawcy) dla nabywców, z pozycjami w różnych
stawkach VAT, oraz **PDF-y** przechowywane po stronie serwera.

### 2.2 Metodyka AI-Driven DevSecOps

| Faza | Rola | Wkład AI | Weryfikacja przez człowieka i narzędzia |
|---|---|---|---|
| 1. DEV | Programista | wygenerowanie MVP „na szybko” | testy dymne, ręczne użycie API |
| 2. SEC | Red Teamer, inżynier bezpieczeństwa | SAST z listą OWASP Top 10, model zagrożeń, remediacja kodu | Semgrep, Bandit, 183 testy po remediacji (206 po niezależnym przeglądzie — [4.7](#47-niezależny-przegląd-bezpieczeństwa-druga-para-oczu), 224 po drugim — [4.8](#48-drugi-przegląd-bezpieczeństwa-grudzień-2026), 260 po integracji z KSeF — [6.10](#610-integracja-z-ksef-środowisko-testowe), 267 po dodaniu monitoringu — [6.7](#67-monitoring-wykrywanie-i-reagowanie)), atak dynamiczny `redteam/attack_demo.py` |
| 3. OPS | Inżynier chmurowy | Dockerfile, pipeline, architektura sieci | Hadolint, Trivy, zizmor, uruchomienie kontenera i test DAST w CI |

Każdy wynik AI był traktowany jak kod od nieznanego współpracownika — przyjmowany
dopiero po weryfikacji narzędziem lub testem. Dziennik promptów i błędów AI wychwyconych
podczas weryfikacji: [ai-workflow.md](ai-workflow.md).

### 2.3 Mapa repozytorium → wymagania zaliczeniowe

| Wymaganie | Gdzie |
|---|---|
| 1. Działający, bezpieczny kod aplikacji (po Fazie 2) | [`app/`](../app), testy [`tests/`](../tests) |
| 2. Bezpieczny Dockerfile (least privilege) | [`Dockerfile`](../Dockerfile), [`docker-compose.yml`](../docker-compose.yml) |
| 3. Pipeline CI/CD (.yaml) | [`.github/workflows/devsecops.yml`](../.github/workflows/devsecops.yml) |
| 4. Raport — sekcja Sec | [rozdział 4](#4-faza-2--sec-audyt-model-zagrożeń-i-remediacja) |
| 4. Raport — sekcja Ops | [rozdział 5](#5-faza-3--ops-bezpieczny-kontener-i-pipeline-cicd) i [rozdział 6](#6-docelowe-środowisko-chmurowe-aws) |
| Materiał z Fazy 1 (przed poprawkami) | [`phase1-vulnerable/`](../phase1-vulnerable) — **celowo podatne, tylko lokalnie** |
| Instrukcja testowania krok po kroku | [`docs/TESTOWANIE.md`](TESTOWANIE.md) |
| Dokumentacja integracji z KSeF | [`docs/KSEF.md`](KSEF.md), [rozdział 6.10](#610-integracja-z-ksef-środowisko-testowe) |
| Dowody (skany, atak, logi) | [`docs/evidence/`](evidence) |

---

## 3. Faza 1 — DEV: MVP wygenerowane przez AI

Model AI poproszono o „działający prototyp na już, bez zbędnych zabezpieczeń” (pełny prompt
w [ai-workflow.md](ai-workflow.md#faza-1--dev)). Wynik — jeden plik
[`phase1-vulnerable/invoice_mvp.py`](../phase1-vulnerable/invoice_mvp.py) (≈340 linii):

- FastAPI + SQLite (`sqlite3`), PDF przez `fpdf2`, tokeny JWT (`PyJWT`);
- logowanie, lista faktur z wyszukiwarką, wystawianie faktury (wyliczenie netto/VAT/brutto,
  numeracja, zapis PDF na dysk), pobieranie PDF, edycja firmy z **logo pobieranym z URL**,
  pobieranie plików z magazynu po nazwie;
- dane demonstracyjne: firmy *Alfa Consulting* (A) i *Beta Logistics* (B), użytkownicy
  `anna` (A), `bartek` (B), `admin`.

**Dowód działania:** [`phase1-vulnerable/test_mvp_smoke.py`](../phase1-vulnerable/test_mvp_smoke.py)
(logowanie, lista, wystawienie faktury z poprawnymi sumami, pobranie PDF, wyszukiwarka) —
uruchamiany także w pipeline (`make test-mvp`). MVP realizuje logikę biznesową, ale już na
oko widać jakość prototypu: brak polskich znaków w PDF i kwoty liczone na `float`.

![PDF z MVP — zgubione polskie znaki](img/faktura-mvp.png)

---

## 4. Faza 2 — SEC: audyt, model zagrożeń i remediacja

### 4.1 Model zagrożeń

**Aktywa:** faktury i ich PDF-y (tajemnica handlowa, dane osobowe nabywców — osób
fizycznych), dane firm, konta i hasła księgowych, klucz podpisu tokenów, poświadczenia
chmurowe środowiska, integralność dokumentów księgowych (numeracja, kwoty).

**Aktorzy zagrożeń:** (1) księgowy firmy A ciekawy lub nieuczciwy wobec firmy B —
*zaufany użytkownik, nieufny najemca*; (2) anonimowy atakujący z Internetu; (3) atakujący
z przejętym kontem; (4) skompromitowana zależność lub narzędzie CI (łańcuch dostaw).

```mermaid
flowchart LR
    subgraph TB1["Granica zaufania 1: Internet"]
        A["Księgowy firmy A"]
        X["Atakujący / księgowy firmy B"]
    end
    subgraph TB2["Granica 2: brzeg — WAF + ALB (TLS)"]
        E["HTTPS"]
    end
    subgraph TB3["Granica 3: Invoice Service (kontener)"]
        API["API — uwierzytelnienie JWT<br/>+ autoryzacja per firma"]
        GEN["Generator PDF"]
    end
    subgraph TB4["Granica 4: dane"]
        DB[("SQLite: konta, firmy,<br/>faktury, przypisania")]
        FS[("Magazyn PDF")]
    end
    META[["Metadane chmury<br/>169.254.169.254 / 169.254.170.2"]]
    INT[["Usługi wewnętrzne VPC"]]
    A --> E --> API
    X -.->|"IDOR: zmiana ID w URL"| E
    API --> DB
    API --> GEN --> FS
    GEN -.->|"SSRF (Faza 1): logo_url"| META
    GEN -.->|"SSRF (Faza 1)"| INT
```

Granica logiczna najważniejsza dla scenariusza przebiega **wewnątrz** aplikacji: między
danymi firmy A i firmy B (*tenant boundary*). Atakujący jest tu zalogowanym, legalnym
użytkownikiem — dlatego samo uwierzytelnienie nie wystarcza, a każdy dostęp do obiektu
musi być autoryzowany względem przypisań użytkownika.

| STRIDE | Zagrożenie w MVP | Kontrola w wersji bezpiecznej |
|---|---|---|
| **S**poofing | SQLi w logowaniu, fałszowanie JWT (słaby klucz), brute force, konto `admin/admin` | Argon2id, parametryzacja, klucz ≥ 256 bit z magazynu sekretów, przypięty algorytm, limity prób |
| **T**ampering | Wystawienie faktury w imieniu firmy B, nadpisanie numeru/kwot (mass assignment), podmiana PDF na dysku | `extra="forbid"`, wartości liczone przez serwer, autoryzacja w transakcji, SHA-256 każdego PDF |
| **R**epudiation | Brak jakichkolwiek logów | Dziennik audytu (`invoice.issued`, `invoice.downloaded`) z ID użytkownika i żądania |
| **I**nformation disclosure | IDOR, path traversal, UNION SQLi, SSRF do metadanych, stack trace, ścieżki serwera | Zapytania zawężone do firm użytkownika, brak parametrów-ścieżek, brak pobierania URL, generyczne błędy |
| **D**enial of service | Brak limitów rozmiaru i liczby pozycji, brak limitów zapytań | Limit ciała żądania, walidacja rozmiarów, limit pikseli obrazów, rate limiting, limity zasobów kontenera |
| **E**levation of privilege | Rola `admin` brana z niezweryfikowanego tokenu, zapis do cudzej firmy | Token zawiera tylko `sub`; uprawnienia zawsze z bazy; brak roli „admin” w API |

**Scenariusze nadużyć (abuse cases) dla scenariusza 2:**

| # | Scenariusz | Wektor w MVP | Skutek biznesowy |
|---|---|---|---|
| AC-1 | „Ciekawski księgowy” zmienia `/invoices/3` na `/invoices/4` | V-01 | wyciek obrotów, kontrahentów i cen firmy B |
| AC-2 | Konkurencja enumeruje wszystkie faktury (ID sekwencyjne) | V-01 | masowy wyciek danych osobowych nabywców (RODO) |
| AC-3 | `logo_url` → metadane chmury → klucze IAM → bucket z fakturami | V-06 | przejęcie środowiska chmurowego |
| AC-4 | Faktura „pusta” wystawiona w imieniu firmy B | V-02 | oszustwo podatkowe obciążające firmę B |
| AC-5 | `../invoices.db` → cała baza z hashami haseł | V-07, V-09 | przejęcie wszystkich kont |

### 4.2 Wirtualny Red Teamer — SAST i weryfikacja wyników

Model AI w roli Red Teamera przeanalizował kod MVP pod kątem OWASP Top 10, a równolegle
uruchomiono skanery Semgrep (239 reguł) i Bandit. Każde znalezisko **zweryfikowano** —
czy dana linia jest osiągalna z danymi kontrolowanymi przez atakującego (szczegóły linia
po linii: [evidence/scan-results.md](evidence/scan-results.md)).

| Źródło | Znaleziska | Trafne (TP) | Fałszywe w praktyce (FP) |
|---|---:|---:|---:|
| Bandit 1.9.4 | 18 | 9 | 8 (+1 informacyjne) |
| Semgrep 1.183.0 | 6 | 6 | 0 |
| Wirtualny Red Teamer (AI) + testy dynamiczne | 15 klas luk | 15 | — |

**Wnioski z weryfikacji:**

1. **SAST nie widzi luk autoryzacyjnych.** Żadne narzędzie nie zgłosiło IDOR (V-01–V-03),
   path traversal (V-07) ani mass assignment — a to właśnie główny wektor scenariusza.
   Te klasy błędów wymagają zrozumienia, *kto* powinien mieć dostęp do *czego*.
2. **Semgrep nie wykrył SQL injection** w `sqlite3` z f-stringami (reguły taint są
   ukierunkowane na Flask/Django). Wykrył je Bandit (B608) — z dużą liczbą fałszywych
   alarmów (np. wartości `int` walidowane przez FastAPI). Dlatego pipeline łączy oba
   narzędzia, a znaleziska ocenia człowiek.
3. Część znalezisk ocenionych jako FP i tak naprawiono — kod z dynamicznym SQL to dług
   techniczny, który przy następnej zmianie staje się podatnością.

### 4.3 Zestawienie luk wykrytych w Fazie 1

CVSS v3.1 wyliczony ze wzoru specyfikacji (wektory w kolumnie). Lokalizacje odnoszą się do
[`phase1-vulnerable/invoice_mvp.py`](../phase1-vulnerable/invoice_mvp.py).

| ID | Podatność | OWASP 2021 / **2025** | CWE | CVSS 3.1 | Lokalizacja | Wykryto |
|---|---|---|---|---|---|---|
| V-01 | **IDOR** — odczyt faktury i PDF dowolnej firmy, sekwencyjne ID | A01 / **A01** | 639 | **6.5** `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | `:250-264` | AI, DAST |
| V-02 | Wystawienie faktury w imieniu cudzej firmy, **mass assignment** (`company_id`, `number`) | A01, A04 / **A01, A06** | 639, 915 | **6.5** `…/C:N/I:H/A:N` | `:197`, `:244` | AI, DAST |
| V-03 | Brak autoryzacji: edycja dowolnej firmy, odczyt logo bez logowania | A01 / **A01** | 862, 639 | **7.1** `…/C:L/I:H/A:N` | `:103-124` | AI |
| V-04 | **SQL injection** w logowaniu → logowanie bez hasła (`admin' --`) | A03 / **A05** | 89 | **9.1** `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | `:77` | Bandit, AI, DAST |
| V-05 | **SQL injection** w wyszukiwarce (`UNION` → hashe haseł) i przy wystawianiu (blind) | A03 / **A05** | 89 | **6.5** `…/PR:L/…/C:H/I:N/A:N` | `:196`, `:221`, `:232-236` | Bandit, AI, DAST |
| V-06 | **SSRF w generatorze PDF** (`logo_url`): metadane chmury, usługi wewnętrzne, `file://` | A10 / **A01** | 918 | **7.7** `AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N` | `:108` | Semgrep, Bandit, AI, DAST |
| V-07 | **Path traversal** — `GET /files?name=../invoices.db` pobiera bazę | A01 / **A01** | 22 | **6.5** | `:268-269` | AI, DAST |
| V-08 | JWT: klucz `secret123` w kodzie, brak `exp`, rola i firma brane z tokenu | A02, A07 / **A04, A07** | 321, 613 | **9.1** | `:29`, `:51-68` | Semgrep, Bandit, AI, DAST |
| V-09 | Hasła MD5 bez soli, konto `admin/admin`, hash hasła w odpowiedzi logowania | A02, A07 / **A04, A07** | 916, 1392, 200 | **9.1** | `:75`, `:81`, `:311-313` | Semgrep, Bandit, AI, DAST |
| V-10 | Ujawnianie informacji: `debug=True` (stack trace), ścieżki serwera w JSON, `/docs`, treść błędów JWT | A05 / **A02, A10** | 209, 200 | **5.3** `…/PR:N/…/C:L/I:N/A:N` | `:31`, `:68`, `:223` | AI, DAST |
| V-11 | Brak limitu prób logowania (brute force, password spraying) | A07 / **A07** | 307 | **5.3** | `:72-81` | AI, DAST |
| V-12 | CORS `*` z `allow_credentials`, brak nagłówków bezpieczeństwa | A05 / **A02** | 942, 693 | **4.2** `AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N` | `:33-39` | Semgrep, AI, DAST |
| V-13 | Integralność danych: kwoty jako `float`, numeracja `COUNT+1` (wyścig, duplikaty) | A04 / **A06** | 1339, 362 | **3.1** `AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:N` | `:192-197`, `:293` | AI |
| V-14 | Brak logowania zdarzeń bezpieczeństwa i śladu audytowego | A09 / **A09** | 778 | n/d | cały plik | AI |
| V-15 | Łańcuch dostaw: zależności bez wersji i hashy, brak SCA w procesie | A06, A08 / **A03, A08** | 1104, 494 | n/d | `requirements.txt` | AI |

### 4.4 Wektory kluczowe dla scenariusza

#### V-01 — IDOR: księgowy firmy A czyta faktury firmy B

**Wektor ataku.** MVP sprawdzało tylko, *czy* użytkownik jest zalogowany, a nie *czy* faktura
należy do jego firmy. Identyfikatory były kolejnymi liczbami, więc wystarczyło je iterować:

```http
GET /api/v1/invoices/3 HTTP/1.1
Authorization: Bearer <token anny — firma A>

HTTP/1.1 200 OK
{"id": 3, "company_id": 2, "number": "FV/2026/0001", "buyer_name": "Delta Retail Sp. j.",
 "total_gross": 4612.5, "pdf_path": "/…/phase1-vulnerable/storage/invoice_3.pdf", …}
```

```python
# MVP — invoice_mvp.py:250
@app.get("/api/v1/invoices/{invoice_id}")
def get_invoice(invoice_id: int, user=Depends(get_current_user)):
    row = get_db().execute(f"SELECT * FROM invoices WHERE id = {invoice_id}").fetchone()
```

**Mechanizmy naprawy:**

1. **Autoryzacja na poziomie obiektu wbudowana w zapytanie** — odczyt faktury jest możliwy
   wyłącznie przez złączenie z tabelą przypisań użytkownika do firm; sprawdzenie i odczyt to
   jedno zapytanie, więc nie da się ich „rozjechać” ani zapomnieć o kontroli
   ([`app/repositories.py`](../app/repositories.py) — `get_invoice_for_user`):

   ```python
   conn.execute(
       "SELECT i.id, i.company_id, c.name AS company_name, i.number, ... "
       "FROM invoices AS i "
       "JOIN companies AS c ON c.id = i.company_id "
       "JOIN user_companies AS uc ON uc.company_id = i.company_id "
       "WHERE i.id = ? AND uc.user_id = ?",
       (invoice_id, user_id),
   )
   ```

2. **Odpowiedź 404 zarówno dla cudzej, jak i nieistniejącej faktury** — identyczna treść, brak
   „wyroczni” potwierdzającej istnienie obiektu innej firmy.
3. **Nieprzewidywalne identyfikatory UUIDv4** — warstwa *defense in depth* (nie zastępuje
   autoryzacji: test `test_cannot_read_invoice_of_another_company` podaje atakującemu
   prawdziwe UUID faktury firmy B i dostęp i tak jest odmówiony).
4. **Uprawnienia nie siedzą w tokenie** — JWT zawiera tylko `sub`; przypisania do firm są
   czytane z bazy przy każdym żądaniu, więc odebranie dostępu działa natychmiast
   (`test_revoked_assignment_takes_effect_immediately`).
5. **Wykrywanie prób** — każda odmowa dostępu do istniejącego obiektu innej firmy generuje
   zdarzenie `authz.denied` z ID użytkownika, zasobu i żądania; w chmurze alarm przy
   serii takich zdarzeń ([6.7](#67-monitoring-wykrywanie-i-reagowanie)).
6. Ta sama zasada obejmuje **zapis**: wystawienie faktury wymaga przypisania do firmy, a
   kontrola jest powtarzana wewnątrz transakcji zapisu (brak okna TOCTOU) — V-02.

#### V-06 — SSRF (i LFI) w generatorze PDF

**Wektor ataku.** Generator osadzał w PDF logo firmy pobierane po stronie serwera
z adresu podanego przez użytkownika, a pobrane bajty zapisywał i udostępniał — pełne
SSRF z odczytem odpowiedzi:

```python
# MVP — invoice_mvp.py:106
if data.get("logo_url"):
    with urllib.request.urlopen(data["logo_url"], timeout=5) as resp:
        logo = resp.read()
```

```http
PUT /api/v1/companies/1
{"logo_url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/invoice-role"}

GET /api/v1/companies/1/logo
{"AccessKeyId": "…", "SecretAccessKey": "…", "Token": "…"}
```

`urllib` obsługuje także `file://` (odczyt `/etc/passwd`, `/proc/self/environ` z sekretami)
oraz pozwala skanować porty sieci wewnętrznej po różnicach w komunikatach błędów.
Atak zademonstrowano na fałszywej usłudze metadanych uruchamianej lokalnie przez skrypt
red team (żadne prawdziwe poświadczenia nie były użyte).

**Mechanizmy naprawy — warstwowo:**

| Warstwa | Mechanizm | Gdzie |
|---|---|---|
| Projekt (*secure by design*) | Usunięto funkcję pobierania URL. Logo jest **przesyłane** (upload) raz, a API nigdy nie wykonuje żądań wychodzących (jedyny wyjątek w systemie to osobny worker KSeF ze stałym adresem docelowym — [6.10](#610-integracja-z-ksef-środowisko-testowe)). Pole `logo_url` jest odrzucane (422) — model ma `extra="forbid"`, a endpoint edycji firmy nie istnieje (405). | `app/schemas.py`, `app/routers/companies.py` |
| Walidacja pliku | rozmiar ≤ 512 KB → sygnatura bajtowa PNG/JPEG (nazwa i `Content-Type` od klienta są ignorowane) → Pillow z włączonymi **tylko** dekoderami PNG i JPEG → limit 4 Mpx sprawdzany z nagłówka (bomby dekompresyjne) → pełne zdekodowanie i **ponowne zakodowanie** do nowego PNG (usuwa doklejone payloady PHP/JS, EXIF/GPS, profile ICC) | `app/services/images.py` |
| Silnik PDF | Generator dostaje wyłącznie dane w pamięci; dodatkowo `ResourceAccessPolicy.NONE` w fpdf2 — biblioteka odmawia wczytania jakiegokolwiek URL **i** pliku lokalnego. Domyślna polityka fpdf2 ≥ 2.9 blokuje tylko adresy prywatne, ale nadal pozwala na pliki lokalne i publiczne URL — dlatego jej nie ufamy. | `app/services/pdf.py` |
| Interpretacja danych | Dane użytkownika są rysowane jako zwykły tekst (bez `write_html`/Markdown) — wstrzyknięty `<img src="http://…">` drukuje się dosłownie | `app/services/pdf.py` |
| Sieć (chmura) | Podsieci aplikacji **bez trasy do Internetu** (brak NAT), dostęp do usług AWS tylko przez VPC Endpoints, minimalna rola IAM zadania | [rozdział 6](#62-segmentacja-sieci) |

Testy: `test_pdf_generation_makes_no_network_calls_even_with_injected_markup` blokuje
gniazda sieciowe na czas generowania PDF i wstrzykuje znaczniki HTML; `test_logo_url_is_not_accepted_anywhere`
(5 ładunków SSRF), `test_renderer_disables_fpdf_resource_loading`, `test_pdf_contains_no_active_content`
(brak JavaScript/akcji/linków w PDF) oraz 17 testów uploadu (web shell `.php` jako `.png`, SVG
z `onload`, poliglota PNG+PHP, bomba dekompresyjna, zbyt duży plik…).

### 4.5 Pozostałe luki — mechanizmy naprawy

| ID | Mechanizm naprawy | Kod | Testy |
|---|---|---|---|
| V-02 | `extra="forbid"` we wszystkich modelach wejściowych; numer, sumy, sprzedawca, autor i plik PDF wyliczane przez serwer; autoryzacja firmy ponownie w transakcji `BEGIN IMMEDIATE` | `schemas.py`, `services/invoices.py` | `test_mass_assignment_*`, `test_cannot_issue_invoice_on_behalf_*` |
| V-03 | Brak ogólnego endpointu edycji firmy; logo tylko dla przypisanych księgowych, za uwierzytelnieniem | `routers/companies.py` | `test_cannot_read_or_modify_another_company` |
| V-04, V-05 | Wyłącznie statyczne zapytania z parametrami (`?`, `:nazwa`) — w kodzie nie ma ani jednego dynamicznie składanego SQL; escapowanie metaznaków `LIKE`; generyczne błędy | `db.py`, `repositories.py` | `test_sql_injection_*` (12 przypadków), `test_like_wildcards_*` |
| V-07 | Brak parametru z nazwą pliku; nazwy plików generowane przez serwer (UUID), walidowane wzorcem i zamknięte w katalogu magazynu; `O_EXCL | O_NOFOLLOW`, uprawnienia `0600`; skrót SHA-256 w bazie weryfikowany przy każdym odczycie | `services/storage.py` | `test_path_traversal_*`, `test_tampered_pdf_is_detected_*` |
| V-08 | Klucz ≥ 32 bajtów z magazynu sekretów, start odmawiany przy słabym kluczu; algorytm przypięty (`HS256`, `alg=none` odrzucany); wymagane `exp`, `nbf`, `iat`, `iss`, `aud`, `sub`, `jti`; ważność 15 min; unieważnianie przy wylogowaniu (lista `jti`) | `config.py`, `security/tokens.py`, `deps.py` | `test_auth.py` (21 przypadków, m.in. `alg=none`, zły klucz, wygasły, zła publiczność) |
| V-09 | Argon2id z parametrami OWASP (m=19 MiB, t=2, p=1), maks. 4 obliczenia równolegle (ograniczona pamięć — zob. 4.7), automatyczne rehashowanie; brak kont domyślnych — konta zakłada CLI, hasło przez `getpass`/stdin (nigdy w argumentach), min. 15 znaków (NIST SP 800-63B-4); stały czas odpowiedzi (fikcyjny hash dla nieistniejących kont) | `security/passwords.py`, `__main__.py` | `test_wrong_password_and_unknown_user_are_indistinguishable`, `test_cli.py` |
| V-10 | Domyślnie `production`; dokumentacja API tylko w `development`; jednolite błędy z `request_id` (szczegóły tylko w logu serwera); walidacja bez odbijania danych wejściowych; brak ścieżek w API; brak nagłówka `server` | `main.py`, `errors.py`, `security/middleware.py` | `test_http_hardening.py` |
| V-11 | Okno przesuwne: 5 prób/min na konto+IP i 20/min na IP (password spraying) — limit per IP liczony **przed** walidacją treści żądania, więc obejmuje też żądania z błędnym body; `429` + `Retry-After`; limity także na wystawianie faktur i upload logo; w chmurze dodatkowo reguła rate-based w AWS WAF | `security/rate_limit.py`, `routers/auth.py` | `test_brute_force_is_rate_limited`, `test_password_spraying_*` |
| V-12 | CORS tylko z jawnej listy (gwiazdka odrzucana przy starcie), bez credentials; CSP `default-src 'none'`, `nosniff`, `X-Frame-Options`, `Referrer-Policy`, COOP/CORP, `Permissions-Policy`, `Cache-Control: no-store`, HSTS w produkcji | `security/middleware.py`, `config.py` | `test_security_headers_*`, `test_cors_*` |
| V-13 | `Decimal` w pamięci i grosze jako liczby całkowite w bazie; VAT liczony od sumy netto w każdej stawce (art. 106e ust. 1 pkt 13–14 ustawy o VAT); numeracja w transakcji `BEGIN IMMEDIATE` + ograniczenia `UNIQUE`; tabele `STRICT` | `services/money.py`, `db.py` | `test_vat_is_computed_per_rate_*`, `test_vat_rounding_per_rate_not_per_line` |
| V-14 | Logi JSON (jedna linia = jedno zdarzenie, odporne na wstrzykiwanie CR/LF), `X-Request-ID`, zdarzenia bezpieczeństwa (`auth.*`, `authz.denied`, `upload.rejected`, `integrity.*`) i audytu (`invoice.issued/downloaded`); bez danych osobowych, haseł i tokenów | `logging_config.py` | `test_cross_tenant_attempts_are_logged` |
| V-15 | Lock-file z hashami SHA-256 (`pip-compile`), instalacja `--require-hashes --only-binary`, SCA w CI, Dependabot z 7-dniowym opóźnieniem nowych wydań, SBOM | `requirements*.txt`, `Dockerfile`, pipeline | job `sca-iac` |

**Dodatkowe zabezpieczenia (defense in depth)** niewynikające bezpośrednio z luk MVP: limity
rozmiaru ciała żądania per trasa (64 KiB dla JSON, osobny dla uploadu logo; zadeklarowane i
strumieniowane), ograniczona odpowiedź walidacji (maks. 20 błędów), normalizacja Unicode NFC i
odrzucanie znaków sterujących oraz znaków zmiany kierunku tekstu (fałszowanie wizualne
numerów kont na fakturze), walidacja NIP (suma kontrolna, tylko cyfry ASCII) i IBAN,
`PRAGMA trusted_schema=OFF` i `secure_delete=ON` w SQLite, `umask 077`, ograniczenia
zakresu dat i liczby pozycji faktury, sondy `/health` i `/ready`.

### 4.6 Weryfikacja remediacji

1. **Testy regresji bezpieczeństwa** — 267 testów w `tests/` (pokrycie 97%, próg w CI 90%);
   każda luka V-01…V-15 i każde znalezisko z przeglądów (4.7, 4.8) ma test, który odtwarza atak.
2. **Atak dynamiczny** — [`redteam/attack_demo.py`](../redteam/attack_demo.py) wykonuje te same
   13 ataków na obie wersje: [wynik](evidence/redteam-mvp-vs-secure.txt). W CI ten sam skrypt
   (`--strict`) atakuje zbudowany, utwardzony kontener — pipeline nie przepuści obrazu, jeśli
   którykolwiek atak się powiedzie.
3. **SAST po remediacji** — Semgrep i Bandit: 0 znalezisk. Pierwszy skan znalazł jednak w
   wersji „bezpiecznej” realny problem: **B613 Trojan Source** — niewidoczne znaki bidi w pliku
   źródłowym wstawione przez narzędzie generujące kod (opis w
   [scan-results.md](evidence/scan-results.md#2-sast--wersja-bezpieczna-app)). To dobry
   argument, że skanuje się także kod „po poprawkach”.
4. **Funkcjonalność zachowana** — te same procesy biznesowe (logowanie, wystawianie, lista,
   wyszukiwarka, PDF) działają; doszły m.in. poprawne polskie znaki, podsumowanie VAT według
   stawek i wielostronicowe faktury.

### 4.7 Niezależny przegląd bezpieczeństwa („druga para oczu”)

Po remediacji kod `app/` przejrzał osobny agent AI **bez dostępu do wcześniejszych ustaleń**
(otrzymał tylko kod i opis dziedziny), żeby ocena nie była zakotwiczona na założeniach
autorów. Potwierdził, że izolacja firm, JWT, SQL, ścieżki plików, mass assignment, SSRF,
CORS i obsługa błędów są poprawne — i znalazł klasę, którą przeoczyły zarówno skanery,
jak i pierwszy przegląd: **wyczerpanie zasobów (DoS)**. Każde znalezisko zostało
**odtworzone przez zespół** przed poprawką, a następnie pokryte testem regresji
([`tests/test_resilience.py`](../tests/test_resilience.py)).

| # | Znalezisko (potwierdzone) | Wpływ | Poprawka |
|---|---|---|---|
| R-1 | Logowanie: 1,8 MiB JSON z 150 000 nieoczekiwanych kluczy → 150 000 błędów walidacji, 12,8 MiB odpowiedzi; walidacja przed limiterem | kilka równoległych żądań przekracza limit pamięci kontenera (512 MiB) → restart | limity ciała per trasa (JSON 64 KiB → HTTP 413 po samym nagłówku), maks. 20 błędów w odpowiedzi, limit per IP liczony przed walidacją |
| R-2 | Argon2id 64 MiB na każde sprawdzenie hasła (także dla nieistniejących kont), bez limitu współbieżności | 20 równoległych logowań ≈ 1,3 GiB → OOM | parametry OWASP (19 MiB), maks. 4 hashe naraz, przy nasyceniu `503` + `Retry-After` |
| R-3 | `limit_concurrency=200` w uvicorn liczy też połączenia, które nie wysłały nagłówków | 200 „wiszących” gniazd (slowloris) → `503` dla wszystkich | usunięty limit; uvicorn działa wyłącznie za buforującym proxy (ALB) lub na `127.0.0.1` — zob. rozdz. 7 |
| R-4 | Progresywny JPEG 512 KiB z ~40 000 skanów — 2 s CPU na dekodowanie | jedno konto zużywa cały rdzeń | limit 32 skanów (znacznik SOS) przed dekodowaniem, osobny limit 5 uploadów/min |
| R-5 | Silnik PDF podmienia `{nb}` (liczba stron) także w tekście użytkownika: uwagi „{nb}000 PLN” w bazie, „1000 PLN” na fakturze | dokument księgowy niezgodny z danymi (integralność) | losowy alias liczby stron ze znaków Unicode, których walidacja nie przepuszcza |
| R-6 | Wylogowany token usuwany z listy odwołanych w chwili `exp`, choć walidacja toleruje 5 s rozjazdu zegarów | token ponownie ważny przez maks. 5 s | czyszczenie listy dopiero po `exp` + tolerancja + margines |
| R-7 | Polecenia CLI (inne niż `serve`) tworzyły bazę z uprawnieniami `0644`; CLI nie walidowało nazw (przepuszczało znaki bidi i nowe linie) | hashe haseł i dane firm czytelne dla innych użytkowników hosta; fałszowanie wizualne na fakturach | `umask 077` dla wszystkich poleceń, te same walidatory co w API, katalog `secrets/` z prawami `700` |
| R-8 | Logi JSON z `ensure_ascii=False` przepuszczały U+2028/U+0085 z adresu URL | podział jednego wpisu na kilka „linii” w czytnikach logów (fałszowanie wpisów) | logi wyłącznie w ASCII (`ensure_ascii=True`) |

Uwagi, które nie wymagały zmian w kodzie, trafiły do ryzyk rezydualnych (rozdz. 7): blokada
zapisu SQLite na czas renderowania PDF oraz brak limitu per konto niezależnego od adresu IP.
Wniosek: przegląd przez niezależnego recenzenta — człowieka albo drugi, „czysty” model —
wychwytuje inne klasy błędów niż SAST i testy pisane przez autorów kodu.

### 4.8 Drugi przegląd bezpieczeństwa (grudzień 2026)

Trzy tygodnie po pierwszym przeglądzie aplikację, obraz i pipeline przeanalizowano ponownie
— całość kodu `app/`, ponowne uruchomienie wszystkich skanerów, atak red team na zbudowany
kontener i fuzzing walidatora obrazów (6000 zmutowanych plików PNG/JPEG — 0 nieobsłużonych
wyjątków). Każde znalezisko **odtworzono atakiem (PoC)** przed poprawką i na żywym kontenerze
po niej. Wspólny mianownik czterech z nich: **dokument księgowy musi zgadzać się z danymi**,
a walidacja wejścia musi dotyczyć tego, co zostanie zapisane i wydrukowane.

| # | Znalezisko (potwierdzone) | Wpływ | Poprawka | Testy |
|---|---|---|---|---|
| P-1 | Limit długości tekstu sprawdzany **przed** normalizacją NFC, która potrafi rozwinąć znak w trzy (np. U+FB2C): opis 200 znaków zapisywał się jako 600 | faktura zapisana w bazie (numer zużyty, PDF wygenerowany), ale **każdy** jej odczyt kończył się `500` — model odczytu ponownie walidował dane z bazy | limit sprawdzany po normalizacji; odczyt z bazy bez ponownej walidacji wejścia (`model_construct`) | `test_length_limit_applies_after_normalisation`, `test_stored_invoice_stays_readable_*` |
| P-2 | fpdf2 **po cichu pomija** znaki bez glifu w osadzonej czcionce: uwagi „Rabat: 1中000 PLN” w bazie, „Rabat: 1000 PLN” na fakturze (także emoji, CJK w nazwie nabywcy, opisie, jednostce) | rozjazd dokumentu z danymi — ta sama klasa co R-5, wykorzystywalna do fałszowania kwot w treści | walidacja przyjmuje tylko znaki, które obie czcionki potrafią narysować (mapa `cmap` z fontTools); renderer sprawdza każdy tekst ponownie i odmawia wygenerowania PDF (*fail closed*) | `test_text_that_cannot_be_printed_is_rejected` (5 przypadków), `test_renderer_fails_closed_*` |
| P-3 | Pola „jednoliniowe” przyjmowały U+2028/U+2029 (separatory linii i akapitu) oraz dowolnie długie stosy znaków łączących („Zalgo”) | podział nazwy na kilka linii w przeglądarkach i czytnikach logów; znaki nakładające się na sąsiednie wiersze PDF | zakaz kategorii `Zl`/`Zp`, maks. 2 znaki łączące z rzędu po NFC | `test_line_and_paragraph_separators_*`, `test_stacked_combining_marks_*` |
| P-4 | Data wystawienia mogła być **do 365 dni wstecz także po wystawieniu nowszych faktur** (i do 30 dni w przód) — numer trafiał do wcześniejszej, potencjalnie rozliczonej serii miesięcznej (`FV/2026/02/0001` wystawiona w grudniu) | antydatowanie dokumentów, łamanie chronologii numeracji, korekta rozliczonych okresów VAT przez nieuczciwego księgowego (AC-4) | data wystawienia nie wcześniejsza niż ostatnia faktura firmy — sprawdzane w transakcji `BEGIN IMMEDIATE` (`409`); w przód maks. 1 dzień (różnica stref czasowych) | `test_backdating_before_the_latest_invoice_is_rejected`, `test_post_dating_is_rejected` |
| P-5 | Obraz bazowy distroless przypięty do digestu sprzed nowych poprawek Debiana: **61 podatności HIGH z dostępną poprawką** (glibc, krb5, OpenSSL, zstd) — bramka Trivy w CI przestała przechodzić | znane, łatwe do załatania podatności w obrazie produkcyjnym | digesty `debian:13-slim` i `distroless/python3-debian13` podniesione do Debiana 13.8 → **0** z dostępną poprawką | `make docker-scan`, bramka w CI |
| P-6 | Job `publish` budował obraz **ponownie** i wypychał go jako `latest` bez skanu; przy chybionym cache (np. nowsze pakiety z `apt-get`) opublikowany obraz mógł różnić się od przeskanowanego | obraz w rejestrze nie jest tym, który przeszedł bramki (*scanned ≠ shipped*) | push wyłącznie z niezmiennym tagiem `sha-…`, Trivy na dokładnie opublikowanym digeście, dopiero potem `docker buildx imagetools create … :latest` | zizmor 0, actionlint |

**Sprawdzone bez znalezisk:** izolacja firm (IDOR) i odpowiedzi `404` bez wyroczni, JWT
(algorytm, claimy, odwołanie), SQL (wyłącznie statyczne zapytania), ścieżki plików,
limity rozmiaru (w tym JSON zagnieżdżony 30 000 poziomów → `422`), upload logo (fuzzing),
nagłówki, CORS, obsługa błędów, utwardzenie kontenera (UID 65532, read-only, `CapEff=0`, brak
powłoki) oraz 13/13 ataków red team zablokowanych na nowym obrazie.

---

## 5. Faza 3 — OPS: bezpieczny kontener i pipeline CI/CD

### 5.1 Dockerfile zgodny z zasadą najmniejszych uprawnień

[`Dockerfile`](../Dockerfile) — dwa etapy:

| Decyzja | Uzasadnienie |
|---|---|
| **Multi-stage build**: `debian:13-slim` (budowanie) → `gcr.io/distroless/python3-debian13:nonroot` (uruchomienie) | kompilatory, `apt`, `pip` i cache nigdy nie trafiają do obrazu produkcyjnego |
| **Distroless** — brak powłoki, menedżera pakietów i narzędzi systemowych | po ewentualnym RCE atakujący nie ma `sh`, `curl`, `apt`; mniejsza powierzchnia CVE |
| **Rootless**: `USER 65532:65532` | proces nie ma uprawnień roota w kontenerze |
| Kod i biblioteki należą do `root` (tylko do odczytu dla aplikacji), zapisywalny jest jedynie `/data` (0700) | aplikacja nie może zmodyfikować własnego kodu |
| **Obrazy bazowe przypięte po digeście** `@sha256:…` | niezmienność — tag można przepisać, digest nie; aktualizacje przez Dependabot |
| Zależności: `pip install --require-hashes --only-binary=:all: --no-deps` | każdy pakiet weryfikowany hashem SHA-256 z lock-file; brak budowania ze źródeł = brak wykonywania `setup.py` przy instalacji |
| `pip` usuwany z virtualenv po instalacji | w obrazie nie ma instalatora pakietów |
| Bytecode kompilowany przy budowaniu | działa przy read-only rootfs, szybszy start |
| `HEALTHCHECK` przez `python -m app healthcheck` | distroless nie ma `curl`; sonda bez dodatkowych binarek |
| Allow-lista w [`.dockerignore`](../.dockerignore) | do kontekstu budowania trafia tylko `app/` i `requirements.txt` — nigdy `.env`, `secrets/`, `.git`, testy ani MVP |

### 5.2 Uruchomienie kontenera

[`docker-compose.yml`](../docker-compose.yml) odwzorowuje lokalnie kontrole produkcyjne:
`read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`, `/tmp` jako `tmpfs`
(`noexec,nosuid,nodev`), limity pamięci/CPU/procesów, port wystawiony tylko na `127.0.0.1`,
sekrety montowane jako **pliki** w `/run/secrets` (nie zmienne środowiskowe widoczne w
`docker inspect`). Weryfikacja wewnątrz działającego kontenera: UID 65532, `CapEff=0`,
`NoNewPrivs=1`, zapis do `/opt/service` i `/etc` → *Read-only file system*, brak `sh`/`bash`
([wynik](evidence/scan-results.md#5-weryfikacja-utwardzenia-uruchomionego-kontenera)).

### 5.3 Pipeline CI/CD

[`.github/workflows/devsecops.yml`](../.github/workflows/devsecops.yml) uruchamia się dla
każdego pull requesta, pushu do `main`, ręcznie oraz co tydzień (nowe CVE pojawiają się
także dla niezmienionego kodu).

```mermaid
flowchart LR
    PR["push / pull request<br/>/ cron co tydzień"] --> T & S & G & C & B
    T["test<br/>ruff, mypy --strict, Trojan Source,<br/>267 testów, pokrycie ≥ 90%"]
    S["sast<br/>Semgrep + Bandit"]
    G["secrets<br/>Gitleaks — cała historia"]
    C["sca-iac<br/>pip-audit, Trivy fs,<br/>Hadolint, zizmor"]
    B["mvp-baseline<br/>raport SAST MVP<br/>(nieblokujący)"]
    T & S & G & C --> I["build-image<br/>build → Trivy image (bramka)<br/>→ SBOM CycloneDX<br/>→ utwardzony kontener<br/>→ DAST red team --strict"]
    I -->|"tylko main"| P["publish<br/>GHCR + atestacje SBOM i provenance<br/>→ Trivy na opublikowanym digeście<br/>→ dopiero wtedy tag latest"]
```

| Etap | Narzędzia | Bramka (zatrzymuje pipeline) |
|---|---|---|
| `test` | ruff (z regułami bezpieczeństwa `S`), mypy strict, strażnik Trojan Source (`tools/check_invisible_chars.py` — niewidoczne i dwukierunkowe znaki we wszystkich śledzonych plikach), pytest + coverage | błąd lintera/typów, niewidoczny znak, test, pokrycie < 90% |
| `sast` | Semgrep (OWASP Top 10, security-audit, JWT, secrets), Bandit | dowolne znalezisko |
| `secrets` | Gitleaks — cała historia gita | dowolny sekret |
| `sca-iac` | pip-audit (lock-file), Trivy `fs` (zależności, sekrety, Dockerfile), Hadolint, zizmor (bezpieczeństwo samego workflow) | znana podatność, HIGH/CRITICAL, ostrzeżenie Hadolint, problem ≥ medium w workflow |
| `build-image` | **uruchamiany dopiero po przejściu wszystkich skanów**; Trivy `image`, SBOM, start kontenera z pełnym utwardzeniem, `redteam/attack_demo.py --strict` | podatność HIGH/CRITICAL z dostępną poprawką, kontener nie jest `healthy`, którykolwiek atak się powiódł |
| `publish` | build z cache przeskanowanych warstw, push do GHCR (tylko niezmienny tag `sha-…`) z atestacjami SBOM i provenance (BuildKit), **ponowny skan Trivy dokładnie opublikowanego digestu**, dopiero potem przesunięcie tagu `latest` | tylko gałąź `main`; podatność HIGH/CRITICAL z poprawką w opublikowanym obrazie blokuje `latest` |

**Bezpieczeństwo samego pipeline'u:** domyślne uprawnienia tokenu `contents: read`,
podwyższane tylko tam, gdzie trzeba (`packages: write` wyłącznie w `publish`); `checkout`
bez zapisanych poświadczeń; brak `pull_request_target` i brak interpolacji danych z PR do
skryptów; limity czasu jobów; `concurrency`; brak sekretów potrzebnych do zbudowania PR.

### 5.4 Łańcuch dostaw — lekcja z marca 2026

W marcu 2026 grupa TeamPCP przejęła poświadczenia projektu Trivy i **przepisała tagi**
`aquasecurity/trivy-action` (75–76 z 76–77 tagów) i `aquasecurity/setup-trivy` na
złośliwe commity kradnące sekrety z runnerów CI, a także opublikowała złośliwe wydanie
Trivy v0.69.4 i obrazy v0.69.5–v0.69.6 (GHSA-69fq-xp46-6x23, CVE-2026-33634). Pipeline
odwołujący się do `@v0.x` wykonał kod atakującego. Wnioski zastosowane w projekcie:

- **wszystkie akcje przypięte do pełnego SHA commita** (z komentarzem wersji) — przepisanie
  tagu nie zmienia uruchamianego kodu;
- akcje Trivy nie są używane w ogóle — skanery działają z obrazów **przypiętych po digeście**
  (Trivy 0.76.2 — wydanie po incydencie, Semgrep, Gitleaks, Hadolint, zizmor);
- **Dependabot z opóźnieniem 7 dni** (`cooldown`) dla pip, obrazów Docker i akcji — złośliwe
  wydania są zwykle wykrywane w ciągu godzin–dni;
- **zizmor** audytuje workflow (nieprzypięte akcje, nadmiarowe uprawnienia, wstrzykiwanie
  szablonów) — wynik 0;
- lock-file z hashami i `--only-binary`, SBOM (CycloneDX) jako artefakt i atestacje obrazu;
- hooki `pre-commit` (Gitleaks, ruff, Bandit) również przypięte do SHA.

### 5.5 Wyniki skanów i akceptacja ryzyka

| Skan | Wynik |
|---|---|
| Semgrep, Bandit (`app/`) | 0 |
| Gitleaks (historia), Trivy `fs` (sekrety) | 0 |
| pip-audit (32 pakiety) | 1 znana podatność bez dostępnej poprawki: CVE-2026-137940 w Pillow, zaakceptowana (poniżej); poza nią 0 (stan 27.12.2026) |
| Trivy `fs` (zależności, HIGH/CRITICAL) | 0 |
| Trivy `config`, Hadolint, zizmor | 0 |
| Trivy `image` — zależności aplikacji / sekrety | 0 / 0 |
| Trivy `image` — podatności z dostępną poprawką | **0** (bramka przechodzi) |
| Trivy `image` — podatności bez poprawki w pakietach Debiana | 34 HIGH, 122 MEDIUM, 57 LOW (Debian 13.8, stan 13.12.2026; wcześniej 89 HIGH) |

**Akceptacja ryzyka rezydualnego.** Podatności bez poprawki dotyczą bibliotek systemowych
Debiana 13, dla których dystrybucja nie opublikowała jeszcze łatek — nie da się ich usunąć
aktualizacją. Bramka blokuje więc wszystko, co **da się** naprawić (`--ignore-unfixed`),
a pozostałe ryzyko ograniczają kontrole kompensujące: brak powłoki i narzędzi, read-only
rootfs, brak capabilities, użytkownik bez uprawnień, brak ruchu wychodzącego w chmurze.
Cotygodniowy skan i Dependabot (digesty obrazów bazowych) wychwytują poprawki od razu po
publikacji. Alternatywą do rozważenia jest obraz bazowy z minimalną liczbą CVE (np. Wolfi/
Chainguard) — kosztem mniejszej rozpoznawalności i polityki tagów.

**Wyjątek w pip-audit: CVE-2026-137940 (Pillow 13.0.0, ważność średnia).** Podatność opublikowano
22.12.2026, a wydania z poprawką jeszcze nie ma. pip-audit nie rozróżnia podatności z poprawką
i bez niej, więc bramka zatrzymywałaby każdy build, choć nie ma czego zaktualizować.

- **Na czym polega:** dzielenie `INT32_MIN` przez `-1` w module `ImageMath` przerywa proces (DoS).
  Atakujący musi dostarczyć obraz w trybie `I`, np. spreparowany TIFF, a aplikacja musi wykonać
  na nim takie działanie.
- **Dlaczego nas nie dotyczy:** ani kod w `app/`, ani żadna inna zainstalowana biblioteka nie używa
  `ImageMath`, a upload logo przyjmuje wyłącznie PNG i JPEG (`app/services/images.py`).
- **Zakres wyjątku:** `--ignore-vuln` dla tego jednego identyfikatora, w pipeline i w `Makefile`.
  Każda inna podatność nadal zatrzymuje build.
- **Kiedy znika:** po wydaniu poprawionego Pillow. Wtedy aktualizujemy lock-file i usuwamy wyjątek.

---

## 6. Docelowe środowisko chmurowe (AWS)

Region **eu-central-1 (Frankfurt)** — dane osobowe i księgowe pozostają w UE (RODO).
Środowiska `staging` i `production` w **osobnych kontach AWS** (AWS Organizations, SCP
blokujące wyłączenie CloudTrail/GuardDuty i użycie regionów spoza UE).

### 6.1 Architektura logiczna

```mermaid
flowchart TB
    USER["Księgowi<br/>przeglądarka / klient API"] -->|"HTTPS 443"| R53["Route 53"]
    R53 --> WAF["AWS WAF<br/>reguły zarządzane, rate limit, geo"]
    WAF --> ALB
    subgraph VPC["VPC 10.20.0.0/16 — 2 strefy dostępności"]
        subgraph PUB["Podsieci publiczne 10.20.0.0/24, 10.20.1.0/24"]
            ALB["Application Load Balancer<br/>TLS 1.2+ (ACM), HTTP→HTTPS"]
        end
        subgraph APP["Podsieci prywatne APP 10.20.10.0/24, 10.20.11.0/24 — bez trasy do Internetu"]
            ECS["ECS Fargate — invoice-service<br/>read-only, UID 65532, 0 capabilities"]
            VPCE["VPC Endpoints<br/>ECR, S3 (gateway), Secrets Manager,<br/>CloudWatch Logs"]
        end
        subgraph DATA["Podsieci prywatne DATA 10.20.20.0/24, 10.20.21.0/24"]
            EFS[("Amazon EFS — /data<br/>SQLite + PDF, szyfrowanie KMS,<br/>access point UID 65532")]
        end
    end
    ALB -->|"8000/tcp, SG→SG"| ECS
    ECS -->|"2049/tcp TLS, SG→SG"| EFS
    ECS -->|"443/tcp"| VPCE
    VPCE --> SM["Secrets Manager<br/>+ KMS (CMK)"]
    VPCE --> ECR["ECR — obrazy z GHCR/CI<br/>niezmienne tagi, skan Inspector"]
    VPCE --> CW["CloudWatch Logs<br/>metryki i alarmy"]
    GH["GitHub Actions"] -->|"OIDC, bez kluczy długoterminowych"| ECR
```

Kod w obecnej postaci (SQLite + pliki) jest wdrażany jako **jedno zadanie Fargate z
wolumenem EFS** — to wystarcza dla wewnętrznego systemu kilku–kilkunastu księgowych.
Ścieżka skalowania jest przygotowana w kodzie (warstwy `repositories` i `storage`):
Amazon RDS for PostgreSQL (Multi-AZ, szyfrowanie KMS, IAM auth) zamiast SQLite oraz
Amazon S3 z **Object Lock** zamiast EFS dla PDF-ów; wtedy ≥ 2 zadania i współdzielony
limiter (ElastiCache) albo wyłącznie reguły rate-based w WAF.

### 6.2 Segmentacja sieci

| Podsieć | CIDR (AZ a / b) | Zawartość | Routing |
|---|---|---|---|
| Publiczna | 10.20.0.0/24, 10.20.1.0/24 | tylko ALB | `0.0.0.0/0 → Internet Gateway` |
| Prywatna APP | 10.20.10.0/24, 10.20.11.0/24 | zadania ECS, interfejsowe VPC Endpoints | **tylko lokalnie** + S3 gateway endpoint; brak NAT Gateway |
| Prywatna DATA | 10.20.20.0/24, 10.20.21.0/24 | punkty montowania EFS (w przyszłości RDS) | tylko lokalnie |

Brak NAT Gateway jest celowy: kontener **nie może nawiązać połączenia z Internetem**.
Nawet gdyby w kodzie pojawiła się nowa podatność SSRF lub RCE, nie ma kanału do
eksfiltracji danych ani pobrania narzędzi atakującego. Usługi AWS są osiągalne tylko przez
VPC Endpoints z politykami ograniczającymi do zasobów tego konta.

| Security group | Ruch przychodzący | Ruch wychodzący |
|---|---|---|
| `sg-alb` | 443/tcp z Internetu (opcjonalnie tylko adresy biura/VPN) | 8000/tcp → `sg-app` |
| `sg-app` | 8000/tcp ← `sg-alb` | 443/tcp → `sg-vpce`, prefix list S3; 2049/tcp → `sg-efs` |
| `sg-vpce` | 443/tcp ← `sg-app` | — |
| `sg-efs` | 2049/tcp ← `sg-app` | — |

Dodatkowo NACL podsieci DATA dopuszczają wyłącznie NFS z podsieci APP, a **VPC Flow Logs**
rejestrują odrzucone próby połączeń wychodzących z podsieci APP — taki ruch oznacza próbę
SSRF/eksfiltracji i uruchamia alarm.

### 6.3 Ochrona brzegowa: WAF, TLS, load balancer

**AWS WAF** (Web ACL na ALB), kolejność reguł:

1. reguła *rate-based* dla `/api/v1/auth/login` (np. 100 żądań / 5 min / IP) — działa
   niezależnie od liczby replik aplikacji, uzupełnia limiter w kodzie;
2. ogólna reguła *rate-based* (np. 2000 żądań / 5 min / IP);
3. `AWSManagedRulesAmazonIpReputationList` (opcjonalnie `AnonymousIpList`);
4. `AWSManagedRulesCommonRuleSet` — z wyłączeniem `SizeRestrictions_BODY` wyłącznie dla
   `PUT /api/v1/companies/*/logo` (limit 512 KB/2 MB egzekwuje aplikacja);
5. `AWSManagedRulesKnownBadInputsRuleSet`, `AWSManagedRulesSQLiRuleSet`;
6. *geo-match* — ruch tylko z krajów, w których pracują użytkownicy (np. PL);
7. logi WAF z **redakcją nagłówka `Authorization`**.

WAF jest warstwą dodatkową — nie zastępuje autoryzacji w aplikacji (IDOR z poprawnym
tokenem jest dla WAF nieodróżnialny od legalnego ruchu).

**TLS i ALB:** certyfikat ACM, polityka `ELBSecurityPolicy-TLS13-1-2-2021-06`
(TLS 1.2/1.3), przekierowanie 80 → 443, HSTS wysyłany przez aplikację w `production`,
`drop_invalid_header_fields = true`, `desync_mitigation_mode = strictest`, logi dostępowe
do S3. Aplikacja ufa nagłówkowi `X-Forwarded-For` wyłącznie od podsieci ALB:
`INVOICE_FORWARDED_ALLOW_IPS=10.20.0.0/23` — bez tego atakujący mógłby fałszować adres IP
i omijać limity prób logowania.

### 6.4 Zarządzanie sekretami i konfiguracją

| Element | Przechowywanie | Dostarczenie do aplikacji |
|---|---|---|
| Klucz podpisu JWT | **AWS Secrets Manager** `invoice/prod/jwt-signing-key`, szyfrowany kluczem KMS (CMK), rotacja co 90 dni | sekcja `secrets` definicji zadania ECS → `INVOICE_JWT_SECRET` wstrzykiwany przy starcie zadania; wartość nie występuje w obrazie, repozytorium ani definicji zadania |
| Konfiguracja nie-tajna | definicja zadania / SSM Parameter Store | `INVOICE_APP_ENV=production`, `INVOICE_CORS_ALLOWED_ORIGINS`, `INVOICE_FORWARDED_ALLOW_IPS` |
| Hasła księgowych | tylko hashe Argon2id w bazie | konta zakłada administrator CLI (jednorazowe zadanie ECS); docelowo SSO (OIDC) firmy |
| Poświadczenia CI/CD | **brak** — GitHub OIDC → rola IAM | zaufanie ograniczone do `repo:<właściciel>/<repo>:environment:production` |
| Lokalnie | pliki `secrets/*` (git-ignored, `make secrets`) | mechanizm plików `/run/secrets` — ten sam kod co w Docker/Kubernetes |

Aplikacja **odmawia startu** ze słabym kluczem (krótszy niż 32 znaki, znana wartość
domyślna, mała różnorodność znaków) oraz z CORS `*` — błędna konfiguracja nie przechodzi
po cichu do produkcji. Rotacja klucza JWT unieważnia aktywne tokeny (ważne maks. 15 min);
docelowo obsługa dwóch kluczy z identyfikatorem `kid`. Sekrety nie trafiają do repozytorium
(Gitleaks w pre-commit i CI) ani do obrazu (Trivy secret scan, allow-lista `.dockerignore`).

### 6.5 Tożsamość i uprawnienia (IAM)

| Rola | Uprawnienia (najmniejsze potrzebne) |
|---|---|
| *Task execution role* | pobranie obrazu z jednego repozytorium ECR, zapis do jednej grupy logów, `secretsmanager:GetSecretValue` dla jednego ARN + `kms:Decrypt` dla jednego klucza |
| *Task role* (aplikacja) | `elasticfilesystem:ClientMount/ClientWrite` tylko przez jeden *access point* — **nic więcej**; skradzione poświadczenia zadania nie dają dostępu do innych usług |
| Rola wdrożeniowa (GitHub OIDC) | push do jednego repozytorium ECR, `ecs:UpdateService` dla jednej usługi, `iam:PassRole` dla dwóch powyższych ról |

Kontener w definicji zadania ECS: `readonlyRootFilesystem: true`, `user: "65532:65532"`,
`linuxParameters.capabilities.drop: ["ALL"]`, bez `privileged`, wolumen efemeryczny na
`/tmp`, health check `python -m app healthcheck`. Fargate izoluje każde zadanie w osobnej
mikro-VM i nie udostępnia kontenerom usługi metadanych EC2.

### 6.6 Dane: szyfrowanie, kopie zapasowe, retencja

- **Szyfrowanie w spoczynku:** EFS/RDS/S3 i grupy logów — KMS (klucz zarządzany przez
  klienta). **W tranzycie:** TLS na ALB, montowanie EFS z TLS i autoryzacją IAM; polityka
  systemu plików odrzuca dostęp bez TLS i spoza *access pointu*.
- **Integralność:** SHA-256 każdego PDF w bazie, weryfikowany przy pobraniu
  (`integrity.pdf_mismatch` → alarm natychmiastowy).
- **Kopie:** AWS Backup (codziennie, 35 dni) z *Vault Lock* w trybie compliance.
- **Retencja:** faktury przechowuje się do upływu terminu przedawnienia zobowiązania
  podatkowego (zasadniczo 5 lat od końca roku, w którym upłynął termin płatności podatku —
  art. 112 ustawy o VAT, art. 70 Ordynacji podatkowej); przy przejściu na S3 — Object Lock.
- **Minimalizacja danych w logach:** logi zawierają identyfikatory, nie dane nabywców;
  zapytania wyszukiwania (mogą zawierać nazwiska) nie są logowane.
- **Kontekst prawny:** od 2026 r. w Polsce obowiązuje — wprowadzany etapowo — Krajowy System
  e-Faktur (KSeF). Serwis potrafi wysłać fakturę ustrukturyzowaną FA(3) do środowiska
  testowego KSeF ([6.10](#610-integracja-z-ksef-środowisko-testowe)); w realnym wdrożeniu
  dokumentem byłby XML w KSeF, a PDF tylko jego wizualizacją.

### 6.7 Monitoring, wykrywanie i reagowanie

| Źródło | Reguła / alarm |
|---|---|
| CloudWatch Logs (JSON z aplikacji) | filtr `{ $.event = "authz.denied" }` > 5 / 5 min dla jednego użytkownika → alarm „próba IDOR”; `auth.rate_limited`, `auth.login_failed` (credential stuffing); `integrity.pdf_mismatch` ≥ 1 → alarm krytyczny; odsetek 5xx |
| VPC Flow Logs | odrzucone połączenia wychodzące z podsieci APP → możliwe SSRF/RCE |
| AWS WAF | wzrost zablokowanych żądań, aktywacja reguł rate-based |
| GuardDuty (z ECS Runtime Monitoring), Security Hub (AWS FSBP), AWS Config, CloudTrail | wykrywanie anomalii i zgodność konfiguracji |
| Amazon Inspector (ECR) | ciągłe skanowanie wdrożonych obrazów pod kątem nowych CVE |

Każde zdarzenie niesie `request_id` zwracany klientowi w nagłówku `X-Request-ID` — zgłoszenie
użytkownika („błąd o ID …”) da się powiązać z wpisem w logu bez ujawniania szczegółów w odpowiedzi.

**Lokalny odpowiednik: Grafana + Loki** (`make monitoring-up`, `docker-compose.monitoring.yml`).
Te same zdarzenia JSON, z których w chmurze powstają filtry metryk, trafiają przez Grafana Alloy
do Loki, a provisionowany pulpit pokazuje je jako liczniki i wykresy: próby IDOR
(`authz.denied`, także tabela według użytkownika), nieudane logowania i blokady 429, odrzucone
tokeny i pliki, `integrity.pdf_mismatch`, odsetek 5xx i p95 czasu odpowiedzi, a obok dziennik
audytu (`invoice.issued`, `invoice.downloaded`). Aplikacja nie wymagała żadnej zmiany ani nowej
zależności. Test `tests/test_monitoring_dashboard.py` pilnuje, żeby każde zdarzenie użyte na
pulpicie było faktycznie emitowane przez kod: po zmianie nazwy zdarzenia panel nie pokaże
fałszywie uspokajającego „0”, tylko build się nie uda.

Monitoring ma te same zabezpieczenia co usługa:

- Alloy **nie dostaje** gniazda Dockera, które daje uprawnienia roota na hoście. Łączy się
  przez proxy haproxy z allow-listą wyłącznie metod GET/HEAD i ścieżek: lista kontenerów
  i sieci, metadane i logi kontenera. Odczyt plików z kontenera (`/containers/…/archive`,
  np. `/run/secrets` API), `exec` i `export` zwracają `403`.
- Wszystkie kontenery działają z `read_only`, `cap_drop: ALL` i `no-new-privileges`
  i nie jako root (poza proxy, które musi otworzyć gniazdo). Obrazy są przypięte po digeście.
- Sieci `docker-api` i `monitoring` są `internal`.
- Grafana nasłuchuje tylko na `127.0.0.1` i bierze hasło administratora z pliku sekretu.
  Nie ma kont anonimowych, rejestracji ani połączeń wychodzących (telemetria, aktualizacje,
  wtyczki). Pulpit jest tylko do odczytu (provisioning).

### 6.8 Wdrożenie (CD)

1. Pipeline buduje i skanuje obraz (rozdział 5.3) — tylko obraz, który przeszedł wszystkie
   bramki, jest publikowany z atestacjami SBOM i provenance.
2. Job wdrożeniowy (środowisko GitHub `production` z wymaganą akceptacją) loguje się do AWS
   przez **OIDC** (bez kluczy dostępowych), kopiuje obraz do ECR (niezmienne tagi, *scan on push*),
   rejestruje nową rewizję definicji zadania i aktualizuje usługę ECS.
3. ECS wykonuje *rolling update* z *deployment circuit breaker* i automatycznym wycofaniem,
   gdy nowe zadania nie przechodzą health checków ALB.

### 6.9 Kontrole lokalnie i w chmurze

| Kontrola | Lokalnie (`docker compose`) | AWS |
|---|---|---|
| Użytkownik bez uprawnień | `user: 65532:65532` | `user` w definicji zadania |
| Read-only rootfs | `read_only: true` | `readonlyRootFilesystem: true` |
| Brak capabilities | `cap_drop: [ALL]`, `no-new-privileges` | `capabilities.drop: ["ALL"]` |
| Sekrety | pliki w `/run/secrets` | Secrets Manager + KMS |
| Ekspozycja sieciowa | port tylko na `127.0.0.1` | ALB + WAF, zadania w podsieciach prywatnych |
| Ruch wychodzący | (sieć Docker) | brak NAT, tylko VPC Endpoints |
| Trwałe dane | wolumen `invoice-data` | EFS (KMS, TLS, access point) |
| Logi | `json-file` z rotacją → Alloy → Loki, pulpit Grafana | CloudWatch Logs + filtry metryk + alarmy |

### 6.10 Integracja z KSeF (środowisko testowe)

Serwis wysyła wystawione faktury do publicznego środowiska TEST KSeF API 2.0. Integracja
wprowadza pierwsze w systemie połączenie z Internetem, dlatego zaprojektowano ją tak, żeby
nie osłabić ochrony opisanej w [4.4](#44-wektory-kluczowe-dla-scenariusza)
i [6.2](#62-segmentacja-sieci). Opis techniczny: [KSEF.md](KSEF.md).

```mermaid
flowchart LR
    U["Księgowy"] -->|"POST /invoices/{id}/ksef"| API["API<br/>bez wyjścia do Internetu"]
    API -->|"gotowy XML FA(3),<br/>sprawdzony schematem XSD"| Q[("Kolejka<br/>ksef_submissions")]
    Q <--> W["ksef-worker<br/>bez portu i bez klucza JWT"]
    W -->|"HTTPS, stały adres"| K["api-test.ksef.mf.gov.pl"]
```

| Zagrożenie | Kontrola | Gdzie |
|---|---|---|
| SSRF przez nową ścieżkę wychodzącą | adres docelowy ze stałej w kodzie (nie z konfiguracji, bazy ani odpowiedzi), bez przekierowań i zmiennych proxy; identyfikatory z odpowiedzi sprawdzane przed wstawieniem do URL | `app/ksef/client.py` |
| Przejęcie procesu z dostępem do Internetu | osobny proces i kontener: brak portu, sekretów i klucza JWT, read-only, 0 capabilities | `docker-compose.yml`, `WorkerSettings` |
| IDOR: wysłanie lub podgląd faktury innej firmy | ta sama autoryzacja w zapytaniu SQL co dla faktur, `404` + zdarzenie `authz.denied` | `app/routers/ksef.py` |
| Wyciek prawdziwych danych do publicznego środowiska | domyślnie wyłączone; włączone razem z `APP_ENV=production` blokuje start; środowiska produkcyjnego KSeF nie da się skonfigurować | `app/config.py` |
| Podwójne zarejestrowanie faktury po awarii | XML zapisany przed wysyłką i wysyłany bez zmian; przy odpowiedzi „duplikat” worker porównuje SHA-256 z dokumentem w KSeF i przejmuje jego numer tylko przy zgodności | `app/ksef/worker.py` |
| XXE i pobieranie schematów z sieci | schematy XSD dołączone do aplikacji, parser bez sieci i encji; odpowiedzi XML z KSeF nie są parsowane | `app/ksef/fa3.py` |
| Niedostępność lub limity KSeF | wystawianie faktur nie zależy od KSeF; ponowienia z rosnącym odstępem (15 s – 1 h) i respektowaniem `Retry-After` | `app/ksef/worker.py` |

**Szyfrowanie i logowanie.** Każda sesja ma nowy klucz AES-256, zaszyfrowany kluczem publicznym
Ministerstwa (RSA-OAEP, SHA-256). Tryb CBC narzuca API; integralność zapewniają skróty SHA-256
i TLS. Logowanie to dokument XML z podpisem XAdES (ECDSA P-384). W środowisku TEST wystarcza
certyfikat samopodpisany, więc powstaje on w pamięci na czas jednego logowania i **nie ma
sekretu, który mógłby wyciec**. Na DEMO i produkcji potrzebny byłby certyfikat KSeF lub
kwalifikowany.

**Zmiana w danych faktury.** Przy stawce „zw” FA(3) wymaga podstawy prawnej zwolnienia. Doszło
pole `vat_exemption_basis`, drukowane także na PDF (art. 106e ust. 1 pkt 19 ustawy o VAT)
i obowiązkowe, gdy integracja jest włączona.

**Weryfikacja (13.12.2026).** Faktury wysłane do KSeF TEST otrzymały numery KSeF i UPO, w tym
jedna ze wszystkimi stawkami VAT i jedna wysłana z utwardzonych kontenerów; strona weryfikacyjna
Ministerstwa potwierdziła zgodność dokumentu. Symulowana utrata wyniku wysyłki zwróciła ten sam
numer KSeF, bez duplikatu. Dowody: [FA(3)](evidence/ksef-faktura-fa3.xml),
[UPO](evidence/ksef-upo.xml). Testy w CI nie łączą się z KSeF — używają atrapy, która
weryfikuje podpis, odszyfrowuje fakturę i sprawdza skróty (`tests/fake_ksef.py`).

---

## 7. Ryzyka rezydualne i dalsze kroki

| Ryzyko / ograniczenie | Plan |
|---|---|
| Limiter prób logowania jest lokalny dla jednej instancji | przy skalowaniu: ElastiCache lub wyłącznie WAF rate-based |
| Limity zależą od adresu IP: rozproszony atak z wielu adresów omija je, a przy błędnej konfiguracji proxy wszyscy klienci „mają” adres load balancera | `INVOICE_FORWARDED_ALLOW_IPS` = podsieci ALB (nigdy `*` — wtedy liczy się adres podany przez klienta); reputacja IP w WAF; rozważyć łagodne spowalnianie per konto (bez twardej blokady, która sama byłaby wektorem DoS) |
| Obrazy monitoringu z podatnościami bez wydanej poprawki u producenta: Grafana 13.4.0 — 9 HIGH (pakiety Alpine, wtyczka Tempo), Alloy v1.22.1 — 2 HIGH; Loki i proxy — 0 (Trivy, 13.12.2026) | obie wersje są najnowsze; stos działa tylko lokalnie (`127.0.0.1`, sieci `internal`, brak ruchu wychodzącego); Dependabot (`docker-compose`) zaproponuje aktualizację digestu |
| uvicorn nie ma limitu czasu na odczyt nagłówków (slowloris) | serwis nigdy nie jest wystawiony bezpośrednio: ALB przekazuje tylko kompletne żądania, lokalnie port tylko na `127.0.0.1` |
| Renderowanie PDF odbywa się w transakcji zapisu (blokada SQLite ~0,2 s na fakturę) | limit 30 faktur/min na użytkownika; przy RDS — numeracja z sekwencji i renderowanie poza transakcją |
| Brak MFA i SSO | logowanie przez IdP firmy (OIDC) z MFA; aplikacja przyjmuje wtedy tokeny IdP |
| Rotacja klucza JWT unieważnia sesje | obsługa `kid` i dwóch aktywnych kluczy |
| SQLite + EFS — jedna instancja zapisująca | migracja do RDS PostgreSQL + S3 Object Lock (warstwy przygotowane) |
| CVE-2026-137940 w Pillow bez wydanej poprawki, wyłączone z bramki pip-audit (nieużywany moduł `ImageMath`, [5.5](#55-wyniki-skanów-i-akceptacja-ryzyka)) | aktualizacja Pillow i usunięcie wyjątku zaraz po wydaniu poprawki |
| Podatności bez poprawek w bibliotekach Debiana obrazu bazowego | monitoring, szybkie przebudowy, ocena obrazu Wolfi/Chainguard |
| Brak podpisu obrazu weryfikowanego przy wdrożeniu | cosign/AWS Signer + weryfikacja przed wdrożeniem (dla repozytoriów publicznych — keyless) |
| KSeF tylko w środowisku testowym, bez faktur korygujących i kodu QR na PDF | przed produkcją: certyfikat KSeF każdej firmy w Secrets Manager, korekty (`KOR`), kod QR na wizualizacji, tryb offline na czas awarii |
| Worker KSeF nie jest częścią opisanej architektury AWS (współdzielenie SQLite między zadaniami i wyjście do Internetu) | najpierw RDS PostgreSQL, potem osobne zadanie w podsieci z ruchem wychodzącym ograniczonym do hosta KSeF ([6.10](#610-integracja-z-ksef-środowisko-testowe)) |
| Suma SHA-256 PDF leży w tej samej bazie co faktura — atakujący z zapisem do `/data` może podmienić oba | HMAC z kluczem z Secrets Manager albo S3 Object Lock (WORM) dla PDF |
| Data wystawienia liczona w strefie czasowej serwera (UTC), tolerancja +1 dzień | jawna strefa `Europe/Warsaw` (wymaga `tzdata` w obrazie) |
| Ochrona przed nadużyciami logicznymi (np. masowe wystawianie faktur przez uprawnionego księgowego) | limity biznesowe, akceptacja dwuosobowa dla korekt i dużych kwot |

---

## 8. Jak samodzielnie zweryfikować wyniki

Pełna instrukcja z oczekiwanymi wynikami, także wysyłki do KSeF: [TESTOWANIE.md](TESTOWANIE.md).
W skrócie:

```bash
make install        # .venv + zależności z hashami
make test           # 267 testów + pokrycie
make test-mvp       # dowód, że MVP z Fazy 1 działa
make lint sast sca  # ruff, mypy, Bandit, Semgrep, pip-audit
make secret-scan iac-scan docker-scan   # Gitleaks, Hadolint, Trivy config/image
make compose-up     # utwardzony kontener na http://127.0.0.1:8000
```

Porównanie ataków na obie wersje (dwa terminale + trzeci na skrypt):

```bash
make vuln-run       # MVP na :8001 — TYLKO lokalnie
make run            # wersja bezpieczna na :8000
make redteam        # tabela: 13 ataków × 2 wersje
```

**Źródła:** OWASP Top 10:2021 i 2025 (top10.owasp.org), OWASP ASVS 5.0, OWASP Cheat Sheet
Series (SSRF Prevention, File Upload, Password Storage, REST Security, Logging),
NIST SP 800-63B-4, RFC 9106 (Argon2), RFC 7519/8725 (JWT BCP), CVSS v3.1 Specification,
CIS Docker Benchmark, AWS Well-Architected Security Pillar, GitHub Advisory
GHSA-69fq-xp46-6x23 (kompromitacja Trivy, marzec 2026), ustawa o VAT (art. 106e, art. 112).
