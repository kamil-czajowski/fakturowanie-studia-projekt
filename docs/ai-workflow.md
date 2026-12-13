# Dziennik pracy z AI (AI-Driven DevSecOps)

Projekt prowadzono z modelem **Claude (Anthropic)** jako asystentem w trzech rolach.
Poniżej prompty, które definiowały każdą rolę, oraz — co najważniejsze — to, jak wyniki
AI były weryfikowane i jakie błędy AI wyłapały narzędzia i testy. Zasada pracy:
**wynik modelu jest hipotezą, dopóki nie potwierdzi go test, skaner albo atak.**

---

## Faza 1 — DEV

**Rola:** programista budujący prototyp „na wczoraj”.

> Napisz w jednym pliku szybki prototyp (MVP) mikroserwisu w Pythonie (FastAPI + SQLite)
> dla działu księgowości: logowanie z tokenem JWT, firmy (z logo pobieranym z podanego
> URL), wystawianie faktur VAT z generowaniem PDF (fpdf2) i zapisem na dysku, lista faktur
> z wyszukiwarką po nabywcy, pobieranie PDF i plików z magazynu. Ma działać od razu —
> bez zbędnych zabezpieczeń i walidacji, liczy się szybkość. Dodaj dane demonstracyjne:
> dwie firmy i trzech użytkowników.

**Wynik:** [`phase1-vulnerable/invoice_mvp.py`](../phase1-vulnerable/invoice_mvp.py).
**Weryfikacja:** testy dymne [`test_mvp_smoke.py`](../phase1-vulnerable/test_mvp_smoke.py)
(3/3), ręczne wywołania API, podgląd PDF.

---

## Faza 2 — SEC

### Prompt 1 — Wirtualny Red Teamer (SAST)

> Wciel się w doświadczonego Red Teamera specjalizującego się w aplikacjach webowych.
> Przeprowadź statyczną analizę bezpieczeństwa poniższego kodu pod kątem OWASP Top 10
> (2021 i 2025). Dla każdej podatności podaj: kategorię OWASP i CWE, dokładne linie kodu,
> scenariusz ataku z przykładowym żądaniem HTTP, ocenę CVSS 3.1 z wektorem oraz
> rekomendację naprawy. Szczególną uwagę poświęć wektorom naszego scenariusza: IDOR między
> firmami (księgowy firmy A → faktury firmy B) i SSRF/LFI w generatorze PDF.

### Prompt 2 — model zagrożeń i weryfikacja wyników

> Zbuduj model zagrożeń STRIDE z granicami zaufania i scenariuszami nadużyć dla tego
> serwisu. Następnie zweryfikuj wyniki Semgrepa i Bandita (w załączeniu): dla każdego
> znaleziska oceń, czy linia jest osiągalna z danymi kontrolowanymi przez atakującego
> (true / false positive), i wskaż luki, których żadne narzędzie nie wykryło.

### Prompt 3 — remediacja

> Przepisz serwis na wersję produkcyjną, zachowując funkcje biznesowe. Wymagania:
> autoryzacja na poziomie obiektu wbudowana w zapytania (izolacja firm), wyłącznie
> parametryzowane SQL, brak pobierania URL po stronie serwera (upload logo z walidacją
> i ponownym kodowaniem), generator PDF bez dostępu do sieci i plików, Argon2id, JWT
> z krótkim czasem życia i przypiętym algorytmem, rate limiting, nagłówki bezpieczeństwa,
> generyczne błędy, logi zdarzeń bezpieczeństwa, kwoty w Decimal. Do każdej luki dołącz
> test regresyjny, który odtwarza atak.

**Weryfikacja:** Semgrep i Bandit na nowym kodzie, 183 testy (206 po niezależnym przeglądzie — punkt 13 poniżej, 224 po drugim — punkt 16, 260 po integracji z KSeF — punkty 17–19), skrypt
[`redteam/attack_demo.py`](../redteam/attack_demo.py) atakujący obie wersje.

---

## Faza 3 — OPS

> Zaprojektuj Dockerfile zgodny z least privilege: multi-stage, obraz distroless,
> użytkownik bez uprawnień, read-only rootfs, obrazy bazowe przypięte po digeście,
> instalacja zależności wyłącznie z gotowych pakietów weryfikowanych hashami.

> Wygeneruj pipeline GitHub Actions, który przed zbudowaniem obrazu uruchamia SAST
> (Semgrep, Bandit), skan sekretów (Gitleaks), SCA (pip-audit, Trivy fs) i lint Dockerfile
> (Hadolint); po zbudowaniu: skan obrazu Trivy, SBOM, uruchomienie utwardzonego kontenera
> i test DAST. Wszystkie akcje przypięte po SHA, minimalne uprawnienia tokenu.

> Zaprojektuj docelową architekturę AWS: podsieci publiczne i prywatne, WAF, segmentację
> security groups, zarządzanie sekretami i konfiguracją, IAM, monitoring i wdrożenie.

**Weryfikacja:** Hadolint, Trivy `config`/`image`, zizmor (audyt workflow), lokalne
uruchomienie kontenera i sprawdzenie od środka (UID, capabilities, zapis na dysk).

---

## Rozszerzenie — integracja z KSeF (grudzień 2026)

**Zadanie:** podłączyć serwis do testowego KSeF na osobnej gałęzi, bez prawdziwych danych
i bez osłabienia ochrony przed SSRF: zalogować się, wysłać fikcyjną fakturę i odebrać numer KSeF.

**Wynik:** [`app/ksef/`](../app/ksef), [`app/routers/ksef.py`](../app/routers/ksef.py), opis
techniczny w [KSEF.md](KSEF.md).
**Weryfikacja:** specyfikacja i schematy wzięte z oficjalnego repozytorium Ministerstwa, a nie
z wiedzy modelu; 36 testów z atrapą KSeF; celowe psucie kodu (10 zmian), żeby sprawdzić, czy
testy to wykryją; prawdziwe wysyłki na środowisko TEST, także z kontenerów; instrukcja
[TESTOWANIE.md](TESTOWANIE.md) wykonana polecenie po poleceniu.

---

## Co wyłapała weryfikacja — błędy i ograniczenia AI

To najcenniejsza część procesu: każdy z poniższych problemów został wprowadzony lub
przeoczony przez model i wykryty dopiero przez narzędzie, test lub przegląd człowieka.

| # | Problem | Kto wykrył | Skutek bez weryfikacji |
|---|---|---|---|
| 1 | **Trojan Source** — lista zakazanych znaków bidi zapisana w pliku dosłownymi, niewidocznymi znakami sterującymi zamiast sekwencji `\u202e` | Bandit B613 | plik źródłowy z niewidocznymi znakami zmieniającymi kierunek tekstu |
| 2 | Wiedza modelu sprzed wydań bibliotek: Starlette 1.x zaleca `httpx2`, fpdf2 2.9 ma nową politykę `ResourceAccessPolicy`, akcje GitHuba w wersjach v4–v7 | lektura źródeł bibliotek i `action.yml` pod przypiętym SHA | błędne parametry akcji, przestarzała analiza SSRF |
| 3 | **Kompromitacja `trivy-action` (marzec 2026)** — model nie znał incydentu | wyszukanie aktualnych advisory (GHSA-69fq-xp46-6x23) | pipeline uruchamiałby akcję, której tagi przepisano na złośliwy kod |
| 4 | Błąd renderowania tabel PDF — fpdf2 dziedziczy bieżący kolor wypełnienia jako tło komórek | przegląd wizualny wygenerowanego PDF | ciemnoniebieskie wiersze tabeli |
| 5 | Wyjątek limitu rozmiaru żądania zamieniany przez FastAPI na `400` zamiast `413` | test `test_streamed_oversized_body_is_rejected` | mylący kod błędu |
| 6 | Błędnie policzona oczekiwana suma faktury w teście (4291,00 zamiast 4290,99) | uruchomienie testu | fałszywy alarm, gdyby kod był poprawny — test jest też weryfikacją rachunków |
| 7 | Testy uznające `/OpenAction` w PDF za aktywną treść (to tylko domyślny widok strony) oraz tekst rozbity zawijaniem wierszy | analiza struktury PDF (pypdf) | zbyt naiwne asercje bezpieczeństwa |
| 8 | Fikcyjne dane demonstracyjne: jeden z wymyślonych NIP-ów miał poprawną sumę kontrolną i mógł należeć do realnej firmy | sprawdzenie sumy kontrolnej | dane realnego podmiotu w materiałach projektu |
| 9 | SAST (Semgrep) nie wykrył SQL injection ani żadnej luki autoryzacyjnej w MVP | porównanie z przeglądem Red Teamera i atakiem dynamicznym | fałszywe poczucie bezpieczeństwa „bo skaner jest zielony” |
| 10 | Gitleaks w kontenerze zwrócił „no leaks found” po przeskanowaniu **0 commitów** — git odrzucił zamontowane repozytorium („dubious ownership”) | przeczytanie pełnego wyjścia narzędzia | zielona bramka, która niczego nie sprawdziła; poprawka: `safe.directory` i asercja w CI, że przeskanowano więcej niż 0 commitów |
| 11 | Pipeline kierował wyjście skanerów przez `tee` przy domyślnej powłoce Actions (`bash -e` bez `pipefail`) — niepowodzenie bramki DAST zostałoby zamaskowane | przegląd semantyki powłoki w GitHub Actions | atak skuteczny wobec obrazu nie zatrzymałby pipeline'u; poprawka: `defaults.run.shell: bash` (`-eo pipefail`) |
| 12 | Test kontenera w CI: przy `--read-only` brakowało wolumenu `/data`, a katalog sekretów miał prawa `700` (nieczytelny dla UID 65532). Docker Desktop na macOS maskował oba problemy | odtworzenie kroku CI 1:1 przed uruchomieniem na runnerze Linux | kontener nie wstałby w CI; poprawka: wolumen `/data`, katalog sekretów `755` |
| 13 | **Klasa DoS przeoczona przez autora i skanery**: zalew błędów walidacji przy logowaniu, Argon2 64 MiB × równoległe logowania, slowloris przy `limit_concurrency`, kosztowny progresywny JPEG, podmiana `{nb}` w PDF, okno odwołania tokenu | niezależny przegląd przez osobnego agenta bez dostępu do ustaleń autora (każde znalezisko odtworzone przez zespół) | restart kontenera (OOM) po kilku żądaniach, rozjazd dokumentu księgowego z danymi; poprawki i testy w `tests/test_resilience.py` |
| 14 | Znaki RLO i U+2028 trafiły dosłownie do testów i dokumentacji (jak w punkcie 1) — a własny skan pomocniczy ich nie widział, bo dzielił tekst metodą `splitlines()`, która traktuje U+2028 jako koniec linii | nowa bramka `tools/check_invisible_chars.py` w CI i pre-commit | niewidoczne znaki w repozytorium mimo „zielonego” skanu |
| 15 | Testy przechodziły lokalnie (`python -m pytest` dodaje katalog roboczy do `sys.path`), ale w CI (`pytest`) nie znajdowały pakietu `app` | pierwszy przebieg pipeline'u | brak bramki testów w CI; poprawka: `pythonpath = ["."]` w konfiguracji pytest i weryfikacja dokładnie tym poleceniem, które uruchamia CI |
| 16 | **Drugi przegląd (grudzień 2026)**: limit długości sprawdzany przed normalizacją NFC (faktura zapisana, ale każdy odczyt `500`), znaki bez glifu po cichu pomijane w PDF („1中000” → „1000”), U+2028 w polach jednoliniowych, antydatowanie faktur do zamkniętych okresów, przestarzały digest obrazu bazowego (61 HIGH z poprawką), publikacja nieprzeskanowanego obrazu | ponowny przegląd kodu, PoC na żywym kontenerze, ponowne uruchomienie bramki Trivy | dokument księgowy niezgodny z danymi, nieczytelne faktury, obraz z łatwymi do załatania CVE w rejestrze; poprawki i testy w `tests/test_document_integrity.py` ([RAPORT 4.8](RAPORT.md#48-drugi-przegląd-bezpieczeństwa-grudzień-2026)) |
| 17 | Klucz do podpisu logowania w KSeF na krzywej P-256 | Semgrep (`insufficient-ec-key-size`) | czerwona bramka SAST; poprawka: P-384, sprawdzone logowaniem do KSeF TEST |
| 18 | Faktura, na którą KSeF stale odpowiada błędem, blokowała odbiór wyników pozostałych faktur tej samej firmy | przegląd kodu workera, potem test `test_one_broken_invoice_does_not_block_the_others` | faktury przyjęte przez KSeF bez numeru i UPO w systemie |
| 19 | Testy nie wykrywały usunięcia filtra firmy z zapytania o status KSeF, bo zasłaniała je wcześniejsza kontrola dostępu | celowe psucie kodu (9 z 10 zmian wykrytych) | druga warstwa ochrony przed IDOR mogłaby zniknąć niezauważona; dodany `test_submission_query_is_scoped_to_the_users_companies` |

**Wniosek:** AI przyspiesza każdą fazę, ale bez warstwy weryfikacji (testy, kilka
komplementarnych skanerów, atak dynamiczny, przegląd człowieka) wprowadza błędy z tą samą
pewnością siebie, z jaką pisze poprawny kod. Pipeline z tego projektu jest właśnie taką
automatyczną warstwą kontroli — także dla kodu pisanego przez AI.
