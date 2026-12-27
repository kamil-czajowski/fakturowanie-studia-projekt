# Instrukcja prezentacji — Invoice Service + Grafana

Scenariusz na 10–15 minut. Pokazuje, że **usługa działa** (księgowi wystawiają faktury, PDF-y
się generują i pobierają) i że **zabezpieczenia działają** (ataki są blokowane, a każdy z nich
zostawia ślad na pulpicie Grafany).

Najlepszy układ ekranu: **po lewej terminal, po prawej Grafana**. Pulpit odświeża się co 10 s,
więc każda komenda z terminala po chwili pojawia się na wykresach.

> Wszystkie dane (firmy, NIP-y, osoby, rachunki) są fikcyjne. Komendy uruchamiaj tylko na
> własnej, lokalnej instancji.

---

## 1. Przygotowanie (raz, przed prezentacją)

Wymagania: Docker Desktop (uruchomiony), `make`, Python 3.13, `curl` i `jq` (na macOS są
w systemie).

```bash
make install
```

```bash
make secrets
```

`make secrets` tworzy w git-ignorowanym katalogu `secrets/` klucz JWT, hasło kont demo
(`anna`, `bartek`, `celina`) i hasło administratora Grafany, a potem wypisuje oba hasła.

**Zajęte porty.** API startuje na `127.0.0.1:8000`, Grafana na `127.0.0.1:3000`. Jeśli coś już
z nich korzysta, zmień port w wywołaniu, np. `make monitoring-up INVOICE_HTTP_PORT=8080
GRAFANA_PORT=3001`, i ustaw ten sam adres w zmiennej `API` w punkcie 3. Uwaga: jeśli inna
aplikacja na Twoim komputerze odpytuje `localhost:8000` (np. `GET /api/state`), jej żądania
trafią do tej usługi i pokażą się na pulpicie jako odpowiedzi `404`. Przed prezentacją ją
wyłącz albo użyj innego portu.

## 2. Start usługi i Grafany

```bash
make monitoring-up
```

Polecenie buduje utwardzony obraz API i uruchamia pięć kontenerów:

| Kontener | Rola |
|---|---|
| `api` | Invoice Service (dane demo: firmy Alfa i Beta, 4 faktury) |
| `docker-proxy` | proxy do API Dockera **tylko do odczytu** (lista kontenerów i ich logi) |
| `alloy` | zbiera logi JSON z kontenera `api` |
| `loki` | przechowuje logi (7 dni) |
| `grafana` | pulpit na http://127.0.0.1:3000 |

Sprawdzenie (wszystkie `Up`, `api` dodatkowo `healthy`):

```bash
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml ps
```

Otwórz **http://127.0.0.1:3000** i zaloguj się jako `admin`, hasłem z `make secrets`
(`cat secrets/grafana_admin_password`). Pulpit **„Invoice Service — bezpieczeństwo i
działanie”** otwiera się jako strona startowa. Do prezentacji:

- zakres czasu **Last 15 minutes**, odświeżanie **10s** (prawy górny róg);
- tryb pełnoekranowy: dopisz `&kiosk` do adresu (wyjście: `Esc`).

Pulpit ma cztery sekcje:

| Sekcja | Co pokazuje |
|---|---|
| **Stan usługi** | czy API odpowiada (sonda HEALTHCHECK), żądania/min, błędy 5xx, czas odpowiedzi p95, liczba faktur i pobranych PDF |
| **Księgowość — dziennik audytu** | wystawione i pobrane faktury w czasie, ślad audytowy „kto, co, kiedy” |
| **Bezpieczeństwo — wykryte i zablokowane** | próby IDOR, nieudane logowania, blokady 429, odrzucone tokeny i pliki, integralność PDF, tabela odmów wg użytkownika, strumień zdarzeń |
| **Wydajność endpointów** | p95 czasu odpowiedzi dla każdej trasy API |

Kolory: **zielony** — w normie, **pomarańczowy** — atak wykryty i *zablokowany*,
**czerwony** — incydent wymagający reakcji (np. 5xx albo podmieniony PDF).

## 3. Terminal: zmienne i logowanie

Wklej do terminala (zsh lub bash, w katalogu projektu):

```bash
export API=http://127.0.0.1:8000
export INVOICE_DEMO_PASSWORD="$(cat secrets/invoice_demo_password)"
mkdir -p var/demo
login() {
  printf '{"username":"%s","password":"%s"}' "$1" "$INVOICE_DEMO_PASSWORD" |
    curl -s "$API/api/v1/auth/login" -H 'Content-Type: application/json' --data @- |
    jq -r .access_token
}
ANNA=$(login anna)
BARTEK=$(login bartek)
```

`anna` jest księgową firmy **Alfa**, `bartek` — firmy **Beta**, `celina` — biura rachunkowego
obsługującego obie. Hasło przechodzi przez `printf` (polecenie wbudowane powłoki) i stdin
`curl`, więc nie widać go na liście procesów. Token JWT jest ważny 15 minut; po tym czasie
wywołaj `ANNA=$(login anna)` ponownie.

## 4. Scenariusz A — wystawianie i przesyłanie faktur

**A1. Kim jestem i do jakich firm mam dostęp**

```bash
curl -s "$API/api/v1/auth/me" -H "Authorization: Bearer $ANNA" | jq
```

```bash
ALFA=$(curl -s "$API/api/v1/auth/me" -H "Authorization: Bearer $ANNA" | jq -r '.companies[0].id')
```

Anna widzi tylko firmę Alfa. Uprawnienia są czytane z bazy przy każdym żądaniu, a nie z tokenu.

**A2. Logo firmy (upload zamiast pobierania z URL)**

```bash
curl -s -o /dev/null -w 'HTTP %{http_code}\n' -X PUT "$API/api/v1/companies/$ALFA/logo" \
  -H "Authorization: Bearer $ANNA" -F "file=@demo/logo-alfa.png"
```

Oczekiwane: `HTTP 204`. Serwer sprawdza plik i koduje go od nowa do PNG.
W Grafanie: *Dziennik audytu* → `company.logo_updated`.

**A3. Wystawienie faktury**

Treść faktury jest w [`demo/faktura.json`](../demo/faktura.json): nabywca, pozycje w stawkach
23% i 5%, termin i forma płatności. `jq` wstawia do niej identyfikator firmy:

```bash
jq --arg id "$ALFA" '.company_id = $id' demo/faktura.json |
  curl -s "$API/api/v1/invoices" -H "Authorization: Bearer $ANNA" \
    -H 'Content-Type: application/json' --data @- > var/demo/faktura.json
jq '{number, totals, vat_summary}' var/demo/faktura.json
```

```bash
INV=$(jq -r .id var/demo/faktura.json)
```

Oczekiwane: numer `FV/<rok>/<miesiąc>/<kolejny>` i sumy **6 158,00 netto, 1 387,90 VAT,
7 545,90 brutto**. Numer, sumy, dane sprzedawcy i PDF wylicza serwer; klient przysyła tylko
dane nabywcy i pozycje.
W Grafanie: *Wystawione faktury* +1, *Faktury wystawione i pobrane*, *Dziennik audytu* →
`invoice.issued`.

**A4. Pobranie PDF**

```bash
curl -s -o var/demo/faktura.pdf -w 'HTTP %{http_code}, %{size_download} B\n' \
  "$API/api/v1/invoices/$INV/pdf" -H "Authorization: Bearer $ANNA"
```

```bash
open var/demo/faktura.pdf
```

Na Linuksie zamiast `open` użyj `xdg-open`. PDF ma logo, polskie znaki i podsumowanie VAT
według stawek. Przed wysłaniem pliku serwer sprawdza jego SHA-256.
W Grafanie: *Pobrane PDF* +1, `invoice.downloaded` w dzienniku audytu.

**A5. Lista i wyszukiwanie**

```bash
curl -s "$API/api/v1/invoices?q=Gamma&limit=5" -H "Authorization: Bearer $ANNA" |
  jq '{total, items: [.items[] | {number, buyer_name, total_gross}]}'
```

Lista zawiera wyłącznie faktury firm, do których należy Anna.

**A6. Ruch „całego biura” w tle** (drugi terminal, ok. 3 minut)

```bash
make demo-traffic
```

Trzech księgowych wystawia, przegląda i pobiera faktury w tempie poniżej limitów API. Wykresy
w sekcjach *Stan usługi* i *Księgowość* zaczynają rosnąć.

## 5. Scenariusz B — ataki i ich ślad na pulpicie

Każdy krok to atak z raportu (V-xx). Odpowiedź API pokazuje, że został zablokowany, a pulpit —
że został **wykryty**.

| Krok | Atak | Oczekiwana odpowiedź | Panel w Grafanie |
|---|---|---|---|
| B1 | IDOR: Bartek (firma Beta) czyta fakturę firmy Alfa (V-01) | `404` | *Próby IDOR*, tabela *Odmowy dostępu wg użytkownika* |
| B2 | Faktura w imieniu cudzej firmy, mass assignment (V-02) | `404` / `422` | *Próby IDOR*, *Żądania odrzucone wg endpointu* |
| B3 | SSRF: `logo_url` do metadanych chmury (V-06) | `405` | *Żądania odrzucone wg endpointu* |
| B4 | Web shell PHP udający PNG | `415` | *Odrzucone pliki*, strumień: `upload.rejected` |
| B5 | Sfałszowany token `alg=none` (V-08) | `401` | *Odrzucone tokeny* |
| B6 | Użycie tokenu po wylogowaniu | `401` | *Odrzucone tokeny* (`auth.token_revoked_used`) |
| B7 | Brute force hasła (V-11) | `401` … `429` | *Nieudane logowania*, *Blokady 429* |

**B1. IDOR — cudza faktura po prawdziwym ID**

```bash
curl -s -w '  HTTP %{http_code}\n' "$API/api/v1/invoices/$INV" -H "Authorization: Bearer $BARTEK"
```

```bash
curl -s -o /dev/null -w 'PDF: HTTP %{http_code}\n' "$API/api/v1/invoices/$INV/pdf" \
  -H "Authorization: Bearer $BARTEK"
```

Bartek dostaje taki sam `404` jak dla nieistniejącej faktury, więc nie wie nawet, że faktura
istnieje. Pulpit pokazuje próbę z jego identyfikatorem użytkownika.

**B2. Faktura w imieniu firmy Alfa wystawiona przez Bartka, potem nadpisanie numeru i kwoty**

```bash
jq --arg id "$ALFA" '.company_id = $id' demo/faktura.json |
  curl -s -o /dev/null -w 'HTTP %{http_code}\n' "$API/api/v1/invoices" \
    -H "Authorization: Bearer $BARTEK" -H 'Content-Type: application/json' --data @-
```

```bash
jq --arg id "$ALFA" '.company_id = $id | .number = "FV/HACKED/1" | .total_gross = "0.01"' demo/faktura.json |
  curl -s "$API/api/v1/invoices" -H "Authorization: Bearer $ANNA" \
    -H 'Content-Type: application/json' --data @- | jq '[.detail[] | {loc, msg}]'
```

Pierwsze żądanie: `404`. Drugie: `422`, a w odpowiedzi „Extra inputs are not permitted” dla
pól `number` i `total_gross`.

**B3. SSRF przez `logo_url`** (luka V-06 z MVP)

```bash
curl -s -w '  HTTP %{http_code}\n' -X PUT "$API/api/v1/companies/$ALFA" \
  -H "Authorization: Bearer $ANNA" -H 'Content-Type: application/json' \
  --data '{"logo_url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"}'
```

Oczekiwane: `405`. Wersja bezpieczna w ogóle nie ma funkcji pobierania adresów URL.

**B4. Web shell przesłany jako „logo.png”**

```bash
printf '<?php system($_GET["cmd"]); ?>' > var/demo/shell.png
curl -s -w '  HTTP %{http_code}\n' -X PUT "$API/api/v1/companies/$ALFA/logo" \
  -H "Authorization: Bearer $ANNA" -F "file=@var/demo/shell.png;type=image/png"
```

Oczekiwane: `415`. Nazwa i `Content-Type` od klienta nie mają znaczenia: liczą się bajty
pliku i pełne dekodowanie obrazu.

**B5. Sfałszowany token bez podpisu (`alg=none`, `sub=admin`)**

```bash
b64url() { base64 | tr -d '=\n' | tr '/+' '_-'; }
FORGED="$(printf '{"alg":"none"}' | b64url).$(printf '{"sub":"admin"}' | b64url)."
curl -s -w '  HTTP %{http_code}\n' "$API/api/v1/auth/me" -H "Authorization: Bearer $FORGED"
```

**B6. Wylogowanie i próba użycia starego tokenu**

```bash
curl -s -o /dev/null -w 'logout: HTTP %{http_code}\n' -X POST "$API/api/v1/auth/logout" \
  -H "Authorization: Bearer $ANNA"
curl -s -o /dev/null -w 'stary token: HTTP %{http_code}\n' "$API/api/v1/auth/me" \
  -H "Authorization: Bearer $ANNA"
```

Oczekiwane: `204`, potem `401`.

**B7. Zgadywanie hasła Anny**

```bash
for i in {1..7}; do
  printf '{"username":"anna","password":"zgaduje-%s"}' "$i" |
    curl -s -o /dev/null -w '%{http_code} ' "$API/api/v1/auth/login" \
      -H 'Content-Type: application/json' --data @-
done; echo
```

Oczekiwane: najpierw `401`, potem `429`. Limit to 5 prób na minutę na konto i adres IP,
a liczone są też udane logowania:

- jeśli Anna nie logowała się w ostatniej minucie: `401 401 401 401 401 429 429`;
- każde jej logowanie w ostatniej minucie (np. `ANNA=$(login anna)`) zabiera jedną próbę,
  więc tuż po nim będzie `401 401 401 401 429 429 429`.

Konto Anny zostaje zablokowane na minutę: z kolejnym krokiem zaczekaj 60 s albo zaloguj się
jako `celina`. `make demo-traffic` też loguje Annę, więc przez tę minutę się nie uruchomi.

**B8. Pełny zestaw ataków red team** (13 scenariuszy, ok. 30 s)

```bash
make demo-attacks
```

Tabela w terminalu pokazuje 13× „ZABLOKOWANE”, a sekcja *Bezpieczeństwo* zapełnia się
zdarzeniami. Skrypt zużywa też limit logowań dla adresu IP (20/min), więc przez minutę po nim
logowanie może zwracać `429`.

**Na koniec warto pokazać:** *Błędy serwera (5xx)* = **0** i *Integralność PDF* = **0**.
Mimo kilkudziesięciu ataków usługa ani razu nie zwróciła błędu wewnętrznego, a żaden
dokument nie został podmieniony.

## 6. (Opcjonalnie) MVP z Fazy 1 kontra wersja bezpieczna

W dwóch dodatkowych terminalach:

```bash
make vuln-run
```

```bash
make redteam
```

Te same 13 ataków: w MVP wszystkie się udają, w wersji bezpiecznej żaden. MVP nie loguje
zdarzeń bezpieczeństwa (luka V-14), więc na pulpicie widać tylko wersję bezpieczną. MVP
uruchamiaj wyłącznie lokalnie.

## 7. Jak to działa

```mermaid
flowchart LR
    API["api<br/>logi JSON na stdout"] --> D[("Docker<br/>json-file")]
    D -->|"GET /containers/…/logs<br/>(tylko odczyt)"| P["docker-proxy<br/>allow-lista haproxy"]
    P --> A["Alloy<br/>etykiety: service, logger, level"]
    A --> L[("Loki<br/>retencja 7 dni")]
    L --> G["Grafana<br/>127.0.0.1:3000"]
```

- **Aplikacja nie zmieniła się ani o linię.** Pulpit korzysta z tych samych zdarzeń JSON
  (`invoice.access`, `invoice.audit`, `invoice.security`), z których w chmurze powstają filtry
  metryk i alarmy CloudWatch (RAPORT, rozdz. 6.7).
- **Najmniejsze uprawnienia także dla monitoringu.**
  - Alloy nie ma gniazda Dockera (`docker.sock` daje root na hoście). Dostaje tylko proxy
    z allow-listą: listę kontenerów, ich metadane i logi. Odczyt plików z kontenera
    (`/containers/…/archive`, np. sekretów API), `exec` i każde żądanie zapisu są blokowane.
  - Wszystkie kontenery działają z `read_only`, `cap_drop: ALL` i `no-new-privileges`, a obrazy
    są przypięte po digeście.
  - Sieci `docker-api` i `monitoring` są wewnętrzne, bez dostępu do Internetu.
  - Grafana nasłuchuje tylko na `127.0.0.1`, ma hasło z pliku sekretu, bez kont anonimowych
    i bez połączeń wychodzących (statystyki, aktualizacje, wtyczki).
- **Dane osobowe.** Logi zawierają identyfikatory (użytkownik, faktura, firma) i adres IP,
  a nie dane nabywców ani treść faktur. Loki usuwa je po 7 dniach.
- **Adres IP na pulpicie.** Lokalnie każdy klient ma adres bramy sieci Dockera (np.
  `172.19.0.1`). W chmurze ALB przekazuje prawdziwy adres w `X-Forwarded-For`.

## 8. Rozwiązywanie problemów

| Objaw | Przyczyna i rozwiązanie |
|---|---|
| Pulpit pusty („No data”) | Sprawdź zakres czasu (Last 15 minutes) i logi zbieracza: `docker compose -f docker-compose.yml -f docker-compose.monitoring.yml logs alloy` |
| `login` zwraca `null`, a każde żądanie `401` | Limit logowań po B7/B8. Odczekaj 60 s i zaloguj się ponownie |
| `make demo-traffic`: `Login of … is rate limited (HTTP 429)` | Ten sam limit logowań. Odczekaj 60 s i uruchom ponownie |
| `port is already allocated` | Port 8000 lub 3000 jest zajęty. Zobacz punkt 1 (`INVOICE_HTTP_PORT`, `GRAFANA_PORT`) |
| Wiele `404` na `/api/state` | Odpytuje to inna aplikacja na komputerze. Wyłącz ją albo zmień port API |
| Token wygasł (po 15 min) | `ANNA=$(login anna)` |

## 9. Sprzątanie

```bash
make monitoring-down
```

Polecenie zatrzymuje wszystkie kontenery. Wolumeny z danymi (faktury, logi, ustawienia
Grafany) zostają, więc przy kolejnym `make monitoring-up` pulpit pokaże historię.
