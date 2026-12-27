# Jak to przetestować

Instrukcja krok po kroku: od testów automatycznych, przez wystawienie faktury, po wysłanie jej
do testowego KSeF i próbę ataku. Każde polecenie ma podany oczekiwany wynik.

| Co sprawdzasz | Rozdział | Czas | Potrzebne |
|---|---|---|---|
| Testy automatyczne | [2](#2-testy-automatyczne) | 1 min | Python 3.13 |
| Wystawienie faktury i PDF | [3](#3-wystawienie-faktury) | 3 min | Python 3.13 |
| **Wysyłka do KSeF** | [4](#4-wysyłka-do-ksef) | 5 min | Internet |
| Zabezpieczenia i odporność KSeF | [5](#5-zabezpieczenia-i-odporność-ksef) | 5 min | Internet |
| 13 ataków na wersję podatną i bezpieczną | [6](#6-ataki-mvp-kontra-wersja-bezpieczna) | 2 min | Python 3.13 |
| Kontenery i skanery | [7](#7-kontenery-i-skanery) | 10 min | Docker |

> ⚠️ **Tylko dane fikcyjne.** Środowisko testowe KSeF jest publiczne: każdy może zalogować się
> na dowolny NIP i odczytać jego faktury. Nie wpisuj prawdziwych firm, osób ani kwot.

Do wysyłki nie potrzebujesz konta, tokenu, Profilu Zaufanego ani własnego NIP-u.

---

## 1. Przygotowanie

Polecenia są dla macOS i Linuksa (na Windows: WSL). Oprócz Pythona i `make` przydadzą się
`curl` i `jq`.

```bash
git clone https://github.com/kamil-czajowski/fakturowanie-studia-projekt.git
```

```bash
cd fakturowanie-studia-projekt
```

```bash
make install
```

Jeśli `python3 --version` pokazuje inną wersję niż 3.13, użyj `make install PYTHON=python3.13`.

## 2. Testy automatyczne

```bash
make test
```

**Oczekiwane:** `260 passed` i pokrycie około 97%. Testy nie łączą się z Internetem. KSeF
zastępuje w nich atrapa ([`tests/fake_ksef.py`](../tests/fake_ksef.py)), która naprawdę
weryfikuje podpis, odszyfrowuje fakturę i sprawdza ją oficjalnym schematem.

Tylko testy KSeF:

```bash
.venv/bin/pytest tests/test_ksef.py -v
```

Styl kodu, typy i niewidoczne znaki:

```bash
make lint
```

## 3. Wystawienie faktury

### 3.1 Uruchomienie

**Terminal 1** — API z włączonym KSeF (zostaw uruchomione):

```bash
make dev-ksef
```

Polecenie wypisze hasło kont demonstracyjnych. To samo hasło mają `anna` (firma Alfa),
`bartek` (firma Beta) i `celina` (obie firmy). Ten tryb ma osobną bazę w `var/ksef/`, a firmy
dostają w niej **losowe NIP-y**, żeby nie zderzyć się z fakturami innych osób na TEST.

Zajęty port 8000? Użyj `INVOICE_PORT=8010 make dev-ksef` i tego samego numeru w `API` poniżej.

### 3.2 W przeglądarce

1. Otwórz http://127.0.0.1:8000/docs.
2. `POST /api/v1/auth/login` → **Try it out** → wpisz `anna` i hasło → **Execute** → skopiuj
   `access_token` z odpowiedzi.
3. Kliknij **Authorize** (prawy górny róg) i wklej token.
4. `GET /api/v1/companies` → skopiuj `id` firmy Alfa.
5. `POST /api/v1/invoices` → wklej treść jak w punkcie 3.3 (z `id` firmy) → **Execute**.
   Odpowiedź `201` zawiera numer faktury, sumy i jej `id`.
6. `GET /api/v1/invoices/{invoice_id}/pdf` → wklej `id` faktury → **Download file**.

Dalsze kroki (KSeF) też można wykonać w ten sposób, w sekcji **ksef**.

### 3.3 W terminalu

**Terminal 2** (w katalogu projektu) — logowanie:

```bash
API=http://127.0.0.1:8000/api/v1
```

```bash
login() { jq -n --arg u "$1" --rawfile p secrets/invoice_demo_password '{username:$u,password:$p}' | curl -s "$API/auth/login" -H 'Content-Type: application/json' -d @- | jq -r .access_token; }
```

```bash
ANNA=$(login anna); BARTEK=$(login bartek); echo "${#ANNA} ${#BARTEK}"
```

**Oczekiwane:** dwie liczby większe od 100 (długości tokenów). Token jest ważny 15 minut —
gdy zobaczysz `401`, zaloguj się ponownie tym samym poleceniem.

Wystawienie faktury:

```bash
FIRMA=$(curl -s "$API/companies" -H "Authorization: Bearer $ANNA" | jq -r '.[0].id')
```

```bash
wystaw() {
  jq -n --arg firma "$FIRMA" '{
    company_id: $firma,
    buyer: {name: "Jan Testowy", address: "ul. Przykładowa 1\n00-001 Warszawa"},
    items: [
      {description: "Usługa testowa", quantity: "2", unit_price_net: "100.00", vat_rate: "23"},
      {description: "Książka", quantity: "1", unit_price_net: "50.00", vat_rate: "5"}
    ]}' | curl -s "$API/invoices" -H "Authorization: Bearer $ANNA" -H 'Content-Type: application/json' -d @-
}
```

```bash
FAKTURA=$(wystaw | tee /dev/stderr | jq -r .id)
```

**Oczekiwane:** numer `FV/<rok>/<miesiąc>/<nr>` oraz sumy 250,00 netto, 48,50 VAT, 298,50 brutto.

```bash
curl -s -o var/ksef/faktura.pdf -w '%{http_code}\n' "$API/invoices/$FAKTURA/pdf" -H "Authorization: Bearer $ANNA"
```

**Oczekiwane:** `200`, a w `var/ksef/faktura.pdf` gotowa faktura z polskimi znakami.

## 4. Wysyłka do KSeF

**Krok 1. Dodaj fakturę do kolejki** (terminal 2):

```bash
curl -s -X POST "$API/invoices/$FAKTURA/ksef" -H "Authorization: Bearer $ANNA" | jq
```

**Oczekiwane:** `"status": "pending"`. Nic jeszcze nie wyszło do Internetu — API tylko zapisało
gotowy dokument XML.

**Krok 2. Uruchom wysyłkę** — **terminal 3** (zostaw uruchomiony):

```bash
make ksef-worker
```

**Oczekiwane:** wpis `ksef_worker_started`, a po kilku–kilkunastu sekundach `ksef.accepted`
z numerem KSeF.

**Krok 3. Sprawdź wynik** (terminal 2):

```bash
curl -s "$API/invoices/$FAKTURA/ksef" -H "Authorization: Bearer $ANNA" | jq
```

**Oczekiwane:** `"status": "accepted"`, `ksef_number` w postaci
`<NIP>-<data>-<12 znaków>-<2 znaki>`, `verification_url` i `upo_url`.

| Status | Znaczenie |
|---|---|
| `pending` | czeka w kolejce; przy kłopotach z połączeniem pole `error` podaje powód |
| `sent` | KSeF odebrał fakturę i ją sprawdza |
| `accepted` | faktura ma numer KSeF |
| `rejected` | KSeF odrzucił fakturę, powód jest w `error`; można ją dodać do kolejki ponownie |

**Krok 4. Potwierdzenie z zewnątrz.** Otwórz w przeglądarce adres z `verification_url`. To
strona Ministerstwa Finansów, która sprawdza, czy dokument o tym skrócie jest w KSeF.

**Oczekiwane:** komunikat „Faktura znajduje się w KSeF”.

**Krok 5. Pobierz UPO** (urzędowe poświadczenie odbioru):

```bash
curl -s -o var/ksef/upo.xml -w '%{http_code}\n' "$API/invoices/$FAKTURA/ksef/upo" -H "Authorization: Bearer $ANNA"
```

```bash
grep -o '<NumerKSeFDokumentu>[^<]*' var/ksef/upo.xml
```

**Oczekiwane:** `200` i ten sam numer KSeF co w kroku 3.

## 5. Zabezpieczenia i odporność KSeF

Terminale 1 i 3 nadal działają, polecenia wpisuj w terminalu 2.

**5.1 Cudza faktura (IDOR).** Bartek z firmy Beta próbuje wysłać i podejrzeć fakturę Alfy:

```bash
for m in POST GET; do curl -s -o /dev/null -w "$m %{http_code}\n" -X $m "$API/invoices/$FAKTURA/ksef" -H "Authorization: Bearer $BARTEK"; done
```

**Oczekiwane:** dwa razy `404`, a w terminalu 1 zdarzenia `authz.denied`.

**5.2 Podwójne kliknięcie.** Wyślij tę samą fakturę drugi raz:

```bash
curl -s -X POST "$API/invoices/$FAKTURA/ksef" -H "Authorization: Bearer $ANNA" | jq '{status, ksef_number}'
```

**Oczekiwane:** nadal `accepted` i ten sam numer KSeF. Nie powstaje druga faktura.

**5.3 Zatrzymanie w trakcie pracy.** Zatrzymaj worker (`Ctrl+C` w terminalu 3), potem:

```bash
DRUGA=$(wystaw | jq -r .id); curl -s -X POST "$API/invoices/$DRUGA/ksef" -H "Authorization: Bearer $ANNA" | jq .status
```

**Oczekiwane:** `"pending"` — wystawianie faktur działa bez KSeF. Uruchom ponownie
`make ksef-worker` i po chwili sprawdź:

```bash
curl -s "$API/invoices/$DRUGA/ksef" -H "Authorization: Bearer $ANNA" | jq '{status, ksef_number}'
```

**Oczekiwane:** `accepted`. Faktura nie zginęła z kolejki.

**5.4 Stawka „zw” bez podstawy prawnej.** KSeF odrzuciłby taką fakturę, więc aplikacja
zatrzymuje ją wcześniej:

```bash
jq -n --arg firma "$FIRMA" '{company_id: $firma, buyer: {name: "Jan Testowy", address: "ul. Przykładowa 1\n00-001 Warszawa"}, items: [{description: "Szkolenie", quantity: "1", unit_price_net: "100.00", vat_rate: "zw"}]}' | curl -s -w '\n%{http_code}\n' "$API/invoices" -H "Authorization: Bearer $ANNA" -H 'Content-Type: application/json' -d @-
```

**Oczekiwane:** `422`. Z dodanym polem
`"vat_exemption_basis": "art. 43 ust. 1 pkt 26 ustawy o VAT"` ta sama faktura przechodzi.

**5.5 Blokada środowiska testowego w produkcji:**

```bash
INVOICE_APP_ENV=production INVOICE_KSEF_ENV=test .venv/bin/python -m app ksef-worker --once
```

**Oczekiwane:** błąd konfiguracji, program się nie uruchamia.

**5.6 Awaria po wysłaniu, przekroczone limity, odpowiedzi z błędami.** Tych sytuacji nie da się
wywołać ręcznie na żądanie, sprawdzają je testy automatyczne:

```bash
.venv/bin/pytest tests/test_ksef.py -v -k "crash or outage or retry or duplicate or broken"
```

Na koniec zatrzymaj terminale 1 i 3 (`Ctrl+C`).

## 6. Ataki: MVP kontra wersja bezpieczna

**Terminal 1** — celowo podatna wersja z Fazy 1 (tylko lokalnie):

```bash
make vuln-run
```

**Terminal 3** — wersja bezpieczna:

```bash
make run
```

**Terminal 2:**

```bash
make redteam
```

**Oczekiwane:** 13 ataków skutecznych na MVP i 13/13 zablokowanych w wersji bezpiecznej.

## 7. Kontenery i skanery

Wymagają uruchomionego Dockera. Najpierw zatrzymaj wszystko, co zajmuje port 8000.

API i worker KSeF jako dwa utwardzone kontenery:

```bash
make compose-up-ksef
```

```bash
docker compose -p invoice-service-ksef --profile ksef ps
```

**Oczekiwane:** `api` (healthy) i `ksef-worker` działają. Kontenery mają własną, pustą bazę,
a Swagger jest wyłączony, więc testuj z terminala: zaloguj się od nowa, pobierz `FIRMA`
i powtórz polecenia z punktów 3.3 i 4 (bez `make ksef-worker` — worker już działa). Jego logi:

```bash
docker compose -p invoice-service-ksef logs ksef-worker
```

```bash
make compose-down
```

Wszystkie skany, które blokują pipeline:

```bash
make scan
```

**Oczekiwane:** 0 znalezisk Semgrep i Bandit, brak podatności w zależnościach poza jednym
udokumentowanym wyjątkiem (`1 ignored`, [RAPORT 5.5](RAPORT.md#55-wyniki-skanów-i-akceptacja-ryzyka)),
brak wycieków sekretów, 0 podatności HIGH/CRITICAL z dostępną poprawką w obrazie.

## 8. Gdy coś nie działa

| Objaw | Przyczyna i rozwiązanie |
|---|---|
| `409 KSeF integration is disabled` | API działa bez KSeF — uruchom `make dev-ksef`, nie `make dev` ani `make run` |
| status stale `pending`, `error` puste | worker nie działa — uruchom `make ksef-worker` |
| status `pending`, `error` z opisem | KSeF TEST jest chwilowo niedostępny lub ogranicza ruch; worker ponawia sam, w odstępach od 15 sekund do godziny |
| `401` | token wygasł (15 minut) — zaloguj się ponownie |
| `429` | limit prób lub zapisów — odczekaj czas podany w nagłówku `Retry-After` |
| `404` przy własnej fakturze | `$FAKTURA` pochodzi z innej bazy (np. z `make dev`) — wystaw nową |
| `address already in use` | port zajęty — zobacz punkt 3.1 |
| strona weryfikacyjna nie zna faktury tuż po przyjęciu | odczekaj minutę i odśwież |

Czysty start z nowymi NIP-ami: zatrzymaj API i worker, potem usuń bazę testową:

```bash
rm -rf var/ksef
```

Jak integracja jest zbudowana: [KSEF.md](KSEF.md). Zagrożenia i zabezpieczenia:
[RAPORT.md, rozdział 6.10](RAPORT.md#610-integracja-z-ksef-środowisko-testowe).
