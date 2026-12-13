# Integracja z KSeF — dokumentacja techniczna

Serwis wysyła wystawione faktury do środowiska **testowego** Krajowego Systemu e-Faktur
(KSeF API 2.0, struktura logiczna FA(3)), odbiera numer KSeF i pobiera UPO.

- Jak to sprawdzić krok po kroku: [TESTOWANIE.md](TESTOWANIE.md)
- Zagrożenia i zabezpieczenia: [RAPORT.md, rozdział 6.10](RAPORT.md#610-integracja-z-ksef-środowisko-testowe)
- Przykład przyjętej faktury: [FA(3)](evidence/ksef-faktura-fa3.xml), [UPO](evidence/ksef-upo.xml)

## 1. Jak to działa

```mermaid
sequenceDiagram
    actor U as Księgowy
    participant A as API
    participant D as SQLite
    participant W as ksef-worker
    participant K as KSeF TEST
    U->>A: POST /invoices/{id}/ksef
    A->>A: XML FA(3) + sprawdzenie schematem XSD
    A->>D: kolejka (pending)
    A-->>U: 202 pending
    W->>D: co 5 s: co jest do wysłania?
    W->>K: logowanie podpisem XAdES (NIP sprzedawcy)
    W->>K: sesja, zaszyfrowana faktura
    W->>D: sent
    W->>K: odpytywanie o status
    K-->>W: numer KSeF
    W->>D: accepted
    W->>K: pobranie UPO
    W->>D: zapis UPO
    U->>A: GET /invoices/{id}/ksef
    A-->>U: accepted, numer KSeF, link weryfikacyjny
```

API i worker to **dwa osobne procesy** z jednego obrazu. Łączy je tylko tabela w bazie. API nie
wykonuje żadnych połączeń wychodzących, a worker nie ma otwartego portu ani klucza JWT.
Niedostępność KSeF nie wpływa na wystawianie faktur.

## 2. Pliki

| Plik | Odpowiada za |
|---|---|
| [`app/routers/ksef.py`](../app/routers/ksef.py) | endpointy: kolejka, status, UPO |
| [`app/ksef/fa3.py`](../app/ksef/fa3.py) | zamiana faktury na XML FA(3), walidacja schematem |
| [`app/ksef/crypto.py`](../app/ksef/crypto.py) | szyfrowanie faktury, certyfikat testowy, podpis XAdES |
| [`app/ksef/client.py`](../app/ksef/client.py) | połączenia HTTPS z API KSeF |
| [`app/ksef/worker.py`](../app/ksef/worker.py) | kolejka, stany, ponowienia |
| [`app/assets/ksef/`](../app/assets/ksef) | niezmienione, oficjalne schematy XSD (licencja MIT) |
| [`tests/fake_ksef.py`](../tests/fake_ksef.py), [`tests/test_ksef.py`](../tests/test_ksef.py) | atrapa KSeF i testy |

## 3. API

Wszystkie endpointy wymagają tokenu Bearer i dostępu do firmy, która wystawiła fakturę. Cudza
i nieistniejąca faktura dają identyczne `404`.

| Metoda i ścieżka | Sukces | Błędy |
|---|---|---|
| `POST /api/v1/invoices/{id}/ksef` | `202` — dodana do kolejki; ponowne wywołanie nic nie zmienia, chyba że faktura jest `rejected` | `404`, `409` integracja wyłączona, `422` faktury nie da się zapisać jako FA(3), `429` |
| `GET /api/v1/invoices/{id}/ksef` | `200` — status | `404` cudza lub niewysłana |
| `GET /api/v1/invoices/{id}/ksef/upo` | `200` — XML | `404` UPO jeszcze nie ma |

Odpowiedź statusu:

| Pole | Znaczenie |
|---|---|
| `status` | `pending`, `sent`, `accepted`, `rejected` |
| `environment` | zawsze `test` |
| `ksef_number` | numer nadany przez KSeF |
| `verification_url` | strona Ministerstwa potwierdzająca dokument |
| `upo_url` | ścieżka do pobrania UPO, gdy jest dostępne |
| `error` | powód odrzucenia lub ostatniego nieudanego połączenia |

Przy wystawianiu faktury doszło pole `vat_exemption_basis` (podstawa prawna zwolnienia). Jest
drukowane na PDF, dozwolone tylko przy pozycjach „zw”, a przy włączonym KSeF — obowiązkowe.

## 4. Konfiguracja

| Zmienna | Domyślnie | Opis |
|---|---|---|
| `INVOICE_KSEF_ENV` | `disabled` | `disabled` albo `test`; innych wartości nie ma |
| `INVOICE_APP_ENV` | `production` | z `production` i `KSEF_ENV=test` aplikacja odmawia startu |
| `INVOICE_DATABASE_PATH` | `/data/invoices.db` | musi wskazywać tę samą bazę dla API i workera |

| Polecenie | Co robi |
|---|---|
| `make dev-ksef` | API z włączonym KSeF, baza w `var/ksef/`, firmy z losowymi NIP-ami |
| `make ksef-worker` | worker dla tej bazy |
| `make compose-up-ksef` | API i worker jako dwa kontenery |
| `python -m app ksef-worker --once` | jedno przejście kolejki i koniec |

Adres KSeF nie jest konfigurowalny. To stała w kodzie, żeby procesu z dostępem do Internetu nie
dało się skierować gdzie indziej.

## 5. Mapowanie faktury na FA(3)

| Stawka w aplikacji | Pole FA(3) | Uwagi |
|---|---|---|
| 23% / 8% / 5% | `P_13_1`–`P_13_3`, `P_14_1`–`P_14_3` | netto i VAT |
| 0% | `P_13_6_1`, stawka `0 KR` | sprzedaż krajowa |
| zw | `P_13_7`, `P_19`, `P_19A` | wymaga podstawy prawnej |

Nabywca bez NIP-u jest zapisywany ze znacznikiem `BrakID`. Dokument jest sprawdzany schematem
**przed** dodaniem do kolejki, a błąd podaje tylko nazwy pól, bez danych z faktury.

## 6. Kryptografia

| Element | Rozwiązanie |
|---|---|
| Logowanie | dokument XML z podpisem XAdES, certyfikat samopodpisany z NIP-em sprzedawcy, klucz ECDSA P-384 |
| Szyfrowanie faktury | AES-256-CBC, nowy klucz w każdej sesji (tryb narzucony przez KSeF) |
| Przekazanie klucza | RSA-OAEP z SHA-256, kluczem publicznym pobranym z API KSeF |
| Integralność | skróty SHA-256 dokumentu jawnego i zaszyfrowanego |

Certyfikat powstaje w pamięci na czas jednego logowania i nigdzie nie jest zapisywany. Takie
certyfikaty przyjmuje **tylko** środowisko TEST.

## 7. Awarie i ponowienia

| Sytuacja | Zachowanie |
|---|---|
| brak połączenia, `5xx`, `429` | ponowienie po 15 s, potem 30 s, 60 s… maks. 1 godzina; dłuższy `Retry-After` ma pierwszeństwo |
| KSeF długo przetwarza | po ok. 30 s odpytywania faktura zostaje `sent` i jest sprawdzana później, bez ponownej wysyłki |
| KSeF odrzucił fakturę | `rejected` z powodem; użytkownik może dodać ją do kolejki ponownie |
| worker padł po wysłaniu, przed zapisem wyniku | ponowna wysyłka tego samego XML daje kod 440 (duplikat); worker pobiera oryginał i przejmuje jego numer tylko przy zgodnym SHA-256 |
| numer zajęty przez inny dokument | `rejected` — nic nie jest przejmowane |
| faktura przyjęta, UPO się nie pobrało | samo UPO jest pobierane ponownie |
| błąd jednej faktury lub firmy | pozostałe są wysyłane dalej |

**Zdarzenia w logach:** `ksef.queued`, `ksef.accepted`, `ksef.rejected`, `ksef.upo_downloaded`
(audyt) oraz `ksef_worker_started`, `ksef_postponed`, `ksef_session_not_closed` (techniczne).
Powód odrzucenia może cytować dane z faktury, dlatego trafia do bazy, a nie do logu.

## 8. Ograniczenia i droga do produkcji

Obecnie nie ma: faktur korygujących, kodu QR na PDF, trybu offline, odbierania faktur
zakupowych oraz obsługi środowisk DEMO i produkcyjnego.

Przed użyciem z prawdziwymi danymi potrzebne byłyby:

1. certyfikat KSeF każdej firmy (wydawany po uwierzytelnieniu uprawnionej osoby), trzymany
   w Secrets Manager, zamiast certyfikatu samopodpisanego;
2. uprawnienia do wystawiania faktur nadane w KSeF przez firmę;
3. korekty, kod QR na wizualizacji i tryb offline na czas awarii;
4. PostgreSQL zamiast SQLite i worker jako osobne zadanie w chmurze, z ruchem wychodzącym
   ograniczonym do hosta KSeF.

**Źródło specyfikacji:** [github.com/CIRFMF/ksef-docs](https://github.com/CIRFMF/ksef-docs)
(Ministerstwo Finansów).
