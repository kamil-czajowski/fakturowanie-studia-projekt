# Polityka bezpieczeństwa

## Zgłaszanie podatności

Jeśli znajdziesz podatność w **wersji bezpiecznej** (`app/`), nie zakładaj publicznego
issue. Zgłoś ją prywatnie przez zakładkę **Security → Report a vulnerability** w tym
repozytorium (GitHub Private Vulnerability Reporting) albo bezpośrednio autorowi projektu.
Postaramy się potwierdzić zgłoszenie w ciągu 3 dni roboczych.

W zgłoszeniu podaj: opis problemu, kroki reprodukcji (najlepiej żądania HTTP), wpływ
i — jeśli to możliwe — propozycję poprawki.

## Zakres

| Komponent | Status |
|---|---|
| `app/` — mikroserwis po remediacji (Faza 2) | objęty polityką |
| `Dockerfile`, `docker-compose.yml`, `.github/workflows/` | objęte polityką |
| `phase1-vulnerable/` — **celowo podatne MVP** (materiał dydaktyczny) | poza zakresem — luki są zamierzone i opisane w [docs/RAPORT.md](docs/RAPORT.md) |
| `redteam/` — skrypty ataków na lokalne instancje | poza zakresem |

## Zasady

- MVP z Fazy 1 uruchamiaj wyłącznie lokalnie (`127.0.0.1`) — nigdy w sieci ani w chmurze.
- Skrypty z `redteam/` kieruj tylko na własne, lokalne instancje.
- Do środowiska testowego KSeF wysyłaj wyłącznie dane fikcyjne — jest publiczne, a przesłane
  tam faktury może odczytać każdy (patrz [docs/KSEF.md](docs/KSEF.md)).
- Sekrety (klucz JWT, hasła) nigdy nie trafiają do repozytorium — patrz `make secrets`
  oraz sekcja „Sekrety” w raporcie.
