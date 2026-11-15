# ⚠️ Faza 1 — MVP celowo podatne (materiał dydaktyczny)

Ten katalog zawiera **pierwszą wersję mikroserwisu wygenerowaną przez AI „na szybko”**,
zgodnie z instrukcją projektu („celowo poproście AI o szybki kod, aby pozostawić
przestrzeń na luki bezpieczeństwa”). Kod zawiera **świadomie pozostawione podatności**:
IDOR, SQL injection, SSRF, path traversal, słaby JWT, MD5 i inne — ich pełne zestawienie
z analizą znajduje się w [docs/RAPORT.md](../docs/RAPORT.md#43-zestawienie-luk-wykrytych-w-fazie-1).

**Nie wdrażaj tego kodu.** Uruchamiaj go wyłącznie lokalnie, na `127.0.0.1`:

```bash
make vuln-run      # http://127.0.0.1:8001  (konta: anna/anna123, bartek/bartek123)
make test-mvp      # dowód, że MVP realizuje logikę biznesową
```

- Kod nie trafia do obrazu Dockera (allow-lista w `.dockerignore`) ani do skanów blokujących
  pipeline — w CI jest skanowany osobno, wyłącznie do raportu „przed poprawkami”.
- Wersja po remediacji (Faza 2) znajduje się w katalogu [`app/`](../app).
- Porównanie ataków na obie wersje: `make redteam`.
