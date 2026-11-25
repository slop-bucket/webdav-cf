# webdav-cf — Bezpieczny serwer WebDAV dla KeePass na Cloudflare Workers + R2

Prosty, lekki i bezpieczny serwer **WebDAV (Class 1)** napisany w języku Rust dla **Cloudflare Workers** z zapisem danych w **Cloudflare R2**, zaprojektowany specjalnie do przechowywania i synchronizacji zaszyfrowanych baz haseł **KeePass (`.kdbx`)**.

---

## Funkcje i obsługa WebDAV

- **Obsługiwane metody**: `OPTIONS`, `GET`, `HEAD`, `PUT`, `DELETE`, `PROPFIND` (`Depth: 0` i `1`), `MKCOL`, `MOVE`, `COPY`.
- **Bezpieczny zapis KeePass (Safe Save)**: pełne wsparcie dla atomowej podmiany plików (`PUT *.tmp` → `MOVE` na plik docelowy).
- **Współbieżność i integralność**: obsługa nagłówków `ETag`, `If-Match` (`412 Precondition Failed`), `If-None-Match` (`304 Not Modified` / `412`) oraz `Overwrite: T/F`.
- **Silna spójność (R2)**: odczyt bezpośrednio po zapisie gwarantuje, że synchronizacja między urządzeniami nie zobaczy nieaktualnej wersji bazy.

---

## Zabezpieczenia

1. **Uwierzytelnianie fail-closed (HTTP Basic Auth)**:
   - Wymagane na **wszystkich** metodach (włącznie z `OPTIONS`).
   - Poświadczenia pobierane wyłącznie z sekretów Cloudflare Workers (`WEBDAV_USERNAME` oraz `WEBDAV_PASSWORD` lub `WEBDAV_PASSWORD_HASH`).
   - Brak skonfigurowanych sekretów blokuje dostęp (`503 Service Unavailable`).
   - Porównywanie loginu i hasła w czasie stałym (`SHA-256` + `subtle::ConstantTimeEq`) — odporne na ataki czasowe (timing attacks).
   - Obsługa haszy z solą w formacie `sha256:<salt_hex>:<hash_hex>`.
2. **Wymuszenie HTTPS**:
   - Żądania po nieszyfrowanym HTTP są odrzucane kodem `403 Forbidden` (bez przekierowania, aby klient nie wysłał poświadczeń ponownie).
   - Lokalny wyjątek HTTP działa wyłącznie dla `localhost` / `127.0.0.1` po ustawieniu `ALLOW_HTTP_LOCAL=true`.
3. **Nagłówki bezpieczeństwa** na każdej odpowiedzi:
   - `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`
   - `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`
   - `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`
   - `Cache-Control: no-store, no-cache, must-revalidate, private`, `Pragma: no-cache`
   - `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex, nofollow`
4. **Ochrona przed Path Traversal i nadużyciami**:
   - Ścisła walidacja ścieżek UTF-8 (odrzucanie `..`, `.`, `\`, bajtów zerowych, znaków kontrolnych, limit długości 512 B i głębokości 16).
   - Walidacja nagłówka `Destination` w `MOVE`/`COPY` (wymuszony ten sam origin).
   - Ochrona przed XXE / XML Bomb w `PROPFIND` (limit 64 KiB, odrzucanie `<!DOCTYPE` i `<!ENTITY`, odrzucanie `Depth: infinity`).
   - Limit rozmiaru pliku na `PUT` (domyślnie 50 MiB, konfigurowalny przez `MAX_FILE_SIZE_BYTES`).
5. **Logowanie audytowe**:
   - Strukturalne logi JSON (metoda, ścieżka, status, wynik auth) bez logowania haseł i zawartości plików.

---

## Szybkie uruchomienie i wdrożenie

### 1. Utwórz bucket R2

```bash
wrangler r2 bucket create keepass-webdav
```

### 2. Ustaw sekrety uwierzytelniania

```bash
wrangler secret put WEBDAV_USERNAME
wrangler secret put WEBDAV_PASSWORD
```

*(Opcjonalnie)* Zamiast `WEBDAV_PASSWORD` możesz użyć hasza z solą `WEBDAV_PASSWORD_HASH` w formacie `sha256:<salt_hex>:<hash_hex>`, np. wygenerowanego przez:

```bash
SALT=$(openssl rand -hex 16)
PASS="twoje-silne-haslo"
HASH=$(printf "%s%s" "$(printf "%s" "$SALT" | xxd -r -p)" "$PASS" | shasum -a 256 | awk '{print $1}')
echo "sha256:${SALT}:${HASH}"
```

### 3. Wdróż Worker

```bash
wrangler deploy
```

### 4. Testowanie lokalne (`wrangler dev`)

```bash
cp .dev.vars.example .dev.vars
# Edytuj .dev.vars według potrzeb
wrangler dev
```

---

## Konfiguracja klientów KeePass

Użyj adresu swojego Workera (np. `https://webdav-cf.<twoja-subdomena>.workers.dev/baza.kdbx`), loginu z `WEBDAV_USERNAME` oraz hasła z `WEBDAV_PASSWORD`:

- **KeePassXC**: *Database → Merge from Database / Save Database* lub synchronizacja przez zamontowany udział WebDAV / `rclone`.
- **KeePass 2.x**: *File → Open → Open URL...* (protokół `https://...`, wpisz login i hasło).
- **KeePassium / Strongbox (iOS/macOS)**: *Add Database → Connect to Server → WebDAV*, podaj URL `https://.../baza.kdbx` oraz dane logowania.
- **KeePass2Android**: *Open file → WebDAV (HTTPS)*, podaj URL oraz dane logowania.

---

## Dodatkowe zalecenia bezpieczeństwa (Cloudflare)

- **WAF Rate Limiting**: skonfiguruj regułę ograniczającą liczbę żądań (np. 30 req/min na IP) w panelu Cloudflare, aby dodatkowo chronić przed atakami brute-force.
- **mTLS / Cloudflare Access**: jeśli używasz własnej domeny, rozważ włączenie certyfikatów klienckich (mTLS) lub Cloudflare Access przed Workerem.
- **Kopie zapasowe**: włącz wersjonowanie lub okresowe kopie bucketu R2 (`keepass-webdav`).
