# ☁️ webdav-cf — Secure WebDAV Server on Cloudflare Workers + R2

A lightweight, fast, and security-hardened **WebDAV (Class 1)** server written in **Rust** 🦀 for **Cloudflare
Workers**, backed by **Cloudflare R2** object storage. Built for reliable file syncing, encrypted vaults (e.g., KeePass
/ `.kdbx`), and personal cloud storage with zero server maintenance.

---

## ✨ Features

- 📁 **Full WebDAV Class 1 Support**: `OPTIONS`, `GET`, `HEAD`, `PUT`, `DELETE`, `PROPFIND` (`Depth: 0` & `1`),
  `PROPPATCH` (dead properties stored in R2 custom metadata), `MKCOL`, `MOVE`, and `COPY` (`Depth: 0` & `infinity`).
- 💾 **Atomic Safe Save**: Seamless support for safe-save workflows (`PUT *.tmp` → `MOVE` to target) used by KeePass,
  editors, and sync clients.
- 🔄 **Concurrency & Integrity**: Supports `ETag`, `If-Match` (`412 Precondition Failed`), `If-None-Match`
  (`304 Not Modified` / `412 Precondition Failed`), and `Overwrite: T/F`.
- ⚡ **Strong Consistency**: Powered by Cloudflare R2's strong read-after-write consistency, so syncing clients never
  see stale data.
- 🌍 **Serverless & Low-Cost**: Runs on Cloudflare's global edge network with zero idle costs and generous R2 free-tier
  limits.

---

## 🛡️ Security Architecture

Security is enforced by default (fail-closed) at every layer:

1. **Fail-Closed Authentication (HTTP Basic Auth)** 🔐
   - Required on **all** HTTP methods, including `OPTIONS`.
   - Credentials are loaded exclusively from Cloudflare Worker secrets (`WEBDAV_USERNAME` + `WEBDAV_PASSWORD` or
     `WEBDAV_PASSWORD_HASH`).
   - Missing or invalid secret configuration denies all access with `503 Service Unavailable`.
   - Constant-time credential verification (`SHA-256` + `subtle::ConstantTimeEq`) prevents timing side-channel attacks.
   - Supports salted SHA-256 password hashes in `sha256:<salt_hex>:<hash_hex>` format.

2. **Strict HTTPS Enforcement** 🔒
   - Plaintext HTTP requests are rejected with `403 Forbidden` (no redirect, preventing clients from resending
     credentials over HTTP).
   - Local HTTP testing is allowed **only** for `localhost` / `127.0.0.1` when `ALLOW_HTTP_LOCAL=true` is explicitly
     set.

3. **Hardened Security Headers** 🧱 Every response includes:
   - `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`
   - `X-Content-Type-Options: nosniff` & `X-Frame-Options: DENY`
   - `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`
   - `Cache-Control: no-store, no-cache, must-revalidate, private` & `Pragma: no-cache`
   - `Referrer-Policy: no-referrer` & `X-Robots-Tag: noindex, nofollow`

4. **Path Traversal & Abuse Protection** 🚧
   - Strict UTF-8 path validation: rejects `.` / `..`, `\`, null bytes, `#`, control characters, paths over 512 bytes,
     and depth over 16 segments.
   - Same-origin enforcement on the `Destination` header for `MOVE` and `COPY`.
   - XXE & XML bomb protection on `PROPFIND` / `PROPPATCH` (64 KiB body limit, rejects `<!DOCTYPE` and `<!ENTITY`,
     rejects `Depth: infinity` on `PROPFIND`).
   - Configurable upload size cap on `PUT` (defaults to `50 MiB` via `MAX_FILE_SIZE_BYTES` in `wrangler.toml`).

5. **Structured Audit Logging** 📋
   - Emits JSON audit logs (`method`, `path`, `status`, `auth`) without ever logging passwords or file contents.

---

## 🚀 Quick Start & Deployment

### Prerequisites

- [Rust](https://www.rust-lang.org/tools/install) with `wasm32-unknown-unknown` target (configured in
  `rust-toolchain.toml`)
- [Wrangler CLI](https://developers.cloudflare.com/workers/wrangler/install-and-update/)
  (`brew install cloudflare-wrangler` via the included `Brewfile`, or `npm i -g wrangler`)
- A Cloudflare account with **R2** enabled

### 1. Create the R2 Bucket

Create the R2 bucket matching `bucket_name` in `wrangler.toml`:

```bash
wrangler r2 bucket create webdav
```

### 2. Configure Authentication Secrets

```bash
wrangler secret put WEBDAV_USERNAME
wrangler secret put WEBDAV_PASSWORD
```

> [!TIP]
> **Using a salted SHA-256 hash instead of a plaintext password secret:** You can set `WEBDAV_PASSWORD_HASH` in
> `sha256:<salt_hex>:<hash_hex>` format instead of `WEBDAV_PASSWORD`:
>
> ```bash
> SALT=$(openssl rand -hex 16)
> PASS="your-strong-password"
> HASH=$(printf "%s%s" "$(printf "%s" "$SALT" | xxd -r -p)" "$PASS" | shasum -a 256 | awk '{print $1}')
> echo "sha256:${SALT}:${HASH}" | wrangler secret put WEBDAV_PASSWORD_HASH
> ```

### 3. Deploy to Cloudflare Workers

```bash
wrangler deploy
```

### 4. Local Development & Testing

```bash
cp .dev.vars.example .dev.vars
# Edit .dev.vars with your local test credentials
wrangler dev
```

Run the Rust unit test suite locally:

```bash
cargo test
```

---

## 💻 Connecting WebDAV Clients

Use your Worker URL (e.g., `https://webdav-cf.<your-subdomain>.workers.dev/`) with your `WEBDAV_USERNAME` and password:

| Client / OS                         | Setup                                                                                                  |
| :---------------------------------- | :----------------------------------------------------------------------------------------------------- |
| **rclone**                          | Configure a `webdav` remote (`vendor = other`) with your Worker URL and Basic Auth credentials.        |
| **macOS (Finder)**                  | Open **Go → Connect to Server** (`Cmd+K`) and enter `https://webdav-cf.<your-subdomain>.workers.dev/`. |
| **Linux**                           | Mount via `davfs2` (`mount.davfs`) or open `davs://...` in Nautilus / Dolphin.                         |
| **Windows / Cyberduck / Transmit**  | Add an HTTPS WebDAV connection using your Worker URL and Basic Auth credentials.                       |
| **KeePass / KeePassXC / Strongbox** | Point your database sync URL to `https://.../vaults/database.kdbx`.                                    |

---

## ⚙️ Configuration Reference

| Variable / Secret      | Type   | Default                      | Description                                                     |
| :--------------------- | :----- | :--------------------------- | :-------------------------------------------------------------- |
| `WEBDAV_USERNAME`      | Secret | _(required)_                 | Username for HTTP Basic Auth                                    |
| `WEBDAV_PASSWORD`      | Secret | _(required unless hash set)_ | Plaintext password secret                                       |
| `WEBDAV_PASSWORD_HASH` | Secret | _(optional)_                 | Salted SHA-256 hash (`sha256:<salt_hex>:<hash_hex>`)            |
| `MAX_FILE_SIZE_BYTES`  | Var    | `52428800` (50 MiB)          | Maximum allowed `PUT` payload size in bytes                     |
| `ALLOW_HTTP_LOCAL`     | Var    | `false`                      | Allow plain HTTP on `localhost` / `127.0.0.1` for local testing |

---

## 🔐 Additional Cloudflare Hardening Tips

- **WAF Rate Limiting**: Add a Cloudflare WAF rate-limiting rule (e.g., 30 requests/min per IP) to protect against
  brute-force login attempts.
- **mTLS / Cloudflare Access**: If using a custom domain, consider placing Cloudflare Access or mutual TLS (mTLS) in
  front of the Worker for an extra layer of authentication.
- **Backups**: Enable R2 object versioning or periodic backups on your `webdav` bucket for disaster recovery.
