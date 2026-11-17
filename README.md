# Website Security Scanner

A **passive, non-intrusive** CLI that audits a website's security posture: HTTP security headers, TLS/certificate health, cookie flags, information disclosure and a few page-content hygiene checks. It produces a weighted **A+ → F grade**, a color-coded `rich` report, and optional JSON/CSV exports, with a remediation tip and an OWASP Top 10:2025 reference for every finding.

> ## ⚠️ Ethical use notice
> Scan **only** websites you **own** or have **explicit written authorization** to assess. Although this tool only sends ordinary requests, unauthorized scanning may violate laws and terms of service. You are solely responsible for how you use it. The tool asks you to confirm authorization before each interactive scan (`-y` skips the prompt for scripted use).

---

## What it does — and does not do

| Does | Does **not** |
|---|---|
| A few ordinary `GET` requests: the page (following redirects manually), `/robots.txt`, `/.well-known/security.txt` (+ legacy `/security.txt`), one `http://` redirect probe | Exploit anything, inject SQLi/XSS payloads, fuzz, or brute-force directories |
| One TLS handshake to read the certificate, protocol and cipher (plus an **opt-in** TLS 1.0/1.1 probe) | Crawl, log in, submit forms, or request paths listed in `robots.txt` |
| One benign request carrying a fake `Origin` header to see whether CORS reflects it (disable with `--skip-cors-probe`) | Store cookie values or replay cookies (the HTTP session uses an empty cookie policy; values are discarded at parse time) |

Strict connect/read timeouts apply to every request. Certificate errors (self-signed, expired, hostname mismatch, missing chain) are **reported as findings, not crashes**; the audit then continues without verification so you still see the rest of the report.

## Requirements & install

* Python **3.10+**

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Dependencies: `requests`, `beautifulsoup4`, `rich`, `click`, and `cryptography` (used only to parse the DER certificate so SANs, issuer, key size and signature hash are available even when the chain does **not** validate). Connections themselves use the standard-library `ssl` and `socket` modules.

## Usage

```bash
python main.py example.com                         # prompts for authorization confirmation
python main.py https://example.com/ -y             # non-interactive
python main.py                                     # prompts for the target too
python main.py example.com -y --json report.json --csv findings.csv
python main.py example.com -y --probe-legacy-tls   # also test whether TLS 1.0/1.1 are accepted
python main.py example.com -y --fail-on medium     # CI gate: exit 2 on any MEDIUM/HIGH finding
python main.py http://example.com -y               # start from HTTP and track the upgrade chain
```

### Options

| Option | Default | Description |
|---|---|---|
| `TARGET` | prompt | URL or hostname. A bare hostname is treated as `https://` |
| `-y, --yes` | off | Confirm you are authorized (skips the prompt) |
| `--json PATH` | – | Full report as JSON |
| `--csv PATH` | – | Findings as CSV (cells starting with `= + - @` are prefixed to prevent spreadsheet formula injection) |
| `--connect-timeout` | 5 s | TCP/TLS connect timeout |
| `--read-timeout` | 10 s | Read timeout |
| `--max-redirects` | 8 | Redirect hops followed (tracked manually) |
| `--user-agent` | scanner UA | Override the User-Agent |
| `--skip-http-check` | off | Skip the plain-HTTP → HTTPS probe |
| `--skip-cors-probe` | off | Don't send the fake-`Origin` request |
| `--probe-legacy-tls` | off | Attempt TLS 1.0/1.1 handshakes (result is *accepted / rejected / inconclusive*) |
| `--fail-on {low,medium,high}` | – | Exit code `2` if any finding is at or above that severity |

**Exit codes:** `0` completed · `1` bad input or target unreachable · `2` `--fail-on` threshold reached · `130` interrupted.

### Reading the report

Severity badges: **PASS** (green) · **INFO** (blue, unscored) · **LOW** (yellow) · **MEDIUM** (orange) · **HIGH** (red).
Sections: scan summary → redirect chain → TLS/certificate table → security-header table → cookie table → findings → remediation plan (highest severity first, with OWASP reference) → overall grade panel with per-category bars.

<details>
<summary>Trimmed sample — run against a <em>local test server I deliberately misconfigured</em> (not a real site)</summary>

```text
HTTP security headers
  Strict-Transport-Security   max-age=3600                         LOW
  Content-Security-Policy     default-src 'self'; script-src ...  MEDIUM
  X-Frame-Options             ALLOW-FROM https://x.example         LOW
  X-Content-Type-Options      — not set —                          LOW
  Referrer-Policy             unsafe-url                         MEDIUM
  Permissions-Policy          — not set —                          LOW

Cookies (values are never displayed or stored)
  PHPSESSID   session    ✘ Secure   ✘ HttpOnly   SameSite -     MEDIUM

╭──────────────────── Overall security grade ────────────────────╮
│                               F                                │
│                       Score: 59.0 / 100                        │
│ HIGH: 2  MEDIUM: 6  LOW: 10  INFO: 2  PASS: 9                  │
│ Grade capped by: Certificate failed validation (cap 59)        │
╰────────────────────────────────────────────────────────────────╯
```
</details>

---

## Background: what the scanner checks and why

### HTTP security headers

| Header | What it does | What the scanner flags |
|---|---|---|
| **Strict-Transport-Security** (HSTS, [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797)) | Tells browsers to use HTTPS only for the host for `max-age` seconds, defeating SSL-stripping on later visits. `includeSubDomains` extends it to subdomains. `preload` is a non-RFC token used by the browser preload list ([hstspreload.org](https://hstspreload.org/)). | Missing (MEDIUM); `max-age=0` or invalid (MEDIUM); `max-age` < 180 days or no `includeSubDomains` (LOW); < 1 year or no `preload` (note only). Not evaluated if the final response is plain HTTP. Preload *list submission requirements are checked by hstspreload.org, not by this tool.* |
| **Content-Security-Policy** ([W3C CSP3](https://www.w3.org/TR/CSP3/)) | Browser-enforced allow-list of content sources; defence-in-depth against XSS and data injection. | Missing (MEDIUM); Report-Only only (LOW); `'unsafe-inline'` in `script-src`/fallback `default-src` (MEDIUM, **downgraded to a note** when a nonce/hash/`'strict-dynamic'` is also present because CSP2+ browsers then ignore it); `'unsafe-eval'` (LOW); `*`, `data:`, `http:` script sources (MEDIUM); broad `https:` (LOW); `style-src 'unsafe-inline'` (LOW); missing `object-src`/`default-src` (LOW); missing `base-uri`/`frame-ancestors` (note). A policy delivered via `<meta>` is evaluated, with a warning that `frame-ancestors`, `report-uri` and `sandbox` are not honored there. |
| **X-Frame-Options** ([RFC 7034](https://www.rfc-editor.org/rfc/rfc7034)) | Clickjacking protection. | `DENY`/`SAMEORIGIN` = pass; `ALLOW-FROM` (obsolete) or invalid values = LOW; absent **and** no CSP `frame-ancestors` = MEDIUM. CSP `frame-ancestors` counts as protection. |
| **X-Content-Type-Options** | `nosniff` stops MIME-type sniffing of responses. | Anything other than `nosniff` = LOW. |
| **Referrer-Policy** ([W3C](https://www.w3.org/TR/referrer-policy/)) | Controls how much URL data leaks in the `Referer` header. | Missing (LOW); `unsafe-url` (MEDIUM); weaker-than-recommended values (LOW). The last listed token is treated as effective. |
| **Permissions-Policy** ([W3C](https://www.w3.org/TR/permissions-policy/)) | Restricts powerful browser features (camera, geolocation…). | Missing (LOW); wildcard for camera/microphone/geolocation/payment/usb (LOW). |

`Cross-Origin-Opener/Resource/Embedder-Policy` are shown in the header table as informational rows and are **not scored**.

Further reading: [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/), [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html).

### TLS / HTTPS best practices

* **Protocols:** serve TLS 1.2 and 1.3 only. TLS 1.0 and 1.1 were formally deprecated by [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996). A modern default Python client already refuses to negotiate below TLS 1.2, so the normal handshake reports the *negotiated* version; `--probe-legacy-tls` explicitly tries to complete TLS 1.0/1.1 handshakes. If your local OpenSSL cannot offer those versions or the server drops the connection, the result is reported as **inconclusive** rather than guessed.
* **Certificates:** publicly trusted CA, complete chain served, SAN entries for every hostname (modern browsers match hostnames against SANs), SHA-256+ signatures, RSA ≥ 2048 bits or ECDSA, and **automated renewal** (ACME). The scanner reports days remaining (HIGH ≤ 7 days or expired, MEDIUM ≤ 30 days).
* **Cipher suites:** prefer AEAD suites (AES-GCM, ChaCha20-Poly1305) with forward secrecy. The scanner flags RC4/3DES/DES/NULL/EXPORT/MD5/ANON suites, < 128-bit ciphers, and TLS 1.2 suites without (EC)DHE. It inspects only the **one suite the server negotiates**; it does not enumerate every supported suite.
* **HTTP → HTTPS:** the plain-HTTP origin should answer with a single permanent redirect (`301`/`308`) to HTTPS and never downgrade. Combine with HSTS.
* Not checked (out of scope for a passive single-handshake audit): OCSP stapling, certificate transparency/SCTs, CAA records, full cipher enumeration, session resumption, renegotiation.

Baseline config reference: [Mozilla Server Side TLS](https://wiki.mozilla.org/Security/Server_Side_TLS) and the [OWASP TLS Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html).

### Cookie hardening

Cookies are parsed from every response in the redirect chain (`Set-Cookie`), classified by name heuristics, and their **values are discarded**.

| Class (by name pattern) | Secure | HttpOnly | SameSite |
|---|---|---|---|
| `session` (e.g. `sess`, `sid`, `auth`, `token`, `jwt`, `login`) | required (MEDIUM) | required (MEDIUM) | `Strict`/`Lax` (missing = LOW; `None` = MEDIUM) |
| `csrf` (`csrf`, `xsrf`) | required (MEDIUM) | not required (often read by JS by design) | as above |
| `tracking` (`_ga`, `_fbp`, …) | required (LOW) | not required | as above |
| `other` | required (LOW) | required (LOW) | as above |

* **`Secure`** – sent only over HTTPS. **`HttpOnly`** – not readable from JavaScript, limiting token theft through XSS. **`SameSite`** – limits cross-site sending; `SameSite=None` is only valid together with `Secure` ([RFC 6265bis draft](https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/)). Because browsers differ in how they treat a missing `SameSite`, set it explicitly.
* Name-based classification is a **heuristic** and can mislabel cookies; it also cannot see cookies that are only set after login.
* Not checked: `__Host-`/`__Secure-` prefixes, `Domain`/`Path` scope, lifetime. See the [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) and [RFC 6265](https://www.rfc-editor.org/rfc/rfc6265).

### Information disclosure & misconfiguration

* `Server` with a version or OS (e.g. `Apache/2.4.x (Ubuntu)`) = LOW; product name only = note. `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Generator`, `X-Backend-Server`, `X-Server`, and `<meta name="generator">` = LOW (version) / note.
* **CORS:** `Access-Control-Allow-Origin: *` = LOW; `null` = MEDIUM; a **reflected** arbitrary `Origin` = MEDIUM, and HIGH when `Access-Control-Allow-Credentials: true` is also sent.
* **`robots.txt`:** fetched (not acted on). `Disallow` entries matching sensitive-looking paths (admin, backup, private, `.git`, `.env`, …) = LOW, because the file is public and is not access control. Listed paths are **never requested**.
* **`security.txt`** ([RFC 9116](https://www.rfc-editor.org/rfc/rfc9116)): checked at `/.well-known/security.txt` (legacy `/security.txt` fallback). Needs `Contact` and a non-expired `Expires`, served as `text/plain`. Absence is informational only.
* **Page content (BeautifulSoup):** mixed content (active = MEDIUM, passive = LOW), cross-origin scripts/styles without Subresource Integrity (LOW), password field over HTTP (HIGH), forms posting to `http://` (MEDIUM).

---

## Scoring methodology

1. **Per-check score.** Every scored finding has a *weight* and earns a share of it by severity:

   | Severity | Share earned |
   |---|---|
   | PASS | 100 % |
   | LOW | 60 % |
   | MEDIUM | 30 % |
   | HIGH | 0 % |
   | INFO | excluded (unscored) |

2. **Category score** = Σ(weight × share) ÷ Σ(weight) × 100. Example: checks of weight 3 (PASS), 3 (MEDIUM) and 2 (LOW) → (3·1 + 3·0.3 + 2·0.6) ÷ 8 = **63.75 %**.
3. **Overall score** = weighted average of category scores using the category weights below. Categories with no scored findings (e.g. no cookies observed) are dropped and the remaining weights are renormalized.

   | Category | Weight | Main checks (check weight) |
   |---|---|---|
   | Headers | 30 | HSTS (3), CSP (3), X-Frame-Options (2), nosniff (1), Referrer-Policy (1), Permissions-Policy (1) |
   | TLS | 25 | Trust/hostname (4), protocol (4), expiry (3), legacy-TLS probe (3, opt-in), cipher (2), key/signature (2), SAN (1) |
   | Transport | 15 | HTTPS available (3), HTTP→HTTPS upgrade (3), no downgrade (2), redirect chain (1) |
   | Cookies | 10 | per cookie: session = 2, others = 1 |
   | Disclosure | 10 | version headers (2 each), CORS (2), robots.txt (1), security.txt (1), generator meta (1) |
   | Content | 10 | mixed content (2), forms (2), SRI (1), password-over-HTTP (2) |

4. **Grade caps** (applied after averaging; the report lists the cap that applied):
   * **Cap 59 (F):** target unreachable, final page on plain HTTP, TLS handshake failure, certificate failing validation / expired / not yet valid, deprecated protocol negotiated, legacy TLS accepted.
   * **Cap 79 (C):** any other HIGH finding.
5. **Grade thresholds:** `A+` ≥ 97 · `A` ≥ 90 · `B` ≥ 80 · `C` ≥ 70 · `D` ≥ 60 · `F` < 60.

These weights, thresholds and severities are **this tool's own editorial choices**, not an industry standard; they are defined as constants at the top of `main.py` and are easy to tune.

### OWASP Top 10 mapping

Every finding carries an OWASP reference using the **OWASP Top 10:2025** list ([owasp.org/Top10/2025](https://owasp.org/Top10/2025/)): A01 Broken Access Control (CORS), A02 Security Misconfiguration (headers, disclosure, metadata), A03 Software Supply Chain Failures and A08 Software or Data Integrity Failures (SRI), A04 Cryptographic Failures (TLS, HSTS, mixed content, `Secure` cookies), A05 Injection (CSP as XSS defence-in-depth), A07 Authentication Failures (session cookies). The mapping is a best-effort guide for prioritization — check the linked OWASP pages for the authoritative category scope.

---

## Output files

* **JSON** – target, timestamp, score/grade/caps, category scores, redirect chain, all response headers **except `Set-Cookie`**, TLS/certificate details, cookie names + flags (no values), and all findings with remediation and OWASP reference.
* **CSV** – one row per finding: `target, severity, category, check, title, detail, remediation, owasp_top10_2025`.

Reports can contain server-identifying details (hostnames, certificate subjects, headers). Treat them as sensitive.

## Limitations

* Audits **one URL** (plus fixed well-known files) and **one TLS endpoint**; it does not crawl. Headers can differ per path, status code, user agent and CDN edge location.
* Anonymous and non-JavaScript: it cannot see cookies set after login or by client-side scripts, headers added by JavaScript frameworks, or DOM-injected content. Page analysis reads at most the first 512 KB of the response.
* Several checks are **heuristics** (cookie classification, sensitive-path regex, version detection in banners). Treat findings as leads to verify, not proof. A good grade is **not** a guarantee of security, and this tool does not test application logic, authentication, or vulnerabilities.
* Results reflect only the moment of the scan.

## Project layout

```
main.py            # the scanner (CLI + checks + scoring + export)
requirements.txt   # dependencies
README.md          # this file
```

## References

* RFC 6797 (HSTS) – https://www.rfc-editor.org/rfc/rfc6797
* RFC 7034 (X-Frame-Options) – https://www.rfc-editor.org/rfc/rfc7034
* RFC 8996 (Deprecating TLS 1.0 and 1.1) – https://www.rfc-editor.org/rfc/rfc8996
* RFC 9116 (security.txt) – https://www.rfc-editor.org/rfc/rfc9116
* RFC 6265 / 6265bis (cookies) – https://www.rfc-editor.org/rfc/rfc6265
* W3C CSP Level 3, Referrer Policy, Permissions Policy – https://www.w3.org/TR/CSP3/ · https://www.w3.org/TR/referrer-policy/ · https://www.w3.org/TR/permissions-policy/
* OWASP Top 10:2025 – https://owasp.org/Top10/2025/
* OWASP Cheat Sheet Series (HTTP Headers, TLS, Session Management) – https://cheatsheetseries.owasp.org/
* Mozilla Server Side TLS – https://wiki.mozilla.org/Security/Server_Side_TLS
* HSTS preload list – https://hstspreload.org/

## License / disclaimer

Provided "as is" for authorized defensive security assessment and education, without warranty of any kind.
