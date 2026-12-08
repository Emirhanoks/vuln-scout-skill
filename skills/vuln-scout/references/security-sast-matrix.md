# Security SAST & Semantic Taint Matrix

Use this matrix during Stage 3 to verify deterministic scanner leads (eliminating false positives) and catch high-impact semantic flaws that pattern scanners cannot see.

## 1. Source-to-Sink Taint Verification Protocol

Before confirming any injection or XSS finding:
1. **Locate the Source**: Is the value attacker-controlled (HTTP body, query, path param, headers, cookies, uploaded filename, webhook payload, DB-stored user content)?
2. **Trace Sanitization / Binding**: Is it validated by a strict schema/allowlist or passed as a bound parameter (`$1`, `?`, `%s`) before reaching the sink? If safely parameterized or strictly typed (e.g., validated integer/UUID), **discard as false positive**.
3. **Verify the Sink**: Does it reach SQL/NoSQL execution, shell/OS process, filesystem path resolution, HTML/DOM rendering, server-side HTTP client, or template/eval engine?

## 2. High-Severity Semantic Flaws Static Scanners Miss

| Vulnerability Class | CWE / OWASP | What to Inspect in Code | Severity |
| :--- | :--- | :--- | :--- |
| **BOLA / IDOR** | CWE-639 / API1:2023 | `findById(req.params.id)` or `WHERE id = $1` without `AND user_id = $currentUser` or org/tenant membership check | `CRITICAL` / `BLOCKER` |
| **Missing Function-Level AuthZ** | CWE-862 / API5:2023 | Admin, billing, export, or internal routes lacking role/permission middleware; role checks enforced only on frontend | `BLOCKER` |
| **Mass Assignment** | CWE-915 / API3:2023 | Passing `...req.body` or raw DTO directly into ORM `.create()` / `.update()` allowing `role`, `isAdmin`, `balance`, or `tenantId` overwrite | `CRITICAL` |
| **Business Logic Race (TOCTOU)** | CWE-362 / API6:2023 | Read balance/quota/coupon -> check -> write without DB transaction, `SELECT ... FOR UPDATE`, atomic decrement, or idempotency key | `CRITICAL` |
| **SSRF / URL Prefix Bypass** | CWE-918 / A10:2021 | Server `fetch`/`requests` on user URLs checking only `startsWith("https://")` or `url.href.startsWith(base)` without parsing `new URL()` `.origin` and blocking loopback/RFC1918/`169.254.169.254` | `CRITICAL` |
| **Forwarded Host CSRF Spoofing** | CWE-346 / A01:2021 | Origin/CSRF guards trusting `x-forwarded-host` without explicit proxy-trust verification (`TRUST_PROXY`), allowing spoofed host comparisons | `MAJOR` |
| **Android Cleartext / Debuggable XML** | CWE-319, CWE-489 | Global `<base-config cleartextTrafficPermitted="true">` or `android:usesCleartextTraffic="true"` / `android:debuggable="true"` in release config | `MAJOR` / `CRITICAL` |
| **Path Traversal** | CWE-22 / A01:2021 | `path.join(base, userFile)` without `path.resolve(...)` prefix verification (`resolved.startsWith(baseResolved + path.sep)`) | `CRITICAL` |
| **Auth / JWT / Session Flaws** | CWE-287, CWE-347 | `jwt.decode` instead of `verify`, missing `algorithms` allowlist, missing `state`/PKCE in OAuth, cookies without `HttpOnly`/`Secure`/`SameSite`, non-constant-time token checks | `CRITICAL` / `BLOCKER` |
| **GraphQL / WebSocket Gaps** | CWE-284 | Unauthenticated WebSocket `connection` handler, GraphQL introspection enabled in prod, missing resolver-level authZ or query depth/rate limits | `MAJOR` / `CRITICAL` |
| **Webhook Forgery** | CWE-345 | Payment/GitHub/Slack webhook endpoints skipping HMAC signature verification or timestamp replay window | `BLOCKER` |
| **PII / Secret Leakage** | CWE-532, CWE-209 | Logging full `req.headers`, `req.body`, JWTs, passwords, or returning raw stack traces / SQL errors in HTTP 500 responses | `MAJOR` / `CRITICAL` |

## 3. Severity Calibration Guide

- **`BLOCKER`**: Directly exploitable RCE, SQLi with untrusted input, auth bypass, live secret committed in repo, unverified payment webhook, or guaranteed data loss.
- **`CRITICAL`**: IDOR/cross-tenant leak, stored/reflected XSS with user input, command injection, unsafe deserialization, missing TLS verification, mass assignment of privileged fields, financial race conditions.
- **`MAJOR`**: Missing rate limiting on auth/OTP, permissive CORS (`*` + credentials), weak RNG for security tokens, missing security headers/CSP, container running as `root`, unvalidated redirect.
- **`MINOR` / `INFO`**: Defense-in-depth hardening (HSTS preload, stricter cookie attributes, pinning minor image tags).
