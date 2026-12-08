# AI/LLM Security, Sharp-Edges & False-Positive Refuter Protocol

Synthesizes modern AI/Agentic security checks (OWASP LLM Top 10:2025), Trail of Bits `sharp-edges` footgun patterns, and the 4-Gate `fp-check` refuter workflow.

## 1. AI, LLM & Agentic Surface Checklist (When `ai_llm_files > 0`)

- **LLM01 — Prompt Injection (Direct & Indirect):**
  - Untrusted user input, DB records, web-scraped text, or email/PR titles concatenated into `system` prompts instead of isolated in `user` messages or structured delimiters.
  - Missing output/schema boundaries when an agent ingests external documents (RAG chunks, tool responses).
- **LLM05 — Improper Output Handling:**
  - Passing model responses (`choices[0].message.content`, `completion`, `llm_output`) into `eval`, `exec`, shell commands, raw SQL (`execute`), or unescaped DOM (`dangerouslySetInnerHTML`, `innerHTML`).
- **LLM06 — Excessive Agency & MCP / Tool Poisoning:**
  - Tool/function-calling handlers executing destructive actions (file writes, DB mutations, payments, emails, HTTP requests) without strict parameter schema validation, allowlists, or human confirmation.
  - Missing tenant/session isolation in tool execution (model chooses `user_id` or `tenant_id` from prompt instead of server auth context).
  - **Prompt-Only Numeric/Policy Limits**: Tool parameter schemas (Zod/Pydantic/JSON Schema) stating limits only in `.describe("... maximum 10 ...")` prose instead of enforcing `.min(...)`/`.max(...)` in the schema and handler code.
- **RAG Tenant Bleed & Token/Spend Exhaustion:**
  - Vector DB similarity searches missing mandatory `tenant_id` / `org_id` metadata filters.
  - Public or weakly authenticated LLM endpoints lacking `max_tokens`, rate limits, or per-user spend caps.

## 2. Sharp-Edges & Fail-Open Defaults

Look specifically for APIs and defaults that quietly fail open under misconfiguration:
- **Fail-Open Secret Defaults:** `process.env.JWT_SECRET || "dev-secret"` or `os.getenv("SECRET_KEY", "changeme")`. Production boots silently with a publicly known key!
- **Silent Auth Bypass Flags:** `if (process.env.NODE_ENV !== "production")` skipping auth/webhook HMAC verification if `NODE_ENV` is unset.
- **Timing-Unsafe Secret Checks:** Comparing HMAC signatures, API keys, or reset tokens with `===` / `==` instead of `crypto.timingSafeEqual` / `hmac.compare_digest`.
- **Cache Key & Multi-Tenant Poisoning:** Shared Redis/CDN keys omitting `tenant_id`, `role`, or `Accept-Encoding` / `Origin` scope.
- **Webhook Replay Windows:** Verifying HMAC signatures without validating timestamp freshness (e.g., rejecting events older than 5 minutes).

## 3. The 4-Gate Refuter Protocol (`fp-check` + Verdict Taxonomy)

Before finalizing any `CRITICAL` / `BLOCKER` finding (whether from `vuln_scout_scanner.py` or semantic review), play the **Refuter**: try to *disprove* exploitability.

1. **Gate 1 — Reachability:** Is the vulnerable code reachable from any external entrypoint, CLI, job, or test-exempt runtime path?
2. **Gate 2 — Attacker Control:** Can an untrusted caller actually influence the tainted variable, or is it a constant/server-derived value?
3. **Gate 3 — Upstream Sanitization / Guard:** Does middleware, a Zod/Pydantic schema, parameterized binding, or an authZ check already block the exploit before the sink?
4. **Gate 4 — Exact `file:line` Grounding:** Have you directly read the file and confirmed the exact line and symbol?

Assign a strict `verdict` to every finding:
- **`confirmed`**: All 4 gates pass with concrete source-to-sink trace.
- **`needs_verification`**: Plausible flaw, but one boundary (e.g., upstream reverse-proxy header stripping or external caller) cannot be confirmed statically.
- **`rejected_fp`**: Disproved by Gates 1–3; exclude from active quality-gate failure or tag `verdict: "rejected_fp"` in enriched JSON.
