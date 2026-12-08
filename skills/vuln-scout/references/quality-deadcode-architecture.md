# Reliability, Dead Code Exemption & Architecture Matrix

Use this reference during Stages 3 and 4 to avoid dead-code false positives and systematically catch bugs, performance bottlenecks, and architectural debt.

## 1. Dead Code Framework Exemption Matrix

Before marking any `DEAD-ORPHAN-FILE`, `DEAD-UNUSED-EXPORT`, or `DEAD-UNUSED-DEP` finding as `Confirmed Dead`, verify against these dynamic entrypoints:

| Ecosystem / Framework | Implicitly Used Symbols & Files (Do NOT Flag as Dead Without Proof) |
| :--- | :--- |
| **Next.js (App & Pages)** | `app/**/page.*`, `layout.*`, `route.*`, `loading.*`, `error.*`, `middleware.*`, `GET`/`POST`/`PUT`/`DELETE`/`PATCH`, `generateMetadata`, `getServerSideProps`, `getStaticProps` |
| **React / Vue / Svelte** | Components referenced in dynamic route tables, `React.lazy(() => import(...))`, or `defineAsyncComponent` |
| **NestJS / Angular / TypeORM** | `@Controller`, `@Injectable`, `@Module`, `@Entity`, `@Cron`, `@EventPattern` classes wired by DI metadata |
| **FastAPI / Django / Flask** | `@app.get`/`@router.*` handlers, `urls.py` views, `models.py`, `admin.py`, `signals.py` (`@receiver`), `migrations/*.py`, `conftest.py`, `manage.py` |
| **Go / Rust / Java / .NET** | `cmd/**/main.go`, `init()`, `Test*`, Spring `@RestController`/`@Service`/`@Component`, ASP.NET Controllers & `Program.cs` DI registrations |
| **Build / CLI / Tooling** | `package.json` `bin`, `main`, `exports`, `scripts` entries; `*.d.ts`, `*.config.*`, `.*rc.*`, `*.gradle.kts` toolchain files; `postcss`/`tailwind`/`eslint`/`vite`/`webpack` plugins referenced only in config strings |
| **DB Drivers & Runtime Peers** | `pg`, `mysql2`, `psycopg2`, `uvicorn`, `gunicorn`, `tsx` used dynamically by ORMs or start commands; `sharp` (next/image), `rxjs` and `reflect-metadata` (NestJS), `nodemailer` (next-auth email) are skipped automatically when their host package is a dependency |
| **Path aliases** | The scanner resolves `tsconfig`/`jsconfig` `paths` (e.g. `@/*`) and `baseUrl`. Aliases defined only in `vite.config`, `webpack` or Babel are not read: check those before confirming an orphan file |
| **Python module variables** | `DEAD-PY-UNUSED-VAR` reports private (`_name`) module variables anywhere, and public ones only in app modules (route handlers, `__main__`, `Flask(...)`/`FastAPI(...)` instances). Names read by any other scanned file are dropped. Settings modules (`settings*.py`, `config.py`, `conftest.py`) and `__getattr__` modules are exempt |
| **Vendored bundles** | Minified files, `*.bundle.js`, and bannered third-party libraries over 2,000 lines inside `assets/`, `static/`, `public/` or `vendor/` are not scanned |

### Confidence Classification Rule
- **`Confirmed Dead`**: Zero static imports, zero string/config/route references, not an exempted framework entrypoint, and clearly superseded or unreachable.
- **`Needs Verification`**: Exported from barrel/public index, potentially loaded via reflection/dynamic `import()`, or listed as an indirect runtime/peer dependency.

## 2. Reliability & Concurrency Bug Checklist

- **Async / Promise Hazards**: Unawaited async calls inside loops/handlers, `forEach(async ...)` ignoring rejections, unhandled `Promise.all` partial failure corrupting state.
- **Transaction & Idempotency Gaps**: Multi-table writes without DB transactions; external API calls inside open DB transactions holding locks; webhook/queue consumers lacking idempotency keys.
- **Resource & Memory Leaks**: Unclosed DB/HTTP/file handles (`with` / `try-finally` missing), unbounded in-memory caches/arrays growing per request, timers/listeners registered in React `useEffect` or services without cleanup.
- **Precision, Platform & Tooling Bugs**: IEEE-754 floats (`0.1 + 0.2`) for currency instead of integer cents/`Decimal`; naive local-time vs UTC comparisons; `new URL(..., import.meta.url).pathname` breaking Windows paths instead of `fileURLToPath(...)`; `npm exec --workspace ... tsc` pulling deprecated `tsc@2.x` instead of workspace `typescript`.

## 3. Performance, Scalability & Operational Maturity

- **Database N+1 & Unbounded Reads**: ORM queries inside `for`/`map` loops; `findAll()`/`SELECT *` without pagination/limit; missing composite indexes on hot `WHERE`/`ORDER BY` columns.
- **Blocking & Latency**: Synchronous `fs.*Sync`, heavy compression/crypto, or CPU loops on Node/FastAPI async event loops; outbound HTTP clients missing explicit `timeout` and bounded retries.
- **Observability & Production Readiness**:
  - Missing fail-fast env validation on startup (`zod`/`pydantic-settings`).
  - Missing `/health` / `/ready` endpoints verifying DB/cache connectivity.
  - Unstructured `console.log`/`print` without request/correlation IDs or log levels.
  - Missing `SIGTERM`/`SIGINT` graceful shutdown draining in-flight requests and DB pools.
