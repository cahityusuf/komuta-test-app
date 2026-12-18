# komuta-test-app — .NET 10 rewrite plan

## Goal

Komuta's automatic OpenTelemetry injection does not support Go, so traces from the Go
version never reached Komuta. This plan rewrites the app on **.NET 10 LTS (ASP.NET Core)**
so that Komuta instruments it automatically.

The presentation is on 2026-12-11. Phase 1 must be live today.

## Decisions (agreed)

| Topic | Decision |
|---|---|
| Location | This repo, new branch; the Go code is removed and the .NET project sits at the repo root |
| Scope | Phase 1 = observability demo (today). Phase 2 = security, DDoS, ingest, identity, bandwidth parity |
| Runtime | .NET 10 LTS; base image `mcr.microsoft.com/dotnet/aspnet:10.0` (Debian, glibc) |
| Komuta | New service (new Stack). The Go service is deleted only after the .NET one is live, with approval |

## Komuta compatibility rules (taken from the platform code)

These rules decide whether traces show up at all. Every design choice below follows from them.

1. **Automatic injection happens only when** all of these hold:
   - cluster tracing is on;
   - the service is Insights-entitled;
   - the detected framework is .NET;
   - the runtime libc is confirmed (glibc or musl).

   If the libc is unknown, the injection is skipped and the app runs without traces.
   → Use the official `mcr.microsoft.com/dotnet/aspnet:10.0` image, with no Alpine and no
   custom base, so both the framework and glibc are detected with certainty.
2. **The instrumentation agent is OTel .NET Auto-Instrumentation 1.16.0.** It traces
   ASP.NET Core, HttpClient and ILogger automatically.
   → The app **must not reference any OpenTelemetry NuGet packages**. A version clash
   with the agent breaks instrumentation.
   → Custom spans are written with BCL `System.Diagnostics.ActivitySource` only.
3. **Custom spans are exported only from listed sources.** The agent's
   `OTEL_DOTNET_AUTO_TRACES_ADDITIONAL_SOURCES` list does not include our source by default.
   → Verified on Komuta (2026-12-10): the platform sets this list itself
   (`DevOpsZon,Komuta.Platform`) and its value wins over a service env var, so
   `KomutaTestApp` was never exported. The app now reads the list at startup and uses a
   listed source when its own name is missing (`AppTelemetry.ChooseSource`). Platform
   follow-up: append service-provided sources instead of replacing them.
   → The agent sets `CORECLR_ENABLE_PROFILING` (not `..._PROFILER`); agent detection
   also accepts the startup hook or loaded agent assemblies.
4. **Logs:** the agent exports ILogger records over OTLP with trace context. The stdout
   JSON lines are also collected, and the `level`, `trace_id`, `span_id`, `request_id`
   and `error_code` fields are lifted into structured metadata.
   → The custom console formatter writes the same flat JSON fields the Go version wrote.
   This keeps the log↔trace link working in both channels.

## Architecture (as built, after the redesign)

The redesign moved scenarios to the server, replaced the two Go pages with one
presentation console, and added a live stream. A scenario is one click; the console then
tells the story *scenario → service map → trace → logs → open in Komuta*.

```
KomutaTestApp.sln, global.json        (repo root; *.sln/global.json mark the repo as .NET)
src/KomutaTestApp/
  Program.cs                    KomutaApp.Build(args): DI, middleware, routes (tests reuse it)
  Telemetry/
    AppInfo.cs                  identity from env, InstrumentationStatus, ActivitySource("KomutaTestApp")
    TraceStore.cs               ActivityListener (KomutaTestApp, Microsoft.AspNetCore, System.Net.Http)
                                → last 200 traces; summary status ok/warn/error
    RequestStats.cs             per-second RPS / 4xx / 5xx / p50-p95-p99 for the KPI strip
    Logging.cs                  LogFields.Event (fields in log state), LogStore + provider, JSON line formatter
    ObservabilityMiddleware.cs  request id, X-Trace-Id/traceresponse, route names, exception → 500 + event
    LiveFeed.cs                 SSE fan-out: log, trace, stats
  Shop/                         order-api → inventory / payment (+ provider) → PostgreSQL/Redis spans
                                → orders.created producer/consumer → notification; catalog API;
                                stock-sync job; fault injector; background traffic
  Demo/                         scenario catalog (tr/en, Komuta hints), runner, load lab, console API
  wwwroot/                      index.html + app.css + app.js (vanilla JS, no build step)
tests/KomutaTestApp.Tests/      xUnit on a real Kestrel socket (port 0)
Dockerfile                      sdk:10.0 build → aspnet:10.0 runtime, USER 1654, port 8080
```

### Key design points

- **Trace viewer = what Komuta gets.** The in-app listener only reads; the console's
  waterfall shows the same ASP.NET Core, HttpClient and custom spans the agent exports.
- **Real hops.** Components call each other over loopback HTTP, so `traceparent`
  propagation and CLIENT/SERVER pairs are real. Each scenario (and the background
  traffic) enters the shop like a customer's browser: a plain HTTP/1.1 request with no
  trace context (`CustomerHttp`), so the shop endpoint (`POST /shop/orders`, …) is the
  root of a fresh trace. Komuta lists a trace under an endpoint only when that endpoint
  is the root, and the agent adds trace headers to every HttpClient call, even with a
  no-output propagator, so the entry request cannot go through HttpClient.
- **Log fields in the log state, not a scope.** The agent exports state key/values as
  OTLP log attributes; scopes are dropped. `error_code`, `order_id`, … therefore reach
  Komuta both from stdout and over OTLP.
- **Log bridge.** The agent exports ILogger records only through its ASP.NET Core
  hosting-startup assembly. When the agent is present and that assembly is not named in
  `ASPNETCORE_HOSTINGSTARTUPASSEMBLIES`, the app adds it before the host is built (and
  never when the agent is absent).
- **Console quiet paths.** Health checks, static files, `/demo/telemetry/*` and the
  console's own `/demo/*` control calls are kept out of the trace buffer; control calls
  log at debug.

## Phase 1 status

| # | Work | Status |
|---|---|---|
| 1 | Skeleton, Dockerfile, health, JSON log formatter | done |
| 2 | ActivitySource, trace/log buffers, middleware, SSE | done |
| 3 | Shop flow: 10 scenarios (checkout, declined, out-of-stock, exception, db-timeout, N+1, slow dependency, lock, retry, log story) | done |
| 4 | Chaos: traffic, fault injection, burst, CPU, memory, crash | done |
| 5 | Presentation console (TR/EN, presenter mode, keyboard) | done |
| 6 | Tests (14) | green |
| 7 | Local check with the real agent 1.16.0 and a fake OTLP sink | traces + logs with attributes reach the sink |
| 8 | PR → merge → new Komuta Stack (plan approval) → deploy | next |
| 9 | Verify traces and logs on Komuta | after deploy |
| 10 | Delete the old Go service (separate approval) | after 9 |

Step 9 depends on the service being Insights-entitled. If traces do not show up, that is
the first thing to check.

## Phase 2 — after the presentation (parity)

- Security scenarios: exec shell, read secret, file tamper, network egress, honey path,
  DNS exfiltration, dropped binary, mount; capabilities (setuid/raw socket/ptrace/mknod)
  via P/Invoke; attack chains.
- DDoS flood, bandwidth download/upload.
- M2M token manager, ingest (runtime/observations/flows/sbom/scan/signature), identity
  JWT verification (JWKS, ES256), Kubernetes credential reading.
- Scenario catalog (`/control/scenarios`) and its tests.

## Risks

| Risk | Mitigation |
|---|---|
| The service is not Insights-entitled, so there is no injection | Check right after deploy; turn it on from the console if needed |
| The agent and our ActivityListener interact | Our listener only reads (AllDataAndRecorded), and sampling is always_on; tested locally in step 7 |
| The libc is detected wrong, so injection is skipped | Use only the official `aspnet:10.0` tag |
