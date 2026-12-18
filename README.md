# komuta-test-app

An observability demo service for **Komuta**, written in .NET 10 (ASP.NET Core minimal APIs).

It simulates a small e-commerce backend inside one process, and a demo console at `/`
triggers realistic incidents. Each incident is a real distributed trace with matching
structured logs. On Komuta, the platform's OpenTelemetry .NET auto-instrumentation
exports these with no code or SDK in the app.

## Why .NET

Komuta injects OpenTelemetry auto-instrumentation for .NET, Java, Python and Node.js.
Go is not supported, which is why the earlier Go version had no traces on the platform.
This app therefore has **no OpenTelemetry NuGet package**. Custom spans use the BCL
`System.Diagnostics.ActivitySource` (`KomutaTestApp`), and the injected agent exports
them together with the ASP.NET Core and HttpClient spans.

## The demo console

| Area | What it shows |
|---|---|
| Header | Whether the Komuta agent is active, whether custom spans are exported, live-stream state, and deep links to the service's traces, logs and metrics in Komuta |
| KPI strip | Requests/s, 5xx error rate, p95 latency (60 s sparklines), active chaos |
| Scenarios | One click (or keys `1`–`0`) per incident. Each result has the HTTP status, the trace, an *Open in Komuta* link and what to point at there |
| Service map | The path of the selected trace through the components, with failing hops in red. It pulses live as traffic flows |
| Trace waterfall | Spans per component, N+1 runs collapsed (`×98`), an automatic *root cause / most time / repeated call* summary, and a span drawer with attributes, events and the exception stack |
| Live logs | Server-Sent Events stream, level filter, search, *selected trace only*. Every line links to its trace |
| Chaos & load | Background traffic (1–50 rps), per-component fault injection (error rate, added latency, duration), order bursts, CPU and memory pressure, and a guarded process crash |

Keys: `1`–`0` run scenarios, `t` toggles traffic, `p` switches presenter mode, `/` jumps to
log search, `Esc` closes the span drawer. The UI is in Turkish and English.

## Scenarios

| Id | Result | What it demonstrates |
|---|---|---|
| `checkout-success` | 201 | One request across order-api → inventory → payment → provider → PostgreSQL/Redis → queue → notification |
| `payment-declined` | 502 | The external provider answers 402. Root cause in a client span; `error_code=PAYMENT_DECLINED` |
| `out-of-stock` | 409 | A business-rule 4xx. Warning-level log, not a failed trace |
| `unhandled-exception` | 500 | A real `NullReferenceException`: exception event with the full stack, one log record |
| `db-timeout` | 504, 3 s | INSERT hits `statement_timeout` (SQLSTATE 57014) after the card was charged |
| `n-plus-one` | 201, slow | 80–100 single-row SELECTs for one cart |
| `slow-dependency` | 201, ~1.3 s | The provider is slow; our own code is fast |
| `lock-contention` | 201, ~1.2 s | UPDATE waits on a row lock (`lock.wait` → `lock.acquired` events) |
| `retry-recovered` | 201 | Two provider 503s, then success: a green request with failures inside |
| `log-story` | 200 | Nightly ERP sync logs from debug to error, plus a parse error with its stack |

## Security lab

`/security.html` (linked from the console header) runs 31 security scenarios
inside the app's own container so that Komuta's runtime sensors have real
attacker behaviour to report in Security Center:

- **Process execution:** a shell with no command, `sh -c`, a reverse shell
  (`bash /dev/tcp`, `socat EXEC`), netcat, an nmap scan of 127.0.0.1, `curl | sh`,
  wget/curl downloads, apt-get/dpkg, ssh/scp and a binary dropped into `/tmp`.
- **Sensitive files:** `/etc/passwd`, `/etc/shadow`, `/proc/*/environ`, the
  service account token, root's SSH and cloud keys, `/etc/ssl/private`, and
  write opens on `/etc/passwd`, cron and `ld.so.preload`.
- **Privilege escalation:** `setuid(0)`, ptrace, a raw socket, mount, unshare,
  a kernel module load, sethostname/chown/mknod.
- **Network:** six attempts at the cloud metadata address, C2 ports, DNS
  exfiltration with long labels, and a connection flood against the service's own
  cluster address (DDoS-like; at most 200 connections/s and 30 minutes).
- **Honey path:** reads the decoy files Security Center places under
  `/opt/komuta/canary` (define one in Security Center, then redeploy).
- **Chains:** attack chain, credential theft and privilege escalation, 0.8 s apart.

Safety: nothing is written to system files (write opens close without writing),
file contents and the token are never returned (only sizes), the reverse shell
and netcat targets are 127.0.0.1:9, the scan covers 127.0.0.1 only, the
`curl | sh` script is served by the app and only prints, and the flood never
targets an outside host. Each run logs one line per attempt
(`security.scenario`, `security.action`, `security.verdict`).

Two things decide what Komuta can see:

- **Isolation.** Process and file activity is only visible when the pod runs on
  the host kernel. In a VM sandbox only the network scenarios produce findings;
  the lab shows which case applies.
- **Privileges.** The image runs as a non-root user with every capability
  dropped, so the root-only scenarios are refused by the kernel before a sensor
  sees them. The lab marks them `root gerekli` / `needs root`.

The image installs curl, wget, netcat-openbsd, socat, nmap and openssh-client
for these scenarios.

## Running

```bash
dotnet run --project src/KomutaTestApp --urls http://127.0.0.1:8080
```

```bash
dotnet test
```

```bash
docker build -t komuta-test-app .
```

The tests start the real app on a Kestrel socket. They check that one scenario is one
trace across every hop, the HTTP codes, exception events, that logs carry the trace id,
fault injection, and the log line format.

## On Komuta

- Build with the repository `Dockerfile`. Its runtime image is the Debian/glibc
  `mcr.microsoft.com/dotnet/aspnet:10.0`, which the agent needs. Port `8080`; health checks
  `/healthz` (liveness) and `/readyz` (readiness).
- Custom spans (database, cache, provider, queue) need no setting. The agent exports only
  the activity sources in `OTEL_DOTNET_AUTO_TRACES_ADDITIONAL_SOURCES`, and on Komuta that
  list comes from the platform and takes precedence over a service-level value. So the app
  reads the list at startup and, when `KomutaTestApp` is not in it, creates its spans on a
  source the list does contain (today `Komuta.Platform`). The header pill's tooltip shows the
  source in use. `KOMUTA_DEMO_TRACE_SOURCE` forces a name.
- Optional: `KOMUTA_SERVICE_ID` (and `KOMUTA_CONSOLE_URL`) for the console's deep links. The
  link can also be pasted in the UI (⚙ next to the links); it is kept in that browser.
- Optional: `APP_VERSION` to show a release name.

Logs go to stdout as one JSON object per line, with flat fields: `time`, `level`, `msg`,
`service`, `version`, `trace_id`, `span_id`, `request_id`, `error_code` and the event's own
fields. A stack stays in one record (`stack`). When the agent is present, the same records
are also exported over OTLP with their fields as attributes.

## API

| Method | Path | |
|---|---|---|
| GET | `/demo/scenarios` | Scenario catalog (tr/en) |
| POST | `/demo/scenarios/{id}/run` | Run one; returns trace id, status, duration, Komuta links |
| POST | `/demo/chaos/traffic` | `{enabled, rps}` |
| POST / DELETE | `/demo/chaos/faults` | `{target: payment\|inventory\|orders\|catalog, errorRate, latencyMs, durationSec}` |
| POST | `/demo/load/burst` | `{count, concurrency, errorRate, slowRate}` |
| POST / DELETE | `/demo/load/cpu` | `{seconds, workers}` |
| POST / DELETE | `/demo/load/memory` | `{mb, holdSec}` (capped at 70% of the container limit) |
| POST | `/demo/crash` | `{confirm: "CRASH"}`: fatal log, exit code 2 |
| GET | `/demo/telemetry/state` · `/traces` · `/traces/{id}` · `/logs` · `/stream` | What the console draws (SSE on `/stream`) |
| GET | `/demo/security/` | Security scenarios, container limits, last results, flood state |
| POST | `/demo/security/{id}/run` | Run one security scenario; returns each attempt and its verdict |
| GET / POST / DELETE | `/demo/security/flood` | `{rate, durationSec}`: connection flood against the service's own address |
| POST | `/shop/orders` | `{fail, slow}`: the order flow itself |
| GET | `/api/products`, `/api/products/{id}`, `/api/search?q=` | Catalog traffic |

## Layout

```
src/KomutaTestApp/
  Telemetry/   ActivitySource, in-app trace/log buffers, JSON log formatter, middleware, SSE feed
  Shop/        simulated services, backends (PostgreSQL/Redis/provider/SMTP spans), queue, chaos
  Demo/        scenario catalog and runner, load lab, console API
  wwwroot/     demo console (vanilla JS, no build step)
tests/KomutaTestApp.Tests/
```

The security, DDoS, bandwidth, machine-to-machine ingest and identity scenarios of the Go
version are planned for phase 2 (see `docs/dotnet-rewrite-plan.md`). The Go code is in git
history up to `b5be1c1`.
