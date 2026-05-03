# komuta-test-app

Single-binary harness for exercising **Komuta.io**'s Insights and Security
surfaces against realistic-looking traffic and on-demand fault / violation
triggers.

Drop it on a cluster, point Komuta at the service, then use the embedded
control panel at `/` to:

- generate synthetic L7 traffic (variable RPS, weighted endpoint mix)
- inject latency on a specific endpoint (or `*` for all)
- inject 4xx / 5xx errors at a controllable rate
- trip KubeArmor / AppArmor policies on demand (exec shell, read
  `/etc/shadow`, install a tool, tamper `/etc`, egress to the public
  internet)
- deploy under different image tags (`v1.0`, `v1.1-bug`, `v1.2-fix`) to
  watch the **Insights → Etki** tab classify deploys as
  `regressed` / `improved` / `stable` from the same image.

## Endpoints

### Business surface (the things real traffic hits)

| Method | Path | Baseline latency | Notes |
|---|---|---|---|
| GET | `/api/items` | ~20ms | Fast list, never fails |
| GET | `/api/items/{id}` | ~25ms | 5% chance of 404 |
| POST | `/api/items` | ~55ms | 3% chance of 422 |
| PUT | `/api/items/{id}` | ~47ms | 2% chance of 404 |
| DELETE | `/api/items/{id}` | ~27ms | 1% chance of 404 |
| GET | `/api/checkout` | ~320ms | High latency tail |
| POST | `/api/checkout` | ~820ms | Highest latency tail; 1% baseline 502 |
| GET | `/api/search?q=…` | variable | Latency scales with `q` length |
| GET | `/api/users/me` | ~14ms | Always 200 |
| GET | `/api/admin/users` | ~40ms | Low-volume admin path |

### Control plane (`/control/*`)

| Method | Path | Body |
|---|---|---|
| POST | `/control/inject-latency` | `{"pattern":"POST /api/checkout","ms":500,"durationSec":300}` |
| POST | `/control/inject-errors` | `{"pattern":"GET /api/items","rate":0.3,"status":500,"durationSec":120}` |
| POST | `/control/clear-faults` | — |
| POST | `/control/start-traffic` | `{"rps":50,"durationSec":600}` |
| POST | `/control/stop-traffic` | — |
| GET | `/control/state` | — current rules + traffic generator status |

### Security violation triggers (`/control/security/*`)

Each is a single, opt-in `POST` that attempts one isolated syscall
pattern. Always returns `200` with `{verdict: "allowed" | "denied"}`.

- `exec-shell` — spawns `sh -c "id; uname -a"`
- `read-secret` — reads `/etc/shadow`
- `install-tool` — invokes the package manager (`apk` / `apt-get` / `dnf`)
- `file-tamper` — writes to `/etc/passwd.injected`
- `network-egress` — HTTP GET to `example.com`

### Health

- `GET /healthz` — liveness
- `GET /readyz` — readiness + version + uptime + goroutine count

## `APP_VERSION` presets

The startup banner reads `APP_VERSION` (env). Suffix-based behaviour:

| Tag suffix | Baseline behaviour |
|---|---|
| `*-bug` | `POST /api/checkout` returns `500` on ~30% of requests |
| `*-slow` | every business endpoint adds +200ms latency |
| anything else | clean baseline |

This lets a single image demo deploy-impact: deploy `v1.0` (clean),
then `v1.1-bug` (regression), then `v1.2-fix` (recovery) — Insights
should classify them as `stable` → `regressed` → `improved` in
sequence.

## Local run

```bash
go run .
# open http://localhost:8080
```

## Build the container

```bash
docker build -t komuta-test-app:dev .
docker run --rm -p 8080:8080 -e APP_VERSION=v1.0-clean komuta-test-app:dev
```

## Deploy to Komuta

1. Push the image to a registry the cluster can pull (or use Komuta's
   own pipeline by pointing at this repo).
2. From the Komuta service form: set port `8080`, attach to a cluster,
   add `APP_VERSION` as an env var.
3. Open the service → **Insights → Etki** to see the deploy show up
   in the timeline once the first pipeline run completes.

A reference standalone manifest is in [`deploy/komuta-service.yaml`](deploy/komuta-service.yaml).

## Layout

```
.
├── main.go              # bootstrap, mux, embed
├── handlers_health.go   # /healthz, /readyz
├── handlers_api.go      # business endpoints + per-endpoint profiles
├── handlers_control.go  # /control/* fault & traffic endpoints
├── faults.go            # injection state, thread-safe rule store
├── traffic.go           # synthetic traffic generator
├── security.go          # KubeArmor / AppArmor trigger handlers
├── ui/index.html        # embedded control panel UI
├── deploy/              # sample k8s manifests
└── Dockerfile           # multi-stage Go → alpine runtime
```
