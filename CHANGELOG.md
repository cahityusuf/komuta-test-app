# Changelog

## 2026-12-10

- Rewrite in .NET 10 (ASP.NET Core minimal APIs) so the platform's OpenTelemetry
  auto-instrumentation traces the app; the Go version is removed (history up to b5be1c1).
- New presentation console: 10 server-side scenarios, live service map, trace waterfall
  with root-cause summary, live logs over SSE, chaos and load tools, TR/EN.
- Phase 2 (security, DDoS, bandwidth, ingest, identity) to follow.
- Fix after the first Komuta deploy: the app's own spans were not exported because the
  platform's agent source list replaces the service value; the app now adopts a listed
  source. Agent detection read the wrong profiler variable and reported the agent as off.
- Scenario and background-traffic traces now start at the shop endpoint they call
  (`POST /shop/orders`, `GET /api/products`, …) instead of an in-app `storefront` span,
  so they appear under that endpoint's Traces tab in the Komuta console.
- Security lab (`/security.html`): 31 runtime security scenarios (process execution,
  sensitive files, privilege escalation, network, honey path, attack chains) and a
  connection flood, for Komuta Security Center. The image now ships curl, wget,
  netcat, socat, nmap and ssh for them.

## 2026-05-31

- chore: redeploy to regenerate the service manifest without the retired
  per-service rate-limit `CiliumEnvoyConfig`. The CEC emitted an invalid Envoy
  listener that NACKed the cluster's State-of-the-World LDS batch, freezing xDS
  and stalling endpoint propagation on deploys. The source was removed upstream
  (DevopsZon.API#861); this redeploy clears the stale CEC from this service's
  committed GitOps manifest so an `argocd sync` can no longer recreate it.
