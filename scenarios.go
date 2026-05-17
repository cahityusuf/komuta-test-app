package main

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"
)

// The scenario catalog IS the functional test contract. Every
// Security Center / Insights capability we ship has exactly one
// scenario here: what the harness does, what Komuta should do in
// response, and precisely where in Komuta.UI to verify it. The
// side-by-side test loop walks this list top to bottom.

type scenarioCategory string

const (
	catInsights  scenarioCategory = "insights"
	catSecNative scenarioCategory = "security-native" // (a) real syscalls -> cluster agent
	catSecIngest scenarioCategory = "security-ingest" // (b) direct synthetic ingest (M2M)
	catSupplyChn scenarioCategory = "supply-chain"    // (b) Tekton build-artifact ingest
)

type scenario struct {
	ID       string           `json:"id"`
	Name     string           `json:"name"`
	Category scenarioCategory `json:"category"`
	// Engine is the runtime security engine whose job it is to catch
	// this scenario. Lets the console group/badge security scenarios by
	// "is this Tetragon's job or KubeArmor's job" — see assignEngines().
	// Empty for non-engine scenarios (insights, supply-chain, collector
	// lifecycle). Set centrally in assignEngines(), NOT in every literal,
	// so the catalogue authoring stays unchanged and the mapping stays
	// auditable in one place.
	Engine   secEngine `json:"engine"`
	Desc     string    `json:"description"`
	Expected string    `json:"expected"`
	KomutaUI string    `json:"komutaUi"`
	NeedsM2M bool      `json:"needsM2M"`
	run      func(ctx context.Context) any
}

// secEngine identifies which runtime engine owns detection/enforcement
// of a scenario. Used purely for grouping/badging in the console.
type secEngine string

const (
	engNone      secEngine = ""          // insights / supply-chain / lifecycle
	engKubeArmor secEngine = "KubeArmor" // LSM policy enforcement (block)
	engTetragon  secEngine = "Tetragon"  // eBPF runtime observability (detect)
	engHubble    secEngine = "Hubble"    // L3/L4/L7 flow visibility
	engMixed     secEngine = "Mixed"     // multi-stage chain spanning engines
)

// scenarioEngine maps scenario ID → owning engine. Single source of
// truth for the Tetragon-vs-KubeArmor split the operator asked for.
// Anything not listed stays engNone (no engine badge in the console).
var scenarioEngine = map[string]secEngine{
	// security-native (real syscalls the cluster engine should catch)
	"sec-exec-shell":     engKubeArmor, // process-exec block rule
	"sec-read-secret":    engKubeArmor, // sensitive-file rule
	"sec-install-tool":   engKubeArmor, // process-exec block rule
	"sec-file-tamper":    engKubeArmor, // write-outside-mounts rule
	"sec-capability-use": engKubeArmor, // capability rule (CAP_CHOWN)
	"sec-mount-attempt":  engKubeArmor, // mount syscall rule
	"sec-network-egress": engTetragon,  // egress visibility (kprobe)
	"sec-honey-path":     engTetragon,  // deterministic honey-path TracingPolicy
	"sec-dns-exfil":      engTetragon,  // DNS tracing
	"sec-attack-chain":   engMixed,     // exec→cap→secret→egress across both
	// security-ingest (synthetic batches — engine is explicit)
	"sec-ingest-runtime-tetragon":  engTetragon,
	"sec-ingest-runtime-kubearmor": engKubeArmor,
	"sec-ingest-runtime-hubble":    engHubble,
	"sec-ingest-observations":      engKubeArmor,
}

// assignEngines stamps scenario.Engine from the scenarioEngine table.
// Called once at the end of buildScenarios() so the catalogue literals
// stay untouched and the mapping is reviewable in one block.
func assignEngines() {
	for i := range scenarioList {
		if e, ok := scenarioEngine[scenarioList[i].ID]; ok {
			scenarioList[i].Engine = e
		}
	}
}

type scenarioRun struct {
	ScenarioID string    `json:"scenarioId"`
	StartedAt  time.Time `json:"startedAt"`
	EndedAt    time.Time `json:"endedAt"`
	OK         bool      `json:"ok"`
	Result     any       `json:"result"`
}

var (
	scenarioMu   sync.RWMutex
	lastRuns     = map[string]*scenarioRun{}
	scenarioList []scenario
)

func serviceID() string { return os.Getenv("KOMUTA_SERVICE_ID") }

func recordRun(id string, started time.Time, result any, ok bool) {
	scenarioMu.Lock()
	lastRuns[id] = &scenarioRun{
		ScenarioID: id, StartedAt: started, EndedAt: time.Now(),
		OK: ok, Result: result,
	}
	scenarioMu.Unlock()
}

func getLastRun(id string) *scenarioRun {
	scenarioMu.RLock()
	defer scenarioMu.RUnlock()
	return lastRuns[id]
}

// triggerOK treats "denied" as success too — a denied verdict means a
// policy IS enforced, which is a valid (often desired) test outcome.
func nativeRun(fn func() triggerOutcome) func(context.Context) any {
	return func(context.Context) any { return fn() }
}

func buildScenarios() {
	svc := serviceID()
	pipelineRun := "komuta-test-app-" + newUUID()[:8]
	imageRef := "ghcr.io/microzon-tech/komuta-test-app:scenario-" + newUUID()[:6]

	scenarioList = []scenario{
		// ── Insights ────────────────────────────────────────────────
		{
			ID: "insights-baseline-traffic", Name: "Steady L7 baseline", Category: catInsights,
			Desc:     "Start a realistic weighted e-commerce traffic mix at ~40 RPS.",
			Expected: "L7 telemetry flows; endpoint pulse + latency heatmap populate; baseline window builds.",
			KomutaUI: "Service → Insights → Genel Bakış / Gecikme: endpoints appear with p50/p95 within ~1–2 min.",
			run: func(context.Context) any {
				startTrafficGenerator(trafficCfg{RPS: 40}, port())
				return map[string]any{"trafficStarted": true, "rps": 40}
			},
		},
		{
			ID: "insights-latency-regression", Name: "Latency regression on checkout", Category: catInsights,
			Desc:     "Inject +600ms on POST /api/checkout for 5 min on top of steady traffic.",
			Expected: "Anomaly z-score trips; deploy/latency heatmap shows the hot endpoint; top-contributing-endpoint chip flags POST /api/checkout.",
			KomutaUI: "Service → Insights → Gecikme + Anomali: POST /api/checkout p95 spikes; anomaly card lights up.",
			run: func(context.Context) any {
				startTrafficGeneratorIfIdle()
				setLatencyInjection("POST /api/checkout", 600*time.Millisecond, 300*time.Second)
				return map[string]any{"injected": "POST /api/checkout +600ms / 300s"}
			},
		},
		{
			ID: "insights-error-spike", Name: "5xx error budget burn", Category: catInsights,
			Desc:     "Return 500 on 35% of GET /api/items for 4 min.",
			Expected: "SLO burn-rate alert fires; success-rate panel drops; alert pulse increments.",
			KomutaUI: "Service → Insights → SLO / Uyarılar: burn-rate alert active; success rate < SLO target.",
			run: func(context.Context) any {
				startTrafficGeneratorIfIdle()
				setErrorInjection("GET /api/items", 0.35, 500, 240*time.Second)
				return map[string]any{"injected": "GET /api/items 35% 500 / 240s"}
			},
		},
		{
			ID: "insights-path-clustering", Name: "Path clustering fan-out", Category: catInsights,
			Desc:     "Fire 60 distinct /api/search?q=… and /api/items/{id} paths.",
			Expected: "Path clustering collapses high-cardinality paths into stable templates.",
			KomutaUI: "Service → Insights → Yollar/Kümeleme: /api/search and /api/items/{id} appear as clustered templates, not 60 rows.",
			run:      func(context.Context) any { return fanOutPaths(port()) },
		},
		{
			ID: "insights-deploy-impact", Name: "Deploy-impact (v1.0→v1.1-bug→v1.2-fix)", Category: catInsights,
			Desc:     "Operator-driven: redeploy this image under 3 tags. App marks /readyz with the active version so Insights can label rows.",
			Expected: "Insights → Etki classifies the sequence stable → regressed → improved.",
			KomutaUI: "Service → Insights → Etki: three release rows; middle one 'regressed', last 'improved'. (Redeploy via Komuta service form, changing APP_VERSION.)",
			run: func(context.Context) any {
				return map[string]any{
					"activeVersion": AppVersion,
					"instructions":  "Redeploy with APP_VERSION=v1.0-clean, then v1.1-bug, then v1.2-fix; allow ~5 min traffic between each.",
				}
			},
		},

		// ── Security: cluster-native (category a) ────────────────────
		secNative("sec-exec-shell", "Exec shell (process block)",
			"Spawn `sh -c 'id; uname -a'` inside the pod.",
			"KubeArmor process rule flags an unexpected exec; observation → finding.",
			"Security Center → İhlaller / Politikalar: KubeArmor finding, Operation=Exec, source=KubeArmor.",
			trigExecShell),
		secNative("sec-read-secret", "Read /etc/shadow (sensitive file)",
			"Read /etc/shadow.",
			"KubeArmor file rule flags sensitive-file access; finding raised.",
			"Security Center → İhlaller: finding Path=/etc/shadow, Operation=Read/File.",
			trigReadSecret),
		secNative("sec-install-tool", "Package manager invocation",
			"Invoke apk/apt-get/dnf --help.",
			"Process-block rule flags package-manager exec.",
			"Security Center → İhlaller: Exec finding for the package manager binary.",
			trigInstallTool),
		secNative("sec-file-tamper", "Tamper /etc (write outside /tmp)",
			"Write /etc/passwd.injected then clean up.",
			"KubeArmor write rule flags a write outside the allowed mounts.",
			"Security Center → İhlaller: Write finding, Path under /etc.",
			trigFileTamper),
		secNative("sec-network-egress", "Unexpected egress to public internet",
			"HTTP GET http://example.com.",
			"Tetragon/KubeArmor network rule (or Cilium policy) flags egress.",
			"Security Center → İhlaller / Ağ: NetworkConnect finding to an off-allowlist host.",
			trigNetworkEgress),
		secNative("sec-honey-path", "Honey-path access (deterministic Tetragon)",
			"open() the configured Security Center honey path.",
			"Honey-path TracingPolicy emits a Tetragon event → high-severity finding.",
			"Security Center → İhlaller: finding tagged honey-path; check Olay Müdahale Playbook'ları for a matched playbook.",
			trigHoneyPath),
		secNative("sec-dns-exfil", "Suspicious DNS (exfil/C2 indicator)",
			"Resolve a random *.attacker-c2.example host.",
			"Tetragon DNS tracing flags the lookup.",
			"Security Center → İhlaller / Denetim Kaydı: DNS event recorded for the look-alike domain.",
			trigDNSExfil),
		secNative("sec-capability-use", "Privileged capability use",
			"chown(/etc/hostname, 0, 0).",
			"KubeArmor capability rule flags CAP_CHOWN use.",
			"Security Center → İhlaller: CapabilityUse finding.",
			trigCapabilityUse),
		secNative("sec-mount-attempt", "Mount attempt (container-escape precursor)",
			"mount -t tmpfs none /mnt.",
			"KubeArmor mount rule denies; finding raised.",
			"Security Center → İhlaller: Mount finding.",
			trigMountAttempt),
		{
			ID: "sec-attack-chain", Name: "Multi-stage kill chain", Category: catSecNative,
			Desc:     "Ordered: exec → capability → secret read → egress (0.8s apart).",
			Expected: "Multiple correlated findings within a tight window; IR playbook should match the pattern.",
			KomutaUI: "Security Center → İhlaller (4 correlated findings) + Olay Müdahale Playbook'ları (matched playbook + dispatch history).",
			run:      func(context.Context) any { return map[string]any{"chain": trigAttackChain()} },
		},

		// ── Security: direct synthetic ingest (category b) ───────────
		{
			ID: "sec-ingest-runtime-tetragon", Name: "Synthetic Tetragon runtime batch", Category: catSecIngest, NeedsM2M: true,
			Desc:     "POST an NDJSON batch (PROCESS_EXEC, FILE_OPEN, NET_CONNECT) with source=Tetragon.",
			Expected: "Events stored; Tetragon collector flips to Healthy; events visible in timeline.",
			KomutaUI: "Security Center → Genel Bakış (Toplayıcı sağlığı: Tetragon=Healthy) + İhlaller/Denetim Kaydı (events).",
			run: func(ctx context.Context) any {
				return ingestTokens.ingestRuntime(ctx, "Tetragon", []runtimeRecord{
					synthRuntime("Tetragon", "PROCESS_EXEC", 7, svc, "/bin/sh", "-c 'id'"),
					synthRuntime("Tetragon", "FILE_OPEN", 8, svc, "/etc/shadow", "O_RDONLY"),
					synthRuntime("Tetragon", "NET_CONNECT", 6, svc, "", "tcp 10.0.0.5:443->203.0.113.9:443"),
				})
			},
		},
		{
			ID: "sec-ingest-runtime-kubearmor", Name: "Synthetic KubeArmor runtime batch", Category: catSecIngest, NeedsM2M: true,
			Desc:     "POST an NDJSON batch with source=KubeArmor (process + file deny).",
			Expected: "Events stored; KubeArmor collector Healthy.",
			KomutaUI: "Security Center → Genel Bakış: Toplayıcı sağlığı KubeArmor=Healthy; Denetim Kaydı shows the events.",
			run: func(ctx context.Context) any {
				return ingestTokens.ingestRuntime(ctx, "KubeArmor", []runtimeRecord{
					synthRuntime("KubeArmor", "FILE_DENY", 9, svc, "/etc/passwd", "write blocked"),
					synthRuntime("KubeArmor", "PROCESS_EXEC", 7, svc, "/usr/bin/nmap", "-sS"),
				})
			},
		},
		{
			ID: "sec-ingest-runtime-hubble", Name: "Synthetic Hubble runtime batch", Category: catSecIngest, NeedsM2M: true,
			Desc:     "POST an NDJSON batch with source=Hubble (NETWORK_FLOW + NETWORK_DROP).",
			Expected: "Events stored; Hubble collector Healthy.",
			KomutaUI: "Security Center → Genel Bakış: Hubble collector Healthy.",
			run: func(ctx context.Context) any {
				return ingestTokens.ingestRuntime(ctx, "Hubble", []runtimeRecord{
					synthRuntime("Hubble", "NETWORK_FLOW", 4, svc, "", "egress tcp :443 verdict=FORWARDED"),
					synthRuntime("Hubble", "NETWORK_DROP", 7, svc, "", "egress tcp :4444 verdict=DROPPED"),
				})
			},
		},
		{
			ID: "sec-ingest-observations", Name: "KubeArmor observations → finding", Category: catSecIngest, NeedsM2M: true,
			Desc:     "POST a security-observations batch (Write/Exec/NetworkConnect) for this service.",
			Expected: "Observations upserted; KubeArmor observation projector raises an AppSecurityFinding.",
			KomutaUI: "Security Center → İhlaller: new finding per (operation,path); Service → Güvenlik tab shows the observation rows.",
			run: func(ctx context.Context) any {
				if svc == "" {
					return map[string]any{"error": "KOMUTA_SERVICE_ID not set — needed to target observations"}
				}
				return ingestTokens.ingestObservations(ctx, []observationEvent{
					{ServiceID: svc, Operation: "Exec", Path: "/bin/busybox", Action: "Audit", Severity: 7, RuleName: "komuta-test-exec"},
					{ServiceID: svc, Operation: "Write", Path: "/etc/cron.d/evil", Action: "Block", Severity: 9, RuleName: "komuta-test-write"},
					{ServiceID: svc, Operation: "NetworkConnect", Path: "203.0.113.10:4444", Action: "Audit", Severity: 8, RuleName: "komuta-test-net"},
				})
			},
		},
		{
			ID: "sec-collector-decay", Name: "Collector heartbeat then silence", Category: catSecIngest, NeedsM2M: true,
			Desc:     "Send one runtime batch (collector→Healthy) then stop. Operator waits past decay thresholds.",
			Expected: "Collector transitions Healthy → Degraded → Unhealthy → Unknown as no further events arrive.",
			KomutaUI: "Security Center → Genel Bakış (Toplayıcı sağlığı): watch the source decay over the configured windows.",
			run: func(ctx context.Context) any {
				r := ingestTokens.ingestRuntime(ctx, "Tetragon", []runtimeRecord{
					synthRuntime("Tetragon", "PROCESS_EXEC", 3, svc, "/bin/true", ""),
				})
				return map[string]any{"seeded": r, "note": "now do NOT run any Tetragon scenario; watch the decay ladder in the UI"}
			},
		},
		{
			ID: "sec-synthetic-attack", Name: "Synthetic attack run trigger", Category: catSecIngest, NeedsM2M: true,
			Desc:     "Trigger a synthetic-attack run (env SYNTHETIC_SCENARIO_ID, else first catalog scenario).",
			Expected: "Pending run created + WORM SyntheticAttackTriggered; evaluator job later marks Detected/NotDetected vs the SLA window.",
			KomutaUI: "Security Center → Sentetik Saldırılar (Daha Fazla menüsü): run appears Pending; pair with a matching finding scenario to see Detected.",
			run: func(ctx context.Context) any {
				sc := os.Getenv("SYNTHETIC_SCENARIO_ID")
				if sc == "" {
					sc = "kubearmor-exec-baseline"
				}
				return ingestTokens.triggerSyntheticAttack(ctx, sc, svc)
			},
		},

		// ── Supply chain (category b, Tekton ingest → WORM 40-43) ────
		{
			ID: "supply-sbom", Name: "Build artifact: SBOM", Category: catSupplyChn, NeedsM2M: true,
			Desc:     "POST an SBOM task payload for a synthetic pipeline run.",
			Expected: "Build-artifact row created; WORM BuildArtifactSbom appended.",
			KomutaUI: "Security Center → Tedarik Zinciri / build-artifacts: row for the pipeline run + WORM entry in Denetim Kaydı.",
			run: func(ctx context.Context) any {
				return ingestTokens.ingestSbom(ctx, pipelineRun, imageRef, "s3://komuta-sbom/"+pipelineRun+".json")
			},
		},
		{
			ID: "supply-scan-critical", Name: "Build artifact: scan (critical CVEs)", Category: catSupplyChn, NeedsM2M: true,
			Desc:     "POST a scan result with 2 critical / 5 high CVEs.",
			Expected: "Scan attached to the artifact row; high/critical counts surface; WORM BuildArtifactScanned.",
			KomutaUI: "Security Center → Tedarik Zinciri: artifact shows Critical=2 High=5; finding/risk reflects it.",
			run: func(ctx context.Context) any {
				return ingestTokens.ingestScan(ctx, pipelineRun, imageRef, 2, 5, 11, 23)
			},
		},
		{
			ID: "supply-sign", Name: "Build artifact: signature", Category: catSupplyChn, NeedsM2M: true,
			Desc:     "POST a Sigstore/Rekor signature record.",
			Expected: "Artifact marked signed; WORM BuildArtifactSigned.",
			KomutaUI: "Security Center → Tedarik Zinciri: artifact shows Signed + Rekor uuid.",
			run: func(ctx context.Context) any {
				return ingestTokens.ingestSignature(ctx, pipelineRun, imageRef)
			},
		},
		{
			ID: "supply-fail", Name: "Build artifact: failure", Category: catSupplyChn, NeedsM2M: true,
			Desc:     "POST a build-failure record for a different pipeline run.",
			Expected: "Failure recorded; WORM BuildArtifactFailed.",
			KomutaUI: "Security Center → Tedarik Zinciri: failed build row; Denetim Kaydı WORM entry.",
			run: func(ctx context.Context) any {
				return ingestTokens.ingestBuildFailure(ctx,
					"komuta-test-app-"+newUUID()[:8], imageRef, "trivy gate failed: 3 critical CVEs")
			},
		},
	}

	// Stamp the runtime-engine owner onto every scenario from the
	// central table so the console can group/badge by Tetragon vs
	// KubeArmor without touching any catalogue literal.
	assignEngines()
}

func secNative(id, name, desc, expected, ui string, fn func() triggerOutcome) scenario {
	return scenario{
		ID: id, Name: name, Category: catSecNative,
		Desc: desc, Expected: expected, KomutaUI: ui,
		run: nativeRun(fn),
	}
}

func synthRuntime(source, evtType string, sev int, svc, binary, args string) runtimeRecord {
	return runtimeRecord{
		EventTime: now(), Source: source, EventType: evtType, Severity: sev,
		ServiceID: svc, NodeName: "komuta-test-node", PodName: hostname(),
		ContainerName: "komuta-test-app", BinaryPath: binary, Args: args,
		EvidenceJSON: fmt.Sprintf(`{"synthetic":true,"source":%q,"type":%q}`, source, evtType),
	}
}

func hostname() string {
	h, _ := os.Hostname()
	if h == "" {
		return "komuta-test-app"
	}
	return h
}

func port() string {
	p := os.Getenv("PORT")
	if p == "" {
		return "8080"
	}
	return p
}

func startTrafficGeneratorIfIdle() {
	if !trafficRunning() {
		startTrafficGenerator(trafficCfg{RPS: 40}, port())
	}
}

func trafficRunning() bool {
	trafficState.mu.Lock()
	defer trafficState.mu.Unlock()
	return trafficState.cancel != nil
}
