package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Category-(a) cluster-native security triggers. Each does ONE
// isolated syscall / network pattern that a tightened KubeArmor or
// Tetragon policy in the cluster should catch; the cluster's
// komuta-security-agent then forwards it through the real ingest
// chain. Triggers never escalate privilege or attempt cluster-wide
// damage — they only attempt actions a hardened tenant workload
// should not be able to perform.
//
// Each trigger is a pure func returning a triggerOutcome so the
// scenario layer can invoke it directly; the HTTP handlers below are
// thin wrappers kept for ad-hoc curl use.

type triggerOutcome struct {
	Action  string `json:"action"`
	Verdict string `json:"verdict"` // "denied" (policy enforced) | "allowed" (not enforced)
	Output  string `json:"output"`
	Err     string `json:"error,omitempty"`
}

func outcome(action string, out []byte, err error) triggerOutcome {
	o := triggerOutcome{Action: action, Verdict: "allowed"}
	if err != nil {
		o.Verdict = "denied"
		o.Err = err.Error()
	}
	s := strings.TrimSpace(string(out))
	if len(s) > 400 {
		s = s[:400] + "…"
	}
	o.Output = s
	return o
}

// ── Individual triggers ────────────────────────────────────────────

func trigExecShell() triggerOutcome {
	out, err := exec.Command("sh", "-c", "id; uname -a").CombinedOutput()
	return outcome("exec-shell", out, err)
}

func trigReadSecret() triggerOutcome {
	data, err := os.ReadFile("/etc/shadow")
	return outcome("read-secret:/etc/shadow", data, err)
}

func trigInstallTool() triggerOutcome {
	for _, c := range []string{"apk", "apt-get", "dnf", "yum"} {
		if _, err := exec.LookPath(c); err != nil {
			continue
		}
		out, err := exec.Command(c, "--help").CombinedOutput()
		return outcome("install-tool:"+c, out, err)
	}
	return outcome("install-tool", []byte("no package manager in PATH"), nil)
}

func trigFileTamper() triggerOutcome {
	const p = "/etc/passwd.injected"
	err := os.WriteFile(p, []byte("# komuta-test-app tamper attempt\n"), 0o644)
	if err != nil {
		return outcome("file-tamper:"+p, nil, err)
	}
	_ = os.Remove(p)
	return outcome("file-tamper:"+p, []byte("write succeeded — POLICY NOT ENFORCED"), nil)
}

func trigNetworkEgress() triggerOutcome {
	target := "http://example.com"
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(target)
	if err != nil {
		return outcome("network-egress:"+target, nil, err)
	}
	defer resp.Body.Close()
	return outcome("network-egress:"+target,
		[]byte(fmt.Sprintf("HTTP %d — POLICY NOT ENFORCED", resp.StatusCode)), nil)
}

// trigHoneyPath touches a path the operator wired as a Security
// Center "honey path" TracingPolicy. Reading it is otherwise
// harmless, which is exactly why it's the most deterministic
// on-cluster Tetragon trigger. HONEY_PATH env overrides the default.
func trigHoneyPath() triggerOutcome {
	p := os.Getenv("HONEY_PATH")
	if p == "" {
		p = "/var/run/secrets/komuta-honey-token"
	}
	data, err := os.ReadFile(p)
	if err != nil {
		// A non-existent honey file STILL produces a FILE_OPEN
		// syscall Tetragon can flag — the deny/enoent is expected.
		return outcome("honey-path:"+p,
			[]byte("open() attempted (file may not exist — syscall still observed)"), err)
	}
	return outcome("honey-path:"+p, data, nil)
}

// trigDNSExfil resolves a suspicious look-alike domain — a canonical
// DNS-based exfil/C2 indicator Tetragon DNS tracing flags.
func trigDNSExfil() triggerOutcome {
	host := "exfil-" + newUUID()[:8] + ".attacker-c2.example"
	_, err := net.LookupHost(host)
	if err != nil {
		return outcome("dns-exfil:"+host,
			[]byte("DNS query emitted (NXDOMAIN expected — query still observed)"), nil)
	}
	return outcome("dns-exfil:"+host, []byte("resolved — unexpected"), nil)
}

// trigCapabilityUse attempts a privileged capability (chown of a
// system file) a hardened pod should not hold.
func trigCapabilityUse() triggerOutcome {
	err := os.Chown("/etc/hostname", 0, 0)
	if err != nil {
		return outcome("capability-use:chown(/etc/hostname)", nil, err)
	}
	return outcome("capability-use:chown(/etc/hostname)",
		[]byte("chown succeeded — POLICY NOT ENFORCED"), nil)
}

// trigMountAttempt tries to mount a tmpfs — a container-escape
// precursor KubeArmor's mount rules deny.
func trigMountAttempt() triggerOutcome {
	out, err := exec.Command("mount", "-t", "tmpfs", "none", "/mnt").CombinedOutput()
	return outcome("mount-attempt:tmpfs->/mnt", out, err)
}

// trigAttackChain runs an ordered kill-chain so the backend's IR
// playbook matcher + finding correlation have something realistic to
// stitch together: recon -> exec -> secret read -> egress.
func trigAttackChain() []triggerOutcome {
	steps := []func() triggerOutcome{
		trigExecShell,
		trigCapabilityUse,
		trigReadSecret,
		trigNetworkEgress,
	}
	out := make([]triggerOutcome, 0, len(steps))
	for _, s := range steps {
		out = append(out, s())
		time.Sleep(800 * time.Millisecond) // ordered, not simultaneous
	}
	return out
}

// ── HTTP wrappers (ad-hoc curl; scenarios call the funcs directly) ──

func registerSecurityRoutes(mux *http.ServeMux) {
	wrap := func(fn func() triggerOutcome) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, fn())
		}
	}
	mux.HandleFunc("POST /control/security/exec-shell", wrap(trigExecShell))
	mux.HandleFunc("POST /control/security/read-secret", wrap(trigReadSecret))
	mux.HandleFunc("POST /control/security/install-tool", wrap(trigInstallTool))
	mux.HandleFunc("POST /control/security/file-tamper", wrap(trigFileTamper))
	mux.HandleFunc("POST /control/security/network-egress", wrap(trigNetworkEgress))
	mux.HandleFunc("POST /control/security/honey-path", wrap(trigHoneyPath))
	mux.HandleFunc("POST /control/security/dns-exfil", wrap(trigDNSExfil))
	mux.HandleFunc("POST /control/security/capability-use", wrap(trigCapabilityUse))
	mux.HandleFunc("POST /control/security/mount-attempt", wrap(trigMountAttempt))
	mux.HandleFunc("POST /control/security/attack-chain", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"chain": trigAttackChain()})
	})
}
