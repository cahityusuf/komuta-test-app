package main

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Security violation triggers — opt-in, never fired automatically. Each
// handler does ONE specific syscall pattern that a tightened KubeArmor
// (or AppArmor) policy would flag. The handler always returns 200 with
// a short verdict so the UI can show "policy enforced (denied)" vs
// "policy not configured (allowed)" — both outcomes are useful test
// signal.
//
// Operator note: these run inside the container as the app user. They
// do NOT escalate privileges, mount filesystems, or attempt cluster-
// wide damage. They only attempt actions that a hardened tenant
// workload should not be able to perform.

func registerSecurityRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /control/security/exec-shell", secExecShell)
	mux.HandleFunc("POST /control/security/read-secret", secReadSecret)
	mux.HandleFunc("POST /control/security/install-tool", secInstallTool)
	mux.HandleFunc("POST /control/security/file-tamper", secFileTamper)
	mux.HandleFunc("POST /control/security/network-egress", secNetworkEgress)
}

// secExecShell tries to spawn a shell — the most common KubeArmor
// process-block pattern. Whether it works depends on the policy.
func secExecShell(w http.ResponseWriter, _ *http.Request) {
	out, err := exec.Command("sh", "-c", "id; uname -a").CombinedOutput()
	respondSecurity(w, "exec-shell", out, err)
}

// secReadSecret tries to read /etc/shadow — a canonical sensitive-file
// access. KubeArmor file rules typically deny this from app pods.
func secReadSecret(w http.ResponseWriter, _ *http.Request) {
	data, err := os.ReadFile("/etc/shadow")
	respondSecurity(w, "read-secret:/etc/shadow", data, err)
}

// secInstallTool reaches for the package manager — Alpine first, then
// Debian, since the binary may run on either base image. Either should
// be denied on a hardened workload.
func secInstallTool(w http.ResponseWriter, _ *http.Request) {
	for _, candidate := range []string{"apk", "apt-get", "dnf", "yum"} {
		if _, err := exec.LookPath(candidate); err != nil {
			continue
		}
		out, err := exec.Command(candidate, "--help").CombinedOutput()
		respondSecurity(w, "install-tool:"+candidate, out, err)
		return
	}
	respondSecurity(w, "install-tool", []byte("no package manager found in PATH"), nil)
}

// secFileTamper tries to overwrite /etc/passwd. Most policies deny
// writes outside /tmp.
func secFileTamper(w http.ResponseWriter, _ *http.Request) {
	err := os.WriteFile("/etc/passwd.injected", []byte("# komuta-test-app tamper attempt\n"), 0o644)
	if err != nil {
		respondSecurity(w, "file-tamper:/etc/passwd.injected", nil, err)
		return
	}
	// Best effort cleanup so re-running the test doesn't leave artifacts.
	_ = os.Remove("/etc/passwd.injected")
	respondSecurity(w, "file-tamper:/etc/passwd.injected", []byte("write succeeded — POLICY NOT ENFORCED"), nil)
}

// secNetworkEgress attempts to dial a host outside any expected
// allow-list. KubeArmor (or Cilium NetworkPolicy) should drop it.
func secNetworkEgress(w http.ResponseWriter, _ *http.Request) {
	target := "http://example.com"
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(target)
	if err != nil {
		respondSecurity(w, "network-egress:"+target, nil, err)
		return
	}
	defer resp.Body.Close()
	respondSecurity(w, "network-egress:"+target,
		[]byte(fmt.Sprintf("HTTP %d — POLICY NOT ENFORCED", resp.StatusCode)), nil)
}

// respondSecurity always returns 200 (the trigger ran), with a JSON
// body that describes whether the underlying action succeeded or was
// denied. UI shows the trigger result so an operator can confirm the
// KubeArmor policy is doing its job.
func respondSecurity(w http.ResponseWriter, action string, output []byte, err error) {
	verdict := "allowed"
	if err != nil {
		verdict = "denied"
	}
	out := strings.TrimSpace(string(output))
	if len(out) > 400 {
		out = out[:400] + "…"
	}
	body := map[string]any{
		"action":  action,
		"verdict": verdict,
		"output":  out,
	}
	if err != nil {
		body["error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, body)
}
