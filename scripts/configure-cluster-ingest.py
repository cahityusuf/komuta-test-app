#!/usr/bin/env python3
"""Bind a host diagnostic harness to agent-stack/Tekton credentials without copying them.

Run after provisioning the security agent and Tekton stack. Re-running reconciles
identical named RBAC resources; token refresh reads the current credential pair.
Example: configure-cluster-ingest.py --kubeconfig FILE --namespace NS --workload rollout/komuta-test-app
Keep KOMUTA_INGEST_CREDENTIAL_SOURCE=kubernetes and the generated non-secret settings
in the service's deployment configuration if it is subsequently managed by GitOps.
"""
import argparse
import base64
import hashlib
import json
import subprocess
import uuid
from urllib.parse import urlsplit


def binding_resources(namespace, service_account):
    result = []
    for source_namespace, secret_name in [
        ("devopszon-security-agent", "komuta-security-agent-oidc"),
        ("komuta-pipelines", "pipeline-deploy-client"),
    ]:
        name = "test-ingest-" + hashlib.sha256((namespace + "/" + service_account).encode()).hexdigest()[:20]
        result.extend([
            {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
             "metadata": {"namespace": source_namespace, "name": name},
             "rules": [{"apiGroups": [""], "resources": ["secrets"],
                        "resourceNames": [secret_name], "verbs": ["get"]}]},
            {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
             "metadata": {"namespace": source_namespace, "name": name},
             "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name},
             "subjects": [{"kind": "ServiceAccount", "namespace": namespace, "name": service_account}]},
        ])
    return {"apiVersion": "v1", "kind": "List", "items": result}


def run_kubectl(kubectl, arguments, payload=None):
    # API validation errors can echo an entire patch, including unrelated env
    # secrets retained from the workload. Never forward raw kubectl output.
    try:
        result = subprocess.run(kubectl + arguments, input=payload, text=True,
                                capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        raise SystemExit("Kubernetes operation could not complete; command output suppressed.") from None
    if result.returncode:
        raise SystemExit("Kubernetes " + arguments[0] + " failed (exit " + str(result.returncode) +
                         "); command output suppressed to protect credentials.")
    return result.stdout


def select_container(spec, requested, workload_name):
    containers = spec.get("containers", [])
    selected = requested or workload_name
    matches = [index for index, container in enumerate(containers) if container.get("name") == selected]
    if len(matches) == 1:
        return matches[0]
    if requested is None and len(containers) == 1:
        return 0
    raise SystemExit("Cannot identify the application container; specify --container explicitly.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kubeconfig", required=True)
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--workload", required=True, help="deployment/NAME or rollout/NAME")
    parser.add_argument("--container", help="Application container name (defaults to the workload name or its only container)")
    parser.add_argument("--dry-run", action="store_true", help="Validate resources against the API server without changing them")
    args = parser.parse_args()
    kubectl = ["kubectl", "--kubeconfig", args.kubeconfig, "--request-timeout=30s"]

    def get(resource, namespace):
        return json.loads(run_kubectl(kubectl, ["get", resource, "-n", namespace, "-o", "json"]))

    workload = get(args.workload, args.namespace)
    spec = workload["spec"]["template"]["spec"]
    container_index = select_container(spec, args.container, workload["metadata"]["name"])
    account = spec.get("serviceAccountName", "default")
    service_id = workload["metadata"].get("labels", {}).get("komuta.app/service-id")
    if not service_id:
        raise SystemExit("Workload must carry the Komuta service ID label.")
    uuid.UUID(service_id)
    if spec.get("automountServiceAccountToken") is False:
        raise SystemExit("The harness needs its projected ServiceAccount token for live credentials.")
    if not account or account == "default":
        raise SystemExit("Use a dedicated harness ServiceAccount before granting diagnostic credentials.")
    runner_spec = get("deployment/komuta-drill-runner", "devopszon-security-agent")["spec"]["template"]["spec"]
    runner = runner_spec["containers"][select_container(runner_spec, None, "drill-runner")]
    settings = {}
    for source in runner.get("envFrom", []):
        if "configMapRef" in source:
            settings.update(get("configmap/" + source["configMapRef"]["name"], "devopszon-security-agent").get("data", {}))
    for item in runner.get("env", []):
        if "value" in item:
            settings[item["name"]] = item["value"]
    # Secrets stay in memory and are never copied into a manifest, file or output.
    security = get("secret/komuta-security-agent-oidc", "devopszon-security-agent")["data"]
    get("secret/pipeline-deploy-client", "komuta-pipelines")  # fail before any mutation if prerequisite is absent
    cluster = base64.b64decode(security["CLUSTER_ID"]).decode()
    token_url = settings["OIDC_TOKEN_URL"]
    if not token_url.endswith("/connect/token") or urlsplit(token_url).scheme != "https":
        raise SystemExit("Runner must have an HTTPS OIDC token endpoint.")
    desired = {
        "KOMUTA_INGEST_CREDENTIAL_SOURCE": "kubernetes",
        "KOMUTA_AUTH_URL": token_url.removesuffix("/connect/token"),
        "KOMUTA_API_BASE": settings["KOMUTA_API_URL"],
        "KOMUTA_CLUSTER_ID": cluster,
        "KOMUTA_SERVICE_ID": service_id,
        "KOMUTA_SCOPE": "DevOpsZon devopszon-deploy-sync",
        "KOMUTA_GATEWAY_SCOPE": "devopszon-security-ingest",
        "KOMUTA_GATEWAY_BASE": "http://komuta-telemetry-gateway.komuta-telemetry.svc.cluster.local",
    }
    mode = ["--dry-run=server"] if args.dry_run else []
    obsolete = {"KOMUTA_CLIENT_ID", "KOMUTA_CLIENT_SECRET", "KOMUTA_GATEWAY_CLIENT_ID", "KOMUTA_GATEWAY_CLIENT_SECRET"}
    container = spec["containers"][container_index]
    env = [e for e in container.get("env", []) if e["name"] not in desired and e["name"] not in obsolete]
    env.extend({"name": k, "value": v} for k, v in desired.items())
    patch = [{"op": "test", "path": "/metadata/resourceVersion", "value": workload["metadata"]["resourceVersion"]}, {"op": "add", "path": "/spec/template/spec/containers/" + str(container_index) + "/env", "value": env}]
    patch_args = ["patch", args.workload, "-n", args.namespace, "--type=json", "--patch-file=/dev/stdin"]
    # Reject invalid/unauthorized patches before granting credential access.
    run_kubectl(kubectl, patch_args + ["--dry-run=server"], json.dumps(patch))
    run_kubectl(kubectl, ["apply", "-f", "-"] + mode, json.dumps(binding_resources(args.namespace, account)))
    if not args.dry_run:
        run_kubectl(kubectl, patch_args, json.dumps(patch))
    print(("Validated" if args.dry_run else "Configured") + " live credential sources; no client secrets were copied. Reconcile these non-secret settings in GitOps when applicable.")


if __name__ == "__main__":
    main()
