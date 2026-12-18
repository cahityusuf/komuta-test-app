import base64
import contextlib
import importlib.util
import io
import json
import pathlib
import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("installer", pathlib.Path(__file__).with_name("configure-cluster-ingest.py"))
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


class BindingTests(unittest.TestCase):
    def test_reinstall_keeps_named_resources_and_only_gets_the_two_required_secrets(self):
        first = installer.binding_resources("harness-ns", "harness")
        self.assertEqual(first, installer.binding_resources("harness-ns", "harness"))
        roles = [r for r in first["items"] if r["kind"] == "Role"]
        self.assertEqual(2, len(roles))
        self.assertEqual({"komuta-security-agent-oidc", "pipeline-deploy-client"},
                         {r["rules"][0]["resourceNames"][0] for r in roles})
        for role in roles:
            self.assertEqual(["get"], role["rules"][0]["verbs"])
            self.assertEqual(["secrets"], role["rules"][0]["resources"])
        for binding in [r for r in first["items"] if r["kind"] == "RoleBinding"]:
            self.assertEqual([{"kind": "ServiceAccount", "namespace": "harness-ns", "name": "harness"}], binding["subjects"])


class InstallationTests(unittest.TestCase):
    def setUp(self):
        self.workload = {"metadata": {"name": "harness", "resourceVersion": "1", "labels": {"komuta.app/service-id": "11111111-2222-3333-4444-555555555555"}},
                         "spec": {"template": {"spec": {"serviceAccountName": "harness", "containers": [{"name": "harness", "env": [
                             {"name": "KEEP", "value": "untouched"}, {"name": "KOMUTA_CLIENT_SECRET", "value": "stale-copy"}]}]}}}}
        self.runner = {"spec": {"template": {"spec": {"containers": [{"name": "drill-runner", "env": [
            {"name": "OIDC_TOKEN_URL", "value": "https://auth.example/connect/token"},
            {"name": "KOMUTA_API_URL", "value": "https://api.example"}]}]}}}}
        self.secret = {"data": {"CLUSTER_ID": base64.b64encode(b"22222222-2222-3333-4444-555555555555").decode(),
                                "OIDC_CLIENT_SECRET": base64.b64encode(b"never-publish").decode()}}
        self.writes = []
        self.reject_patch = False

    def run_command(self, command, input=None, **kwargs):
        if "get" in command:
            resource = command[command.index("get") + 1]
            value = self.runner if resource == "deployment/komuta-drill-runner" else self.secret if resource.startswith("secret/") else self.workload
            return SimpleNamespace(returncode=0, stdout=json.dumps(value), stderr="")
        self.writes.append((command, input))
        if "patch" in command:
            if self.reject_patch:
                return SimpleNamespace(returncode=1, stdout="sensitive-stdout", stderr="sensitive-patch-value")
            if "--dry-run=server" not in command:
                change = json.loads(input)[1]
                index = int(change["path"].split("/")[-2])
                self.workload["spec"]["template"]["spec"]["containers"][index]["env"] = change["value"]
        return SimpleNamespace(returncode=0, stdout="applied", stderr="")

    def install(self, *extra):
        with patch("sys.argv", ["setup", "--kubeconfig", "config", "--namespace", "harness-ns", "--workload", "rollout/harness", *extra]), \
             patch.object(installer.subprocess, "run", side_effect=self.run_command):
            installer.main()

    def test_two_installs_preserve_other_env_and_never_publish_credentials(self):
        self.install()
        first = json.dumps(self.workload)
        self.install()
        self.assertEqual(first, json.dumps(self.workload))
        self.assertIn({"name": "KEEP", "value": "untouched"}, self.workload["spec"]["template"]["spec"]["containers"][0]["env"])
        for _, body in self.writes:
            self.assertNotIn("never-publish", body)
            self.assertNotIn("stale-copy", body)
            self.assertNotIn("KOMUTA_CLIENT_SECRET", body)

    def test_injected_sidecars_do_not_receive_application_configuration(self):
        sidecar = {"name": "mesh-proxy", "env": [{"name": "KEEP", "value": "proxy"}]}
        self.workload["spec"]["template"]["spec"]["containers"].insert(0, sidecar.copy())
        self.runner["spec"]["template"]["spec"]["containers"].insert(0, {"name": "mesh-proxy"})
        self.install()
        containers = self.workload["spec"]["template"]["spec"]["containers"]
        self.assertEqual(sidecar, containers[0])
        self.assertIn({"name": "KOMUTA_INGEST_CREDENTIAL_SOURCE", "value": "kubernetes"}, containers[1]["env"])

    def test_ambiguous_container_fails_before_any_write(self):
        self.workload["spec"]["template"]["spec"]["containers"] = [{"name": "one"}, {"name": "two"}]
        with self.assertRaisesRegex(SystemExit, "--container"):
            self.install()
        self.assertEqual([], self.writes)
        self.install("--container", "two")
        self.assertNotIn("env", self.workload["spec"]["template"]["spec"]["containers"][0])

    def test_rejected_patch_never_grants_rbac_or_prints_sensitive_output(self):
        self.reject_patch = True
        captured = io.StringIO()
        with contextlib.redirect_stdout(captured), contextlib.redirect_stderr(captured):
            with self.assertRaises(SystemExit) as error:
                self.install()
        self.assertNotIn("sensitive", str(error.exception) + captured.getvalue())
        self.assertTrue(all("apply" not in command for command, _ in self.writes))

    def test_dry_run_never_mutates_the_workload_or_rbac(self):
        before = json.dumps(self.workload)
        self.install("--dry-run")
        self.assertEqual(before, json.dumps(self.workload))
        self.assertTrue(all("--dry-run=server" in command for command, _ in self.writes))

    def test_timeout_output_is_also_redacted(self):
        with patch.object(installer.subprocess, "run", side_effect=subprocess.TimeoutExpired("kubectl", 60, output="sensitive-value")):
            with self.assertRaises(SystemExit) as error:
                installer.run_kubectl(["kubectl"], ["patch"])
        self.assertNotIn("sensitive", str(error.exception))


if __name__ == "__main__":
    unittest.main()
