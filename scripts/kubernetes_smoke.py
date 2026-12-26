"""Actual Kubernetes admission positive/negative controls and staging HTTP validation."""
import argparse
import http.client
import json
from pathlib import Path
import subprocess
import tempfile
import time

from scripts.image_gate import read_json, require
from scripts.kubernetes_gate import DENIAL, NAMESPACE, admission, container, namespace, pod_spec, render
from scripts.registry_gate import DIGEST, REGISTRY

KUBE = ["kubectl", "--context", "kind-cg-staging"]


def kubectl(*args, obj=None, check=True, timeout=60):
    return subprocess.run(KUBE + list(args), input=json.dumps(obj) if obj is not None else None,
                          text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          check=check, timeout=timeout)


def probe(ref, name="cg-admission-probe"):
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": NAMESPACE},
            "spec": pod_spec(ref)}


def denied(obj):
    result = kubectl("create", "--dry-run=server", "-f", "-", obj=obj, check=False)
    return result.returncode != 0 and DENIAL in result.stderr


def verify_policy(ref):
    wrong = REGISTRY + "@" + "sha256:" + ("f" if not ref.endswith("f"*64) else "e")*64
    tagged = REGISTRY + ":sha-test"
    bad = probe(tagged)
    # Admission policy is asynchronously initialized; require its specific denial, not another error.
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline and not denied(bad):
        time.sleep(2)
    require(denied(bad), "admission did not reject mutable tag")
    require(denied(probe(wrong)), "admission did not reject unauthorized digest")
    bad_init = probe(ref)
    bad_init["spec"]["initContainers"] = [container("init", wrong)]
    require(denied(bad_init), "admission did not reject unauthorized init container")
    good = kubectl("create", "--dry-run=server", "-f", "-", obj=probe(ref), check=False)
    require(good.returncode == 0, "approved digest refused: " + good.stderr[:600])
    print("ADMISSION: approved digest allowed; tag, unknown digest and init-container bypass denied")


def apply_policy(directory, ref):
    kubectl("apply", "-f", str(directory / "namespace.json"))
    kubectl("apply", "-f", str(directory / "admission.json"))
    verify_policy(ref)


def verify_running_pod(pod, ref, record):
    """Check exact requested digest and resolved runtime identity independently."""
    require(record.get("registry_ref") == ref and ref.startswith(REGISTRY+"@")
            and DIGEST.fullmatch(ref.split("@")[-1]), "runtime reference differs from verified release")
    config_id = record.get("image_id", "")
    require(isinstance(config_id, str) and DIGEST.fullmatch(config_id), "invalid verified config identity")
    containers = pod["spec"]["containers"]
    statuses = pod["status"]["containerStatuses"]
    names = {"api", "worker"}
    require(len(containers) == len(statuses) == 2
            and {c["name"] for c in containers} == {s["name"] for s in statuses} == names
            and all(c["image"] == ref for c in containers), "pod specification differs from approved workload")
    require(all(s.get("ready") is True and "running" in s.get("state", {}) for s in statuses),
            "staging containers not ready and running")
    # ContainerStatus.image is runtime-resolved display metadata, not necessarily
    # identical to PodSpec.image. Require the exact cryptographic imageID instead.
    permitted_ids = {ref, ref.split("@")[-1], config_id, REGISTRY+"@"+config_id}
    for status in statuses:
        identity = status.get("imageID", "")
        for prefix in ("docker-pullable://", "containerd://", "docker://"):
            if identity.startswith(prefix):
                identity = identity.removeprefix(prefix)
                break
        require(identity in permitted_ids, "runtime-reported image identity differs from approved manifest/config")
    return True


def deployment(directory, ref, token_path):
    kubectl("apply", "-f", str(directory / "workload.json"))
    result = kubectl("-n", NAMESPACE, "rollout", "status", "deployment/chainguard", "--timeout=180s",
                     check=False, timeout=200)
    if result.returncode:
        # Pod events are sanitized Kubernetes scheduling/pull evidence, never secrets.
        print(kubectl("-n", NAMESPACE, "get", "pods", "-o", "wide", check=False).stdout)
        print(kubectl("-n", NAMESPACE, "get", "events", "--sort-by=.lastTimestamp", check=False).stdout[-6000:])
        raise RuntimeError("staging rollout failed")
    objects = json.loads(kubectl("-n", NAMESPACE, "get", "pods", "-l", "app.kubernetes.io/name=chainguard", "-o", "json").stdout)
    require(len(objects["items"]) == 1, "unexpected staging pod count")
    pod = objects["items"][0]
    record = read_json(directory / "registry-release.json")
    verify_running_pod(pod, ref, record)
    # Verify subresource bypass is actually rejected on the running pod.
    patch = {"spec": {"ephemeralContainers": [{
        "name": "unauthorized-debug", "image": REGISTRY + ":sha-test",
        "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                            "capabilities": {"drop": ["ALL"]}},
    }]}}
    reject = kubectl("-n", NAMESPACE, "patch", "pod", pod["metadata"]["name"],
                     "--subresource=ephemeralcontainers", "--type=merge", "--dry-run=server",
                     "-p", json.dumps(patch), check=False)
    require(reject.returncode != 0 and DENIAL in reject.stderr, "ephemeral-container bypass was not rejected by policy")
    print("ADMISSION: unauthorized ephemeral-container denied")
    # Port-forward is local to this isolated CI runner; service is ClusterIP only.
    with subprocess.Popen(KUBE + ["-n", NAMESPACE, "port-forward", "--address", "127.0.0.1",
                                  "service/chainguard", "18001:8000"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as proc:
        try:
            token = token_path.read_text().strip()
            deadline = time.monotonic()+30
            while time.monotonic() < deadline:
                try:
                    connection = http.client.HTTPConnection("127.0.0.1", 18001, timeout=3)
                    connection.request("GET", "/healthz", headers={"Host": "localhost"})
                    response = connection.getresponse()
                    health = json.loads(response.read())
                    require(response.status == 200 and health == {"status": "ok"}, "health check failed")
                    connection.close()
                    break
                except (OSError, http.client.HTTPException):
                    time.sleep(1)
            else:
                raise RuntimeError("staging HTTP connection timed out")
            for headers, status in (({"Host": "localhost"}, 401),
                                    ({"Host": "localhost", "Authorization": "Bearer "+token}, 200)):
                connection = http.client.HTTPConnection("127.0.0.1", 18001, timeout=3)
                connection.request("GET", "/api/jobs", headers=headers)
                response = connection.getresponse()
                body = response.read()
                require(response.status == status, "staging authentication check failed")
                if status == 200:
                    require(isinstance(json.loads(body).get("jobs"), list), "staging API incomplete")
                connection.close()
            print("DEPLOYMENT: exact private registry digest, both containers ready, real health/authentication passed")
        finally:
            proc.terminate()
            proc.wait(timeout=10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy-only", action="store_true")
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--ref")
    parser.add_argument("--token-file", type=Path)
    args = parser.parse_args()
    if args.policy_only:
        # Negative/positive admission test fixture; never creates a running pod.
        ref = REGISTRY+"@sha256:"+"a"*64
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            render(ref, directory)
            apply_policy(directory, ref)
    else:
        require(args.bundle and args.ref and args.token_file, "verified staging bundle and token required")
        apply_policy(args.bundle, args.ref)
        deployment(args.bundle, args.ref, args.token_file)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
