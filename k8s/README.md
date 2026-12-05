# Kubernetes Job sandbox: local setup

ScopeGuard analyses backend code and uploaded archives in short-lived Kubernetes Jobs
(`src/scopeguard/k8s.py`). Without a usable cluster everything still works: scans run in the
Python process sandbox, automatically (`.env` is never changed; there is no setting to refuse instead).

A cluster is only used after an **isolation probe** proves that sandbox pods cannot open any
connection (Kubernetes API, internet). The network plugin must therefore enforce
NetworkPolicy. kind's default plugin does not do that reliably, so use Calico.

## Automatic setup

With Docker running and the kind CLI installed (`winget install Kubernetes.kind`), `uv run pentest-agent`
does all of the steps below on start-up when the cluster is missing (`K8S_AUTO_CREATE_CLUSTER=true`, the
default): it creates the cluster, installs the pinned Calico after a SHA-256 check, applies `sandbox.yaml`
and runs the isolation probe. The first run takes a few minutes; the console starts with the Python
sandbox meanwhile and switches to Kubernetes Jobs by itself. Same by hand:
`uv run python -m scopeguard.k8s --bootstrap --create`.

## Installed with pip

The manifests ship inside the package, so the automatic setup above works the same from a pip
install (`pentest-agent` uses the bundled `sandbox.yaml` and `kind-calico.yaml`). Find them with
`scopeguard-files list`, or copy them out with `scopeguard-files export DIR`. In the commands below,
use the bundled paths instead of `k8s/...`:

```bash
kind create cluster --name scopeguard --config "$(scopeguard-files path k8s/kind-calico.yaml)"
kubectl apply -f "$(scopeguard-files path k8s/sandbox.yaml)"
python -m scopeguard.k8s --bootstrap --create     --manifests "$(scopeguard-files path k8s/sandbox.yaml)"     --kind-config "$(scopeguard-files path k8s/kind-calico.yaml)"
```

(PowerShell: `kubectl apply -f (scopeguard-files path k8s/sandbox.yaml)`.)

### No Kubernetes, Docker or kind at all

Nothing to set up. With no `kubectl` on PATH the agent picks the Python process sandbox at start-up
(in memory, `.env` untouched): code checks and uploads run there, with no network, a read-only
source copy and a memory cap. Set `SANDBOX_BACKEND=process` to skip the Kubernetes start-up wait when
`kubectl` is installed but you don't want the cluster. Checked from a pip install with `kubectl`,
`docker` and `kind` removed from PATH and no LLM key: the demo website scan and a code-only scan
both complete in the process sandbox.

## Manual setup (Windows, macOS or Linux, with Docker running)

```bash
# 1. kind and kubectl (Windows: winget install Kubernetes.kind; kubectl ships with Docker Desktop)
# 2. Cluster without the default network plugin
kind create cluster --name scopeguard --config k8s/kind-calico.yaml
# 3. Calico (pinned version; the node is NotReady until this is running)
curl -fsSL -o calico-v3.29.1.yaml https://raw.githubusercontent.com/projectcalico/calico/v3.29.1/manifests/calico.yaml
# optional integrity check: sha256 ef325a26cb4e0a2d386d0e512c0cf4fd0fa935ac25777b41b0d3737153025a1c
kubectl apply -f calico-v3.29.1.yaml
kubectl -n kube-system rollout status daemonset/calico-node --timeout=420s
# 4. Sandbox namespace, deny-all NetworkPolicy, quota, RBAC + analyzer ConfigMap + isolation probe
uv run python scripts/system_check.py --bootstrap
```

The system check should end with `kubernetes sandbox PASS ... isolation verified` and
`where code scans run: Kubernetes Jobs`.

## Every day

`uv run pentest-agent` brings the sandbox up before the console opens: it starts the stopped
kind node (`K8S_KIND_CLUSTER=scopeguard`), applies `k8s/sandbox.yaml` if the namespace is
missing, ships the analyzer and runs the probe (at most `K8S_STARTUP_WAIT_SECONDS`). The start-up
banner's **Code sandbox** line says where scans run. By hand: `uv run python -m scopeguard.k8s --bootstrap`.

Two things the bring-up repairs on its own:
- **A new API port after a restart.** Docker gives a restarted kind node a new random host port
  for its API server (`docker port scopeguard-control-plane` shows it), while `~/.kube/config`
  keeps the old one, so the API looks unreachable. The bring-up points the kubeconfig entry
  `kind-scopeguard` (and only that one) at the published loopback port.
- **A half-made node.** A `kind create` cut short (Ctrl+C, the server stopping) can leave a node
  container that runs but was never initialised (no `/var/lib/kubelet/config.yaml`): it can never
  serve. The bring-up says so at once instead of waiting `K8S_STARTUP_WAIT_SECONDS`, and with
  `K8S_AUTO_CREATE_CLUSTER=true` deletes it (`kind delete cluster --name scopeguard`) and creates
  the cluster again. By hand: `kind delete cluster --name scopeguard`, then start the server.

**Ctrl+C closes it again, at once** (`k8s.shutdown`, from the server's lifespan): every `kubectl` / `kind` /
`docker` command still running is ended (they run in their own process group, so Ctrl+C no longer cuts a
`kind create` half way: the server ends it and deletes the half-made cluster), no new one starts, this
server's sandbox Jobs and pods are deleted (`--grace-period=0`), and with `K8S_STOP_NODE_ON_EXIT=true`
(default) the kind node is stopped (`docker stop`) unless another ScopeGuard server on this machine still
uses it (marker files in `~/.cache/scopeguard/k8s-users/`). The log says what happened: "Kubernetes sandbox
closed: N command(s) stopped, N Job(s) deleted, node scopeguard-control-plane stopped". The next start starts
the node again. The MCP chatbot stops its scanner politely (Ctrl+Break / SIGTERM) so this runs, and keeps the
node up while it only restarts the scanner for a new allowlist.

## Looking at it

- `kubectl -n scopeguard-sandbox get jobs,pods -w`: scan Jobs appearing and being removed
- `kubectl get networkpolicy -A`, `kubectl get pods -n kube-system -l k8s-app=calico-node`
- Desktop UI: Headlamp or Lens; terminal UI: k9s (they read the `kind-scopeguard` context)

## Files

| File | Purpose |
|---|---|
| `kind-calico.yaml` | kind cluster config without the default network plugin |
| `sandbox.yaml` | namespace (Pod Security restricted), deny-all NetworkPolicy, quota, limits, RBAC |
