# nfsync on Kubernetes nodes

A DaemonSet that runs the nfsync agent in **filter mode** on every node, in the node's network
namespace. Read [docs/kubernetes.md](../../docs/kubernetes.md) first: it explains what is and isn't
filtered, the safe list a node needs, and how to roll out and remove nfsync.

| File | Contents |
|---|---|
| `kustomization.yaml` | Namespace `nfsync`, image tag, `agent.json` as a ConfigMap (hash-suffixed: editing it rolls the DaemonSet one node at a time). |
| `namespace.yaml` | Namespace, Pod Security level `privileged` (hostNetwork + `NET_ADMIN`). |
| `serviceaccount.yaml` | Service account with no permissions and no token. |
| `daemonset.yaml` | The agent: hostNetwork, `NET_ADMIN` only, read-only root filesystem, state in hostPath `/var/lib/nfsync`, exec probes, `system-node-critical`, tolerates every taint. |
| `agent.json` | Example agent config for a node. **Edit before use.** |
| `cleanup/` | Uninstall DaemonSet: deletes `table inet nfsync` and the state directory on every node. |

## Use

Make an overlay rather than editing these files:

```
my-cluster/
  kustomization.yaml
  agent.json
```

```yaml
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - github.com/shadowdao/nfsync//deploy/kubernetes?ref=v0.1.0   # or a local path
configMapGenerator:
  - name: nfsync-agent
    namespace: nfsync
    behavior: replace
    files:
      - agent.json
images:
  - name: repo.anhonesthost.net/cloud-hosting-platform/nfsync   # or ghcr.io/shadowdao/nfsync
    newTag: 0.1.0                                                # better: digest: sha256:...
# Canary first: only nodes labelled nfsync=canary (remove the patch afterwards).
patches:
  - target: { kind: DaemonSet, name: nfsync }
    patch: |
      - op: add
        path: /spec/template/spec/nodeSelector
        value: { nfsync: canary }
```

```sh
kubectl apply -k my-cluster/
kubectl -n nfsync rollout status ds/nfsync
kubectl -n nfsync exec ds/nfsync -- nfsync status       # what this node enforces
```

In `agent.json`, at least set `environment`, `source`, `signing.public_keys` and the safe list (node
subnets, pod CIDRs, API clients, load balancer ranges). Keep `default_inbound: "accept"` unless you
mean to firewall every port of the nodes. If `source.url` carries credentials (or you use a Consul
token file), put `agent.json` in a Secret (`secretGenerator`, and a `secret` volume in place of the
`configMap` one) instead.

## Remove

```sh
kubectl -n nfsync delete daemonset nfsync --wait          # the rules stay in force on the nodes
kubectl apply -k deploy/kubernetes/cleanup/                # set the same image in an overlay
kubectl -n nfsync rollout status ds/nfsync-cleanup         # every node done
kubectl -n nfsync logs ds/nfsync-cleanup -c delete-table   # "deleted table inet nfsync"
kubectl delete -k deploy/kubernetes/cleanup/
kubectl delete -k deploy/kubernetes/                       # namespace, service account, ConfigMap
```
