# nfsync proxy AMI (Packer)

Builds an Amazon Linux 2023 AMI for nfsync [proxy mode](../../docs/proxy-mode.md) hosts behind an
NLB ([docs/aws-nlb-proxy.md](../../docs/aws-nlb-proxy.md)). The Terraform module in
[deploy/terraform/modules/nfsync-proxy](../../deploy/terraform/modules/nfsync-proxy) launches it.

What the image contains:

| | |
|---|---|
| Base | Latest AL2023 (`/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-<arch>`), `arm64` (default, Graviton) or `amd64` |
| nfsync | `/usr/bin/nfsync`, from a GitHub release (GPG signature + SHA256SUMS verified) or a local zip (dev builds). It is both the agent and the [built-in proxy](../../docs/proxy-mode.md) (`nfsync proxy`); needs nfsync 0.3.0 or later |
| Units | `nfsync.service`, `nfsync-baseline.service`, `nfsync-proxy.service` and the agent's proxy drop-in from [`packaging/systemd`](../systemd), all enabled; the `nfsync-proxy` system user ([`sysusers.d`](../sysusers.d)) |
| AMI drop-ins | `nfsync{,-baseline,-proxy}.service.d/10-require-config.conf`, `nfsync-proxy.service.d/20-nfsync-ami.conf` (health endpoint on `0.0.0.0:9181`, 25s stop grace sized for the Terraform module's health check, see [docs/aws-nlb-proxy.md](../../docs/aws-nlb-proxy.md#upgrades-restarts-and-the-stop-grace)) ([files/](files)) |
| Helper | `/usr/local/sbin/nfsync-configure`: installs `agent.json` (from stdin, a file or an SSM parameter), sets the proxy's `GOMEMLIMIT` to 75% of RAM and starts the agent and the proxy |
| Tuning | `nf_conntrack` loaded at boot, `net.netfilter.nf_conntrack_max = 262144`; the proxy unit's `LimitNOFILE=1048576` |
| Not included | **No agent config** (`/etc/nfsync/agent.json`), no state, no SSH keys, no cloud-init state |
| Instance settings | IMDSv2 required (`imds_support = v2.0`), encrypted gp3 root (8 GiB) |
| Tags | `nfsync_version`, `nfsync_source` (`github`/`local`), `arch`, `os`, `base_ami`, `base_ami_name`, plus `tags` |

## Booting without a config

The image has no `agent.json`, and that is safe by design:

- `nfsync-baseline.service`, `nfsync.service` and `nfsync-proxy.service` carry `ConditionPathExists=/etc/nfsync/agent.json`.
  Without the file they are **skipped**, not failed: no nftables table is created, the instance
  boots like a stock AL2023 instance and only its security groups filter it. Without this
  condition, the baseline unit would run early in every boot, and with a config given only through
  `NFSYNC_*` variables it could apply "drop all inbound except the safe list" with an empty safe
  list and lock the instance out.
- The system reaches `running`, not `degraded`.
- `/healthz` isn't served, so a load balancer never sends such an instance traffic.

Configuring an instance is one command (what the Terraform module's user data does):

```sh
nfsync-configure --stdin < agent.json            # or --file PATH
nfsync-configure --ssm-parameter /nfsync-proxy/agent.json [--region us-east-1]
```

It writes `/etc/nfsync/agent.json` (`0600`, atomically), then starts `nfsync-baseline.service`
(last-known-good or baseline + safe list), `nfsync.service` and `nfsync-proxy.service`. The proxy
answers `/healthz` with 503 until the agent hands it a config, so the load balancer sends no
traffic before then. From then on the conditions are
true, and on every reboot the baseline restores last-known-good before the network comes up, as
on any nfsync host. If you deliver the config some other way, run
`systemctl start nfsync-baseline.service nfsync.service nfsync-proxy.service` afterwards.

## Building

Packer 1.10+ with the Amazon plugin, or the official Docker image (no install needed). Build
credentials need the usual Packer EC2 permissions (run/terminate instances, create images,
temporary key pair and security group) and `ssm:GetParameter` on the public AL2023 parameter.
The build instance needs a public IP and an internet route (SSH from the Packer host; GitHub for
release downloads; the AL2023 repositories): use the default VPC or pass `vpc_id`/`subnet_id`.
The temporary security group admits SSH only from the Packer host's public IP.

Release build (GitHub release, verified with [`docs/release-signing-key.asc`](../../docs/release-signing-key.asc),
fingerprint `997F4330460FBB04B967FF0E5F4050088E1457E9`):

```sh
cd packaging/packer
packer init .
packer build -var nfsync_version=0.3.0 .                     # arm64
packer build -var nfsync_version=0.3.0 -var arch=amd64 .     # amd64
```

On the build instance the script downloads `nfsync_<v>_linux_<arch>.zip`, `nfsync_<v>_SHA256SUMS`
and `.sig` from `https://github.com/shadowdao/nfsync/releases/download/v<v>/`, requires a valid
signature by exactly that fingerprint (`VALIDSIG`, whatever else is in the keyring), requires the
zip to be listed in `SHA256SUMS` and to match, and checks that `nfsync version` reports `<v>`.

Dev build (a local zip from `scripts/dist.sh`; checksums and signature optional):

```sh
./scripts/dist.sh 0.3.0-dev.$(git rev-parse --short HEAD)
cd packaging/packer
packer build \
  -var nfsync_version=0.3.0-dev.abc1234 \
  -var nfsync_zip=../../dist/nfsync_0.3.0-dev.abc1234_linux_arm64.zip \
  -var nfsync_sha256sums=../../dist/nfsync_0.3.0-dev.abc1234_SHA256SUMS .
```

A dev build signed with your own key: add `-var nfsync_sha256sums_sig=... -var signing_key_file=dev.asc
-var signing_key_fingerprint=<full fingerprint>`.

With Docker instead of a local Packer (the image runs as root; mount the sources and the AWS config
read-only):

```sh
docker run --rm -it -v "$PWD":/src:ro -v "$HOME/.aws":/root/.aws:ro \
  -e AWS_PROFILE -e AWS_REGION -w /src/packaging/packer hashicorp/packer:latest \
  sh -c 'packer init . && packer build -var nfsync_version=0.3.0 .'
```

(With a remote Docker daemon, bind mounts refer to the daemon's filesystem: copy the sources into a
volume instead.) `make packer-validate` runs `packer fmt -check` and `packer validate` this way for
both architectures without AWS credentials.

The build writes `packer-manifest.json` (AMI ids per region) in the working directory.

## Variables

| Variable | Default | Description |
|---|---|---|
| `nfsync_version` | required | Version without `v`. |
| `arch` | `arm64` | `arm64` or `amd64`. |
| `region` | `us-east-1` | Build region. |
| `instance_type` | `t4g.small` / `t3.small` | Build instance. |
| `nfsync_zip` | `""` | Local zip; empty = download the GitHub release. |
| `nfsync_sha256sums`, `nfsync_sha256sums_sig` | `""` | Local checksums / signature for `nfsync_zip`. |
| `github_repo` | `shadowdao/nfsync` | Release source. |
| `signing_key_file`, `signing_key_fingerprint` | release key | Key the `SHA256SUMS` signature must verify against. |
| `conntrack_max` | `262144` | `nf_conntrack_max`. |
| `root_volume_size` | `8` | GiB, gp3, encrypted. |
| `kms_key_id` | `""` | Snapshot KMS key; empty = `aws/ebs`. |
| `vpc_id`, `subnet_id` | default VPC | Where the build instance runs. |
| `ami_name_prefix` | `nfsync-proxy-al2023` | Name: `<prefix>-<arch>-nfsync-<v>-<timestamp>`. |
| `ami_regions` | `[]` | Copy to these regions. |
| `ami_users`, `ami_org_arns`, `ami_ou_arns` | `[]` | Share with accounts / an organization / OUs. |
| `tags` | `{}` | Extra tags on the AMI, snapshots and the build instance. |

## Copying and sharing

- **Other regions:** `-var 'ami_regions=["eu-west-1","eu-central-1"]'` copies the AMI at the end
  of the build. The copies are encrypted with each region's default EBS key; for customer managed
  keys per region, add the Amazon plugin's `region_kms_key_ids` to the source block. Later: `aws ec2 copy-image --source-region us-east-1
  --source-image-id ami-... --region eu-west-1 --name ... --encrypted`.
- **Other accounts:** snapshots encrypted with the AWS managed key `aws/ebs` **can't be shared**.
  Build with a customer managed key (`-var kms_key_id=arn:aws:kms:...`) whose key policy lets the
  target accounts use it (`kms:Decrypt`, `kms:DescribeKey`, `kms:CreateGrant`,
  `kms:ReEncrypt*`, `kms:GenerateDataKey*`), then `-var 'ami_users=["111122223333"]'` (or
  `ami_org_arns`). The template shares the snapshots with the same accounts. Consumers can also
  copy the shared AMI into their own account and re-encrypt it with their key.

## Publishing from CI (later)

A sketch for when releases exist on GitHub:

1. On a release tag, after `scripts/release.sh` has published the assets, a job with
   short-lived AWS credentials (OIDC role with the Packer permissions above) runs
   `packer build -var nfsync_version=${TAG#v}` for `arm64` and `amd64` into a dedicated build
   VPC/subnet, with `ami_regions`, `kms_key_id` and `ami_users`/`ami_org_arns` set.
2. It reads the AMI ids from `packer-manifest.json` and writes them to SSM parameters such as
   `/nfsync/proxy-ami/<arch>/latest` (and `/<version>`) in each region, so Terraform can use an
   `aws_ssm_parameter` data source instead of hard-coded ids.
3. A scheduled job rebuilds weekly with the latest AL2023 base (security updates) and
   deregisters images (and their snapshots)
   older than a retention window.
4. Deployments pick the new AMI in the module's `ami_id`; the ASG's instance refresh rolls it out
   (launch a replacement, wait for `/healthz`, terminate an old host).
