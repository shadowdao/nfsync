# Terraform module: nfsync-proxy

NLB → Auto Scaling group of nfsync [proxy mode](../../../../docs/proxy-mode.md) hosts → your
service, as described in [docs/aws-nlb-proxy.md](../../../../docs/aws-nlb-proxy.md). The hosts run
the AMI from [packaging/packer](../../../../packaging/packer); this module supplies the agent
config and the AWS plumbing around it. Where the proxied traffic goes (backends) is in the signed
manifest's `proxy` stanza, not in Terraform.

It creates:

- an NLB (internet-facing or internal) with a security group, cross-zone load balancing off, one
  listener and target group per entry in `listeners`, TCP, UDP or both on one port (instance
  targets, client IP preservation or PROXY v2, health check `HTTP /healthz` on the proxy's port
  9181 in both modes; see [UDP listeners](#udp-listeners));
- security groups: the NLB's (clients on the listener ports and protocols from
  `allowed_client_cidrs`; egress to the hosts on the listener and health ports) and the hosts'
  (listener and health ports from the NLB group only; no SSH);
- a launch template (the AMI, IMDSv2 only, no public IP, encrypted gp3 root, `standard` CPU
  credits on t3/t4g) whose user data points the proxy's status endpoint (`NFSYNC_PROXY_LISTEN`) at
  `0.0.0.0:<health_check.port>`, renders `/etc/nfsync/agent.json` and runs `nfsync-configure`;
- an Auto Scaling group across the proxy subnets with ELB health checks and rolling instance
  refresh (launch first, then terminate: 100 % / 200 %);
- an IAM role and instance profile that may only read the config prefix (`s3:GetObject`, plus
  `s3:ListBucket` limited to the prefix so missing objects show as 404);
- optionally: an S3 gateway endpoint, the agent config as an SSM parameter (plus an `ssm` interface
  endpoint), Session Manager access.

## Usage

```hcl
module "pg_proxy" {
  source = "../../modules/nfsync-proxy" # or a git URL with ?ref=<tag>

  name             = "pg-proxy"
  vpc_id           = var.vpc_id
  nlb_subnet_ids   = var.nlb_subnet_ids   # one per AZ, dedicated /28s or /27s
  proxy_subnet_ids = var.proxy_subnet_ids # private, same AZs
  internal         = false

  ami_id        = var.nfsync_proxy_ami # packaging/packer output (arm64 for t4g)
  instance_type = "t4g.small"

  listeners            = { pg = { port = 5432, idle_timeout = 1800 } }
  client_ip_mode       = "preserve"
  allowed_client_cidrs = ["0.0.0.0/0"] # coarse; nfsync's lists do the fine-grained filtering

  environment         = "prod-proxy"
  source_bucket       = "acme-nfsync"
  source_prefix       = "prod-proxy/"
  signing_public_keys = [{ key_id = "prod-2026", public_key = "<printed by nfsync keygen>" }]

  create_s3_gateway_endpoint  = true
  s3_endpoint_route_table_ids = var.private_route_table_ids
}

output "nlb_dns_name" { value = module.pg_proxy.nlb_dns_name }
```

Then publish a manifest whose `environment` matches, with a filter policy on each listener port and
a `proxy` stanza (see [publishing.md](../../../../docs/publishing.md)). `terraform output -raw
agent_config_json` is the agents' config; pass it to `nfsync build`/`publish --agent-config` in CI.
A complete, runnable example with its own VPC and a test backend is in
[examples/basic](../../examples/basic).

## Agent config

The module renders `agent.json` from its inputs:

```json
{
  "environment": "<environment>",
  "mode": "proxy",
  "source": { "url": "s3://<source_bucket>/<source_prefix>", "region": "<source_region>" },
  "trigger": { "type": "pull", "interval": "<trigger_interval>", "jitter_percent": 20 },
  "signing": { "public_keys": [ ... ] },
  "listen": "127.0.0.1:9180",
  "safe_list": [
    { "name": "nlb-health", "proto": "tcp", "ports": [9181], "sources": ["<NLB subnet CIDRs>"] },
    ... safe_list_extra ...
  ],
  "default_inbound": "drop",
  "proxy": { "check_timeout": "10s" }
}
```

`agent_config_overrides` merges extra top-level keys (`rollback`, `revocation`, `allow_fail_open`,
`proxy`, ...); a key given there replaces the rendered one as a whole. The health check safe-list
entry admits `health_check.port` from the NLB subnets' CIDRs, so give the NLB dedicated subnets. The agent's own status endpoint stays on the loopback address; the NLB
checks the proxy (see [Health check](#health-check)).

Delivery (`agent_config_delivery`):

| | `user_data` (default) | `ssm_parameter` |
|---|---|---|
| Where | Inline in the launch template user data | SSM parameter `/<name>/agent.json`; user data runs `nfsync-configure --ssm-parameter` |
| Needs | nothing | `ssm:GetParameter` (granted) and a route to SSM: `create_ssm_endpoint = true` (interface endpoint, billed per hour and AZ) or a NAT gateway |
| Size limit | user data 16 KB | 4 KB standard, 8 KB advanced (chosen automatically) |
| On change | new launch template version → instance refresh | same (the user data carries the config's hash) |

The agent config holds no secrets (public keys, addresses). The AMI starts nothing until the config
exists (see [packaging/packer](../../../../packaging/packer/README.md#booting-without-a-config)).

## Client IP mode

| `client_ip_mode` | `preserve` (default, recommended) | `proxy_protocol_v2` |
|---|---|---|
| Target group | `preserve_client_ip = true`, `proxy_protocol_v2 = false` | `preserve_client_ip = false`, `proxy_protocol_v2 = true` |
| Who filters clients | nftables: a filter policy on each listener port with your client lists | the proxy: the manifest's listener needs `accept_proxy: true` and `allow`/`deny` lists |
| nftables policy on the listener port | client lists | **only** `nlb_subnet_cidrs` (output); anything else could forge a PROXY header |
| Revocation of established connections | yes (nftables) | yes (the proxy) |
| `max_staleness` / `on_failure` | on the filter policies | on the listeners |
| Health check | HTTP `/healthz` on 9181 | the same (the endpoint accepts the NLB's PROXY header) |

The module only sets the target group side; the manifest must match, and `nfsync validate` can't
know which mode the NLB uses. `client_ip_mode` applies to TCP listeners only: UDP and `TCP_UDP`
listeners always preserve the client address (next section).

## UDP listeners

```hcl
  listeners = {
    web    = { port = 443 }                        # TCP (the default)
    syslog = { port = 514, protocol = "UDP" }
    dns    = { port = 53, protocol = "TCP_UDP" }   # TCP and UDP on one port
  }
```

- **Protocols.** `protocol` is `TCP` (default), `UDP` or `TCP_UDP`. An NLB can't have a TCP and a
  UDP listener on the same port, so a manifest with both on one port (two proxy listeners, one with
  `"mode": "udp"`) needs one `TCP_UDP` listener here. Each listener needs its own port.
- **Client address.** A UDP or `TCP_UDP` target group always preserves the client address (AWS
  can't turn that off) and never adds a PROXY header, whatever `client_ip_mode` says. The filter
  policy on such a port lists clients (`ports.udp`, and `ports.tcp` for `TCP_UDP`), as in
  `preserve` mode, and the manifest's listeners there have no `accept_proxy`. With
  `client_ip_mode = "proxy_protocol_v2"` this differs from the TCP ports, whose policy admits only
  the NLB subnets.
- **Health checks** stay on the proxy's TCP port 9181 (an NLB can't health-check over UDP), so they
  report the proxy host, not each UDP backend: the proxy's own `udp` checks do that.
- **Timeouts.** `idle_timeout` applies to TCP listeners only. The NLB forgets a UDP flow after 120
  s without packets (fixed by AWS); the next packet may reach another host. Keep the manifest's
  `timeouts.udp` (default 30 s) below that.
- **Security groups** get a UDP rule (and for `TCP_UDP` a TCP one too) per listener port.

Existing TCP listeners keep their target group names and rule keys, so adding `protocol` to the
module changes nothing for them.

## Health check

The target groups check the **proxy's** `/healthz` (`nfsync-proxy.service`) on
`health_check.port` (default 9181), not the agent. It is `200` only when the proxy serves a config
the agent handed over in this boot and every listener is bound; `503` before that, after a reboot
until the agent has applied the manifest again, and while the proxy is stopping. A stale config
source, all backends down, or the agent being stopped or upgraded don't make it fail. The NLB puts
a PROXY v2 header in front of its health checks when `proxy_protocol_v2` is on; the proxy's
endpoint accepts it (and ignores its addresses), so the same check works in both modes. See
[docs/aws-nlb-proxy.md](../../../../docs/aws-nlb-proxy.md#health-checks) and
[Option B](../../../../docs/aws-nlb-proxy.md#option-b-proxy-protocol-v2).

`health_check.port` sets three things together: the target groups' check port, the proxy's listen
address (a drop-in `nfsync-proxy.service.d/25-listen.conf` from the user data) and the
`nlb-health` safe-list entry. The security groups admit it from the NLB security group only.
Keep `protocol = "HTTP"`: with `"TCP"` the check only tests that the port accepts connections,
which the proxy does as soon as it runs, with or without a config.

The AMI's stop grace (`NFSYNC_PROXY_STOP_GRACE=25s`) is sized for the default `interval` ×
`unhealthy_threshold` = 20 s: on `systemctl restart nfsync-proxy` the proxy reports `503` and keeps
accepting until the NLB has taken the host out. If you raise either value, raise the stop grace
with a drop-in too ([Upgrades, restarts and the stop
grace](../../../../docs/aws-nlb-proxy.md#upgrades-restarts-and-the-stop-grace)).

Switching the health check between HTTP and TCP replaces the target groups (the AWS provider can't
change it in place): the new group is created, the listener and the ASG move to it, then the old
one is deleted, and the hosts must pass the new check before they get traffic again (about 30-60 s
of interruption).

## Inputs

| Name | Default | Description |
|---|---|---|
| `name` | `nfsync-proxy` | Prefix for all resources (≤ 20 chars). |
| `vpc_id`, `nlb_subnet_ids`, `proxy_subnet_ids` | required | At least two AZs each, same AZs. |
| `internal` | `false` | Internal NLB. |
| `listeners` | required | `{ <name> = { port, protocol = "TCP", idle_timeout = 350 } }`; name ≤ 11 chars `[a-z0-9-]`; not ports 9180 or 9181; one listener per port; `protocol` `TCP`, `UDP` or `TCP_UDP` ([UDP listeners](#udp-listeners)); `idle_timeout` TCP only. |
| `client_ip_mode` | `preserve` | or `proxy_protocol_v2`; TCP listeners only. |
| `allowed_client_cidrs` / `allowed_client_ipv6_cidrs` | `["0.0.0.0/0"]` / `[]` | NLB security group sources on the listener ports. |
| `cross_zone_load_balancing` | `false` | |
| `deregistration_delay` | `120` | Seconds. |
| `deregistration_connection_termination` | `false` | |
| `unhealthy_connection_termination` | `true` | `false`: keep connections on an unhealthy host (for example during a proxy restart) for `deregistration_delay`. |
| `health_check` | HTTP `/healthz` :9181, 10 s, timeout 5 s, 2/2, `200` | Object (`port`, `path`, `protocol`, `matcher`, `interval`, `timeout`, `healthy_threshold`, `unhealthy_threshold`); `port` is also the proxy's listen port and the safe-list port. |
| `health_check_grace_period` | `300` | |
| `ami_id` | required | From packaging/packer. |
| `instance_type` | `t4g.small` | Must match the AMI's architecture. |
| `cpu_credits` | `standard` | t3/t4g only. |
| `min_size` / `max_size` / `desired_capacity` | `2` / `4` / `2` | |
| `root_volume_size`, `root_volume_kms_key_id` | `8`, default key | |
| `proxy_egress_cidrs` | `["0.0.0.0/0"]` | Host egress (backends, S3, DNS). |
| `instance_refresh` | enabled, 100/200, warmup 60 | Object. |
| `wait_for_elb_capacity` | `null` | Make `apply` wait for healthy hosts (only once a manifest is published). |
| `enable_ssm_session_manager` | `false` | Attach `AmazonSSMManagedInstanceCore` (needs ssm/ssmmessages/ec2messages endpoints without NAT). |
| `environment` | required | Must equal the manifest's. |
| `source_bucket`, `source_prefix`, `source_region` | required, `""`, provider region | Config location. |
| `source_kms_key_arns` | `[]` | `kms:Decrypt` for SSE-KMS. |
| `extra_s3_read_arns` | `[]` | Objects of per-list S3 sources. |
| `signing_public_keys` | required | `[{ key_id, public_key }]`. |
| `trigger_interval`, `trigger_jitter_percent` | `60s`, `20` | |
| `safe_list_extra` | `[]` | More safe-list entries (for example a Prometheus server on 9181; it also needs a rule on `proxy_security_group_id`). |
| `agent_config_overrides` | `{}` | Merged into `agent.json`. |
| `agent_config_delivery` | `user_data` | or `ssm_parameter`. |
| `create_ssm_endpoint` | `false` | `ssm` interface endpoint for `ssm_parameter` without NAT. Its security group admits only the proxy hosts, but its private DNS name applies to the whole VPC: every other instance in the VPC that uses SSM (Session Manager, Run Command, parameters) then needs a 443 ingress rule on output `ssm_endpoint_security_group_id`. |
| `create_s3_gateway_endpoint`, `s3_endpoint_route_table_ids` | `false`, `[]` | |
| `tags` | `{}` | |

## Outputs

`nlb_dns_name`, `nlb_arn`, `nlb_zone_id`, `nlb_security_group_id`, `proxy_security_group_id`,
`nlb_subnet_cidrs`, `target_group_arns`, `asg_name`, `launch_template_id`, `iam_role_arn`,
`iam_role_name`, `agent_config_json`, `agent_config_ssm_parameter`, `s3_gateway_endpoint_id`,
`ssm_endpoint_security_group_id`.

## Operations

- **Manifest changes** need no Terraform: hosts pull every `trigger_interval`.
- **New AMI or agent config** (keys, safe list, interval): `terraform apply` creates a new launch
  template version and the ASG's instance refresh replaces the hosts one at a time, each new one
  passing `/healthz` (the proxy serves the config the agent applied) before an old one goes. To rotate signing
  keys, list the old and the new key, apply, publish with the new key, then remove the old one.
- A host that can't apply the latest manifest stays `503` and never gets traffic; the refresh then
  stalls while the old hosts keep serving (see the guide's
  [Operations](../../../../docs/aws-nlb-proxy.md#operations)).
- **Agent restarts** don't affect traffic or health. **Proxy upgrades on a running host:**
  `systemctl reload nfsync-proxy` (zero downtime, the host stays healthy); `systemctl restart
  nfsync-proxy` drains and makes the host unhealthy for a while, and with
  `unhealthy_connection_termination = true` the NLB then closes its connections.
