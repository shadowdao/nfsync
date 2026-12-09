# Proxy mode on AWS: NLB → proxy hosts → service

This guide puts a TCP service that can't run the agent (an RDS database, an appliance, a legacy
host, a service in another VPC) behind an AWS Network Load Balancer and an Auto Scaling group of
**proxy hosts**, each running nfsync in [proxy mode](proxy-mode.md) and HAProxy. Read
[proxy-mode.md](proxy-mode.md) first: this page only adds what is specific to AWS. Setting names,
defaults and failure behaviour are the ones documented there and in the
[agent configuration reference](agent-config.md).

AWS facts (defaults, quotas, prices) were checked against the AWS documentation on 2026-12-08 and
are linked where they matter. AWS changes them; check the linked pages before you rely on a number.
Prices are **examples** for us-east-1, on-demand, as of that date.

## Contents

- [Architecture](#architecture)
- [Deploying: AMI + Terraform module](#deploying-ami--terraform-module)
- [When to use this pattern](#when-to-use-this-pattern)
- [Client IP: preservation or PROXY protocol](#client-ip-preservation-or-proxy-protocol)
- [Security groups](#security-groups)
- [Health checks](#health-checks)
- [Example: Terraform without the module (quick start)](#example-terraform-without-the-module-quick-start)
- [IAM and the S3 source](#iam-and-the-s3-source)
- [Sizing](#sizing)
- [Keeping costs down](#keeping-costs-down)
- [AWS WAF, Shield and Network Firewall](#aws-waf-shield-and-network-firewall)
- [Operations](#operations)
- [Limitations](#limitations)

## Architecture

```
                           VPC 10.20.0.0/16
            ┌───────────────────────────────────────────────────────────────────────┐
            │  public subnets (NLB nodes)      private subnets (proxy hosts, ASG)   │
 clients ──►│  NLB  :5432 TCP  ───────────────►  AZ a: nftables ─► HAProxy :5432 ──┼──► service
 (internet  │  (one node per AZ,               AZ b: nftables ─► HAProxy :5432 ──┼──► (RDS, appliance,
  or VPC)   │   cross-zone off)   HTTP check ──► nfsync /healthz :9180             │     other VPC ...)
            │                                     │                                │
            │                  S3 gateway endpoint ◄┘ fetch signed manifest + lists │
            └───────────────────────────────────────────────────────────────────────┘
                                       ▲
                     CI: nfsync build / sign / publish  ──►  s3://acme-nfsync/prod-proxy/
```

- The NLB forwards TCP to the proxy hosts. It does not filter by client address itself (apart from
  its optional security group, see below).
- On each proxy host, nfsync filters clients with nftables on the listener ports (the filter
  stanza's policies), renders the HAProxy config from the manifest's `proxy` stanza, validates it
  with `haproxy -c`, swaps it in and reloads HAProxy.
- The NLB health check asks nfsync's `/healthz`, which is `200` only once the host enforces a
  config **and** HAProxy serves a config rendered by the agent.
- Proxy hosts have no public IP and no NAT: they reach the config bucket through an S3 gateway VPC
  endpoint.
- At least **two proxy hosts in two Availability Zones**, with the NLB enabled in the same AZs.

## Deploying: AMI + Terraform module

The repository ships the pieces this guide describes, ready to use:

| | What it is |
|---|---|
| [`packaging/packer`](../packaging/packer/README.md) | Packer template for an **AL2023 proxy AMI** (arm64 or amd64): nfsync (release verified with the release key, or a local dev build), HAProxy pinned and version-locked, the units and drop-ins from `packaging/systemd`, the conntrack and file-descriptor tuning from [Sizing](#sizing), IMDSv2 required, encrypted gp3 root. **No agent config** in the image. |
| [`deploy/terraform/modules/nfsync-proxy`](../deploy/terraform/modules/nfsync-proxy/README.md) | Terraform module: NLB with security group, one listener + target group per port, `/healthz` health check, host security group, launch template, ASG with rolling instance refresh, least-privilege instance role for the S3 source, optional S3 gateway endpoint. Renders `agent.json` from its inputs. |
| [`deploy/terraform/examples/basic`](../deploy/terraform/examples/basic/README.md) | Runnable example: its own VPC (public NLB subnets, private host subnets, no NAT), config bucket, the module, a tiny test backend. |

The usual flow:

1. Build the AMI once per nfsync/HAProxy/AL2023 update:
   `packer build -var nfsync_version=0.1.0 packaging/packer` (see its README for regions, sharing
   and CI).
2. Use the module with the AMI id, your subnets, listeners, client IP mode and the agent settings
   (environment, bucket/prefix, signing keys). `terraform output -raw agent_config_json` is the
   agents' config; give it to `nfsync build`/`publish --agent-config` in CI.
3. Publish a signed manifest with a filter policy per listener port and a `proxy` stanza
   ([publishing.md](publishing.md)). The hosts turn healthy within a pull interval.
4. Roll out a new AMI or agent config by changing `ami_id` or the inputs: the launch template
   changes and the ASG's instance refresh replaces the hosts one at a time, each new host passing
   `/healthz` before an old one goes.

**A host without agent config does nothing.** The AMI's `nfsync-baseline.service` and
`nfsync.service` only start once `/etc/nfsync/agent.json` exists (`ConditionPathExists`), and
HAProxy only once nfsync has rendered its config. An instance launched from the AMI without user
data boots like plain AL2023 (no nftables table, reachable as its security groups allow, `/healthz`
not served, so a load balancer never uses it); it can't lock itself out with a drop-all baseline.
The module's user data runs `nfsync-configure`, which writes the config and starts the units; on
later boots the baseline restores last-known-good early, as usual. Details:
[packaging/packer](../packaging/packer/README.md#booting-without-a-config).

**Agent config delivery.** By default the config travels in the launch template's user data (it
holds only public keys and addresses). With `agent_config_delivery = "ssm_parameter"` it is stored
in an SSM parameter instead, read at boot (needs an `ssm` interface endpoint or NAT). Either way a
change creates a new launch template version and an instance refresh: the agent reads its config
only at start.

**Client IP mode.** The module's `client_ip_mode` sets the target group side of
[option A or B](#client-ip-preservation-or-proxy-protocol) (`preserve` or `proxy_protocol_v2`);
the manifest must match (filter policies with client lists for A; `accept_proxy` plus
`allow`/`deny` on the listeners and a policy admitting only the module's `nlb_subnet_cidrs`
output for B). Option B also needs `health_check = { on_traffic_port = true }`: the NLB sends the
PROXY header on health checks too, which `/healthz` rejects (see
[Option B](#option-b-proxy-protocol-v2)).

The rest of this page explains the choices the module and the AMI make, and shows the same setup
as plain Terraform and user data, for when you can't build an AMI.

## When to use this pattern

Use it when all of these hold:

- the service speaks **TCP** (databases, MQTT, SMTP, LDAP, custom protocols, TLS passed through),
- it **can't run the agent** (otherwise run nfsync in filter mode on the service hosts: one hop
  less, nothing to size),
- the allow/deny lists are **too large or change too often** for security groups, or you want the
  same signed lists you use elsewhere (other clouds, on-premises) enforced here too.

Alternatives, and when they are the better fit:

| Option | Fits when | Limits |
|---|---|---|
| Security groups + customer-managed prefix lists | Lists of tens to a few hundred CIDRs that change rarely. Nothing to run. | Default 60 inbound rules per SG (per IPv4/IPv6), 5 SGs per interface, and rules × SGs per interface can't exceed 1,000; a prefix list counts as its **maximum** entries ([VPC quotas](https://docs.aws.amazon.com/vpc/latest/userguide/amazon-vpc-limits.html)). Changes need API access. |
| Network ACLs | A handful of explicit denies. | 20 rules per direction by default, 40 maximum ([VPC quotas](https://docs.aws.amazon.com/vpc/latest/userguide/amazon-vpc-limits.html)). Stateless. |
| ALB + AWS WAF | HTTP/HTTPS services: IP sets **and** L7 rules (rate limits, managed rule groups, bot control). | HTTP only. IP sets hold up to 10,000 CIDRs each ([WAF quotas](https://docs.aws.amazon.com/waf/latest/developerguide/limits.html)); a web ACL references at most 50 sets/rule groups. |
| CloudFront + AWS WAF | Public HTTP(S) with global clients; caching; DDoS absorption at the edge. | HTTP(S) only; origin must then accept only CloudFront. |
| AWS Network Firewall | VPC-wide stateful inspection (Suricata rules, domain filtering) for many workloads, managed by AWS. | Per-endpoint hourly and per-GB charges (see [costs](#keeping-costs-down)); rules are managed through AWS APIs, not your signed lists. |
| **NLB + nfsync proxy hosts** (this guide) | TCP services, large or fast-changing IP lists, lists shared with non-AWS hosts, revocation of established connections. | You run and size instances; TCP only (no UDP proxy, no HTTP-level rules). |

These combine: an NLB security group for coarse limits, nfsync lists for the fine-grained ones.

## Client IP: preservation or PROXY protocol

What the proxy host's kernel sees as the source address decides where clients can be filtered.

### Option A: client IP preservation (recommended)

With [client IP preservation](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-target-group-attributes.html#client-ip-preservation)
the NLB delivers packets with the client's own source address. nftables on the proxy host then
filters real clients with ordinary filter policies on the listener ports, with everything filter
mode gives you: per-packet evaluation, revocation of established connections, fail-closed
staleness.

Defaults of the target group attribute `preserve_client_ip.enabled`
([target group attributes](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-target-group-attributes.html#client-ip-preservation)):

| Target type | Protocol | Default |
|---|---|---|
| Instance | TCP, TLS, UDP, TCP_UDP | on |
| IP | TCP, TLS | **off** (can be turned on) |
| IP | UDP, TCP_UDP | on, can't be turned off |
| ALB | TCP | always preserved |

Further conditions from the same page:

- Preservation only works for targets in the same VPC (or a peered VPC in the same Region). It is
  not supported through a Transit Gateway or a Gateway Load Balancer endpoint, and for PrivateLink
  traffic the source is always the NLB's private address.
- If client and target use different IP versions (an IPv6 client on a dual-stack NLB, IPv4 targets),
  the target sees the NLB's address.
- **TLS listeners**: the NLB terminates TLS and opens a new TCP connection to the target; the
  preservation attribute still applies to TLS target groups as in the table. The proxy host then
  receives plaintext, which HAProxy forwards in TCP mode like anything else. A TLS listener rejects
  connections that arrive with a PROXY header from the client. Use a TCP listener (TLS passed
  through to the service) unless you want the NLB to hold the certificate.

nfsync settings for this option:

- a filter policy on each listener port (`allow_listed` with your client lists, or `deny_listed`
  with block lists);
- listeners **without** `accept_proxy` and **without** `allow`/`deny` (nftables already filters;
  HAProxy filtering on the TCP peer address would only repeat it);
- the NLB health check sources in the safe list (see [Health checks](#health-checks)).

Caveats:

- **Hairpinning.** "NAT loopback, also known as hairpinning, is not supported when client IP
  preservation is enabled": a target that connects to its own (internal) NLB and is sent to itself
  sees a connection from its own address, and the connection fails. This matters if a proxy host,
  or anything registered in the same target group, calls the NLB's DNS name. Other clients in the
  VPC are fine. Avoid such calls, or turn preservation off and use option B (same page).
- **The proxy host's security group sees client addresses too.** It must admit them on the
  listener port, or reference the NLB's security group (see [Security groups](#security-groups)).
- **Idle timeout.** The NLB closes TCP flows idle for longer than its idle timeout: 350 seconds by
  default, configurable from 60 to 6000 seconds per TCP listener (`tcp.idle_timeout.seconds`),
  fixed at 350 seconds for TLS listeners
  ([docs](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/update-idle-timeout.html)).
  The proxy stanza's `timeouts.client`/`server` default to 10 minutes, longer than that: idle
  database connections are cut by the NLB first. Either raise the listener's idle timeout (and, on
  Nitro v6 instances, the ENI's `TcpEstablishedTimeout`, whose default is also 350 seconds
  ([connection tracking](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html#connection-tracking-timeouts))),
  or have clients send TCP keepalives more often than every 5 minutes.

### Option B: PROXY protocol v2

Use this when the source address is rewritten before it reaches the proxy host: IP targets with
preservation off, targets reached through a Transit Gateway or peering, a second load balancer in
front. Enable `proxy_protocol_v2` on the target group; the NLB then prepends a PROXY v2 header with
the client address to every connection.

On the nfsync side:

- the listener gets `accept_proxy: true` and `allow`/`deny` lists; **HAProxy** enforces them on the
  address in the PROXY header (`tcp-request session reject`, see
  [Source filtering](proxy-mode.md#source-filtering));
- the filter policy on the listener port admits **only the NLB's private addresses** (the subnets
  the NLB has nodes in). This is essential, not cosmetic: anything that can open a connection to the
  port can send a forged PROXY header with any client address it likes.

What nftables can and can't do then:

| | Option A (preservation) | Option B (PROXY v2) |
|---|---|---|
| Who filters clients | nftables, every packet | HAProxy, new connections only |
| Revocation of established connections | yes (rules, conntrack, sockets) | no: connections opened before a list change stay up until they close |
| `max_staleness` / `on_failure` | apply | don't apply to listeners |
| nftables policy on the listener port | the client lists | only the NLB's subnets |
| Health check source to allow | NLB node IPs (safe list) | same |

Put the NLB in **dedicated small subnets** (a /28 per AZ) so "the NLB's subnets" contains nothing
else. Internet-facing NLBs take their private node addresses from the subnet; internal NLBs can be
given fixed private IPv4 addresses per subnet (`subnet_mapping.private_ipv4_address`).

**Health checks with PROXY v2: `/healthz` doesn't work, use a TCP check on the listener port.**
AWS documents that "after you enable proxy protocol, the proxy protocol header is also included in
health check connections from the load balancer" (without client information), and that targets
that can't parse it fail with errors like `HTTP 400`
([target group attributes](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-target-group-attributes.html)).
Tested on 2026-12-09 (us-east-1, instance targets, HTTP health check on port 9180 while the
listener port is 80): **this applies to an HTTP health check on a different port too.** A packet
capture on a proxy host showed each check connection to 9180 starting with the 23-byte PROXY v2
header (`LOCAL` command) followed by `GET /healthz HTTP/1.1` from `ELB-HealthChecker/2.0`.
nfsync's `/healthz` answers that with `400 Bad Request` (it does not accept a PROXY header), every
target turned unhealthy within a minute of enabling PROXY v2 on the target group, and the Auto
Scaling group (ELB health checks) started replacing hosts that were in fact serving traffic, while
`curl http://<host>:9180/healthz` from the host itself returned `200`.

The working setup is a **TCP health check on the listener port** (`port = "traffic-port"`):
HAProxy accepts the header there (`accept_proxy`), the nftables policy on the port admits the NLB
subnets, and the targets were healthy within about 40 s in the same test. It loses the `/healthz`
guarantee: a host counts as healthy as soon as HAProxy listens, possibly with a config from a
previous boot (see [proxy-mode.md](proxy-mode.md#load-balancer-health-check-and-the-safe-list)).
On a fresh host HAProxy only starts once nfsync has applied a manifest (the AMI's HAProxy unit
waits for the rendered config), which keeps most of the guarantee for new hosts. The Terraform
module's `health_check = { on_traffic_port = true }` sets this up, and the module warns at plan time about
an HTTP check together with `client_ip_mode = "proxy_protocol_v2"`. This is one more
reason to prefer option A.

If the service itself needs the client address, set `send_proxy_v2: true` on the backend (the
service must accept PROXY v2 on that port). This is independent of options A and B.

## Security groups

NLBs support security groups since August 2023
([docs](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/load-balancer-security-groups.html)).
Decide at creation: **an NLB created without a security group can never get one**; one created with
at least one can have its groups changed later. Facts from that page that matter here:

- The NLB's inbound rules filter clients before anything reaches the proxy hosts.
- Health checks are subject to the NLB group's **outbound** rules, so it needs an egress rule to the
  hosts on 9180 as well as on the listener port.
- A target's security group can reference the NLB's security group as its source, and "your
  targets accept traffic from your Network Load Balancer even if you enable client IP preservation".
  So the proxy hosts don't need client CIDRs in their own group.
- Without an NLB security group and with preservation on, the proxy hosts' group must admit the
  client addresses themselves (often `0.0.0.0/0` on the listener port, leaving the filtering to
  nftables).

Recommended split:

- **NLB security group** (optional but useful): coarse limits that rarely change, for example
  "only these countries' partner ranges" or "only 0.0.0.0/0 on 5432". It filters before traffic is
  even forwarded and is free.
- **Proxy host security group**: the listener port and the health check port 9180 from the NLB
  security group (this works with and without preservation), nothing else inbound. No SSH: use
  Systems Manager Session Manager (outbound only).
- **nftables (nfsync)**: the fine-grained, frequently changing lists, signed and versioned.

Connections through an NLB are always tracked by the EC2 security-group connection tracker, even
with "allow all" rules, and each instance type has a maximum number of tracked connections
([connection tracking](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html#automatic-tracking)).
This is a sizing limit, see [Sizing](#sizing).

## Health checks

Point the target group's health check at nfsync's `/healthz`, not at the listener port. `/healthz`
returns `200` only when the host enforces a config **and** HAProxy serves a config the agent
rendered; a fresh host in the baseline, or one whose proxy config could not be applied, answers
`503` and gets no traffic. A host whose config source is unreachable stays `200` (healthy but
stale), so a bucket or endpoint outage never takes the whole group out at once.

`listen` defaults to `127.0.0.1:9180`, which the NLB can't reach. Set it to `0.0.0.0:9180` and add
the health check sources to the safe list, because before the first manifest the host is in the
baseline (drop everything but the safe list) and the check must still get its `503`:

```json
"listen": "0.0.0.0:9180",
"safe_list": [
  { "name": "nlb-health", "proto": "tcp", "ports": [9180], "sources": ["10.20.0.0/28", "10.20.0.16/28"] }
]
```

The NLB's health checks come from its nodes' private addresses in the NLB subnets. Use those
subnets' CIDRs (or the VPC CIDR if the NLB shares subnets with other things). `/status` and
`/metrics` are served on the same port; the safe list and the security group decide who else can
read them.

Target group health check settings
([health checks](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/target-group-health-checks.html)):

| Setting | NLB default | Allowed | Recommended here |
|---|---|---|---|
| Protocol | TCP | TCP, HTTP, HTTPS | `HTTP` |
| Port | traffic port | any | `9180` (the `listen` port) |
| Path | `/` | | `/healthz` |
| Success codes | 200-399 | 200-599 | `200` |
| Interval | 30 s | 5-300 s | `10` s |
| Timeout | 6 s (HTTP) | 2-120 s | `5` s |
| Healthy threshold | 5 | 2-10 | `2` |
| Unhealthy threshold | 2 | 2-10 | `2` |

With these values a new host gets traffic about 20 s after it has applied its config, and a host is
taken out about 20 s after it starts answering `503`. Each NLB node checks every target, so a host
sees more requests than the interval suggests; `/healthz` is cheap.

If **every** target is unhealthy, the NLB fails open and sends traffic to all of them. That stays
safe here: a host that answers `503` is either in the baseline, which drops everything but the safe
list, or enforces its nftables config while HAProxy doesn't serve the agent's config, so clients are
still filtered and their connections fail or reach whatever HAProxy runs.

## Example: Terraform without the module (quick start)

The [module](#deploying-ami--terraform-module) builds this for you. This section shows the same
resources as plain Terraform, with the stock AL2023 AMI and a user-data script that installs
everything at boot: a quick start with nothing to build, and a reference for what the module does.
Illustrative, for the AWS provider v5 or later, AL2023 on Graviton (arm64). Variables such as the
VPC, subnets and route tables are assumed to exist. It uses client IP preservation (option A),
instance targets and one listener (PostgreSQL on 5432 to an RDS endpoint).

### Load balancer and target group

```hcl
resource "aws_security_group" "nlb" {
  name   = "nfsync-proxy-nlb"
  vpc_id = var.vpc_id
}

resource "aws_vpc_security_group_ingress_rule" "nlb_pg" {
  security_group_id = aws_security_group.nlb.id
  ip_protocol       = "tcp"
  from_port         = 5432
  to_port           = 5432
  cidr_ipv4         = "0.0.0.0/0" # coarse; nfsync does the fine-grained filtering
}

resource "aws_vpc_security_group_egress_rule" "nlb_to_proxies" {
  security_group_id            = aws_security_group.nlb.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
  referenced_security_group_id = aws_security_group.proxy.id
}

resource "aws_vpc_security_group_egress_rule" "nlb_health" {
  security_group_id            = aws_security_group.nlb.id
  ip_protocol                  = "tcp"
  from_port                    = 9180
  to_port                      = 9180
  referenced_security_group_id = aws_security_group.proxy.id
}

resource "aws_lb" "proxy" {
  name                             = "nfsync-proxy"
  load_balancer_type               = "network"
  internal                         = false
  subnets                          = var.nlb_subnet_ids # dedicated /28s, one per AZ
  security_groups                  = [aws_security_group.nlb.id]
  enable_cross_zone_load_balancing = false
}

resource "aws_lb_target_group" "pg" {
  name                 = "nfsync-proxy-pg"
  port                 = 5432
  protocol             = "TCP"
  target_type          = "instance"
  vpc_id               = var.vpc_id
  preserve_client_ip   = true
  proxy_protocol_v2    = false
  deregistration_delay = 120

  health_check {
    protocol            = "HTTP"
    port                = "9180"
    path                = "/healthz"
    matcher             = "200"
    interval            = 10
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 2
  }
}

resource "aws_lb_listener" "pg" {
  load_balancer_arn = aws_lb.proxy.arn
  port              = 5432
  protocol          = "TCP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.pg.arn
  }
}
```

For option B, use `target_type = "ip"`, `preserve_client_ip = false`, `proxy_protocol_v2 = true`,
a TCP health check on the listener port (`protocol = "TCP"`, `port = "traffic-port"`, no `path` or
`matcher`; see [Option B](#option-b-proxy-protocol-v2)), and `accept_proxy` on the listener
(below).

### Proxy hosts

```hcl
resource "aws_security_group" "proxy" {
  name   = "nfsync-proxy-hosts"
  vpc_id = var.vpc_id
}

# Referencing the NLB's security group admits client traffic even with client IP preservation.
resource "aws_vpc_security_group_ingress_rule" "proxy_pg" {
  security_group_id            = aws_security_group.proxy.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
  referenced_security_group_id = aws_security_group.nlb.id
}

resource "aws_vpc_security_group_ingress_rule" "proxy_health" {
  security_group_id            = aws_security_group.proxy.id
  ip_protocol                  = "tcp"
  from_port                    = 9180
  to_port                      = 9180
  referenced_security_group_id = aws_security_group.nlb.id
}

resource "aws_vpc_security_group_egress_rule" "proxy_all" {
  security_group_id = aws_security_group.proxy.id
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0" # backends, S3 endpoint, DNS
}

data "aws_ssm_parameter" "al2023_arm64" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
}

resource "aws_launch_template" "proxy" {
  name_prefix   = "nfsync-proxy-"
  image_id      = data.aws_ssm_parameter.al2023_arm64.value
  instance_type = "t4g.small"

  iam_instance_profile { name = aws_iam_instance_profile.proxy.name }

  network_interfaces {
    associate_public_ip_address = false
    security_groups             = [aws_security_group.proxy.id]
  }

  metadata_options {
    http_tokens                 = "required" # IMDSv2 only
    http_put_response_hop_limit = 1
  }

  block_device_mappings {
    device_name = "/dev/xvda"
    ebs {
      volume_size = 8
      volume_type = "gp3"
      encrypted   = true
    }
  }

  credit_specification { cpu_credits = "standard" } # see Sizing

  user_data = base64encode(templatefile("${path.module}/user-data.sh.tftpl", {
    bucket         = var.config_bucket
    nfsync_version = "0.1.0"
    agent_json     = file("${path.module}/agent.json")
  }))
}

resource "aws_autoscaling_group" "proxy" {
  name                      = "nfsync-proxy"
  min_size                  = 2
  max_size                  = 4
  desired_capacity          = 2
  vpc_zone_identifier       = var.proxy_subnet_ids # private, one per AZ, same AZs as the NLB
  target_group_arns         = [aws_lb_target_group.pg.arn]
  health_check_type         = "ELB"
  health_check_grace_period = 300

  launch_template {
    id      = aws_launch_template.proxy.id
    version = aws_launch_template.proxy.latest_version
  }

  instance_refresh {
    strategy = "Rolling"
    preferences {
      min_healthy_percentage = 100
      max_healthy_percentage = 200 # launch the replacement before terminating
    }
  }
}
```

### User data

`user-data.sh.tftpl`. The hosts have no internet access, so the release files are mirrored into the
config bucket (`s3://<bucket>/releases/`) by CI after verifying them, and verified again on the
host. `dnf` reaches the Amazon Linux 2023 repositories through the S3 gateway endpoint
(the repositories are S3 buckets, `al2023-repos-<region>-...`; if the endpoint has a restrictive
policy, allow them, see
[updating without internet access](https://repost.aws/knowledge-center/ec2-al1-al2-update-yum-without-internet)).
For production, use the [AMI](../packaging/packer/README.md) built with the same steps, so a host
doesn't depend on downloads at boot.

```bash
#!/bin/bash
set -euo pipefail
v="${nfsync_version}" arch=arm64
dir=$(mktemp -d) && cd "$dir"

dnf install -y haproxy unzip

# nfsync release, mirrored to S3; verify the signature and the checksum (as in the README).
for f in "nfsync_$${v}_linux_$${arch}.zip" "nfsync_$${v}_SHA256SUMS" "nfsync_$${v}_SHA256SUMS.sig" release-signing-key.asc; do
  aws s3 cp --only-show-errors "s3://${bucket}/releases/v$${v}/$f" .
done
export GNUPGHOME="$dir/gnupg" && install -d -m 0700 "$GNUPGHOME"
# --no-autostart: AL2023's gnupg2-minimal has no gpg-agent; without it --import exits 2.
gpg --batch --no-autostart --import release-signing-key.asc
status=$(gpg --batch --no-autostart --status-fd 1 --verify "nfsync_$${v}_SHA256SUMS.sig" "nfsync_$${v}_SHA256SUMS")
grep -Eq '^\[GNUPG:\] VALIDSIG .*997F4330460FBB04B967FF0E5F4050088E1457E9' <<<"$status"  # README's key
sha256sum --ignore-missing -c "nfsync_$${v}_SHA256SUMS"
unzip -o "nfsync_$${v}_linux_$${arch}.zip" nfsync && install -m 0755 nfsync /usr/bin/nfsync
aws s3 cp --only-show-errors --recursive "s3://${bucket}/releases/v$${v}/systemd/" /etc/systemd/system/

# Agent config.
install -d -m 0700 /etc/nfsync
cat > /etc/nfsync/agent.json <<'EOF'
${agent_json}
EOF
chmod 0600 /etc/nfsync/agent.json

# HAProxy runs the config nfsync maintains (proxy-mode.md, "Setting up a proxy host").
install -d -m 0755 /etc/haproxy/nfsync
install -d /etc/systemd/system/haproxy.service.d
cat > /etc/systemd/system/haproxy.service.d/nfsync.conf <<'EOF'
[Service]
Environment=CONFIG=/etc/haproxy/nfsync/current/haproxy.cfg
LimitNOFILE=1048576
EOF

# Proxy mode writes config_dir and reloads HAProxy from the sandboxed nfsync.service: this is
# the drop-in shipped as packaging/systemd/nfsync.service.d/proxy.conf.
install -d /etc/systemd/system/nfsync.service.d
cat > /etc/systemd/system/nfsync.service.d/proxy.conf <<'EOF'
[Service]
ExecStartPre=+/usr/bin/install -d -m 0755 /etc/haproxy/nfsync
ReadWritePaths=-/etc/haproxy/nfsync
EOF
# SELinux enforcing (not the AL2023 default): let HAProxy reach backends on any port.
if [ "$(getenforce 2>/dev/null)" = Enforcing ]; then setsebool -P haproxy_connect_any 1; fi

# Connection tracking table for the proxied connections (see Sizing).
echo nf_conntrack > /etc/modules-load.d/nfsync-proxy.conf
echo 'net.netfilter.nf_conntrack_max = 262144' > /etc/sysctl.d/90-nfsync-proxy.conf
modprobe nf_conntrack && sysctl --system >/dev/null

systemctl daemon-reload
systemctl stop haproxy                 # Debian/Ubuntu start it with the stock config; a reload keeps that
systemctl enable haproxy               # fails to start until nfsync has written a config: fine
systemctl enable --now nfsync-baseline.service nfsync.service
```

(`$${...}` is Terraform's escape for a literal `${...}`; `${bucket}`, `${nfsync_version}` and
`${agent_json}` are template variables. The `grep` makes the script fail unless the checksums
were signed by the release key whose fingerprint the README lists, whatever else is in the keyring.
CI runs the same verification before mirroring the files, and mirrors `nfsync.service` and
`nfsync-baseline.service` from `packaging/systemd/` at the release tag into `systemd/`.)

`haproxy -c` and `proxy.reload_command` run inside `nfsync.service`'s sandbox: root with only
`CAP_NET_ADMIN`, no new privileges, read-only file system except `state_dir` and `config_dir`,
`SystemCallFilter=@system-service`, `MemoryDenyWriteExecute=yes`. The default reload command
(`systemctl`, which asks PID 1 to do the work) is unaffected; a custom command that writes files,
needs other capabilities or JIT-compiles code must do so through systemd too, or the unit needs a
drop-in that loosens exactly what it needs. Files HAProxy's config refers to (certificates) must be
readable by root without `CAP_DAC_OVERRIDE` for `haproxy -c` to pass.

### Agent config (`agent.json`)

```json
{
  "environment": "prod-proxy",
  "mode": "proxy",
  "source": { "url": "s3://acme-nfsync/prod-proxy/", "region": "us-east-1" },
  "trigger": { "type": "pull", "interval": "60s", "jitter_percent": 20 },
  "signing": { "public_keys": [ { "key_id": "prod-2026", "public_key": "<printed by nfsync keygen>" } ] },
  "listen": "0.0.0.0:9180",
  "safe_list": [
    { "name": "nlb-health", "proto": "tcp", "ports": [9180], "sources": ["10.20.0.0/28", "10.20.0.16/28"] }
  ],
  "default_inbound": "drop",
  "proxy": {
    "config_dir": "/etc/haproxy/nfsync",
    "reload_command": ["systemctl", "reload-or-restart", "haproxy"],
    "check_timeout": "10s"
  }
}
```

No SSH entry: Session Manager connects outbound. If you scrape `/metrics` from Prometheus, add its
addresses to the safe list (see [Metrics](agent-config.md#scraping-from-a-prometheus-server)).

### Manifest

The `environment` must equal the agent's. Option A: nftables filters clients on 5432.

```json
{
  "schema_version": 1, "version": 1, "environment": "prod-proxy", "expires": "2026-12-15T00:00:00Z",
  "filter": {
    "policies": [
      { "name": "pg-clients", "ports": { "tcp": [5432] }, "mode": "allow_listed",
        "allow": ["partners", "office"], "deny": ["abuse"] }
    ],
    "lists": {
      "partners": { "ref": "lists/partners.<sha256>.txt", "sha256": "<sha256>" },
      "office":   { "ref": "lists/office.<sha256>.txt",   "sha256": "<sha256>" },
      "abuse":    { "ref": "lists/abuse.<sha256>.txt",    "sha256": "<sha256>" }
    }
  },
  "proxy": {
    "listeners": [
      { "name": "postgres", "port": 5432, "backend": "rds" }
    ],
    "backends": [
      { "name": "rds", "servers": [
          { "name": "writer", "address": "mydb.cluster-abc123.us-east-1.rds.amazonaws.com:5432" } ] }
    ],
    "timeouts": { "connect": "5s", "client": "30m", "server": "30m" }
  }
}
```

The 30-minute timeouts only help if the NLB idle timeout is raised as well (see
[Idle timeout](#option-a-client-ip-preservation-recommended)). The RDS endpoint is a DNS name:
HAProxy resolves it when it loads the config, so an unresolvable name makes `haproxy -c` fail and
the manifest is rejected. The rendered config has no `resolvers` section, so HAProxy keeps the
addresses it resolved at load time: after an RDS failover the cluster endpoint points elsewhere, but
the proxy hosts keep connecting to the old address until HAProxy reloads, and nfsync reloads only
when the rendered config changes. Make a failover runbook step of reloading HAProxy on every proxy
host (`systemctl reload haproxy` through Session Manager `send-command`), or use IP addresses that
don't move.

Option B variant (target group with PROXY v2): the nftables policy admits only the NLB subnets, and
HAProxy filters clients.

```json
"filter": {
  "policies": [
    { "name": "pg-from-nlb", "ports": { "tcp": [5432] }, "mode": "allow_listed", "allow": ["nlb-subnets"] }
  ],
  "lists": {
    "nlb-subnets": { "ref": "lists/nlb-subnets.<sha256>.txt", "sha256": "<sha256>" },
    "partners":    { "ref": "lists/partners.<sha256>.txt",    "sha256": "<sha256>" },
    "abuse":       { "ref": "lists/abuse.<sha256>.txt",       "sha256": "<sha256>" }
  }
},
"proxy": {
  "listeners": [
    { "name": "postgres", "port": 5432, "backend": "rds", "accept_proxy": true,
      "allow": ["partners"], "deny": ["abuse"] }
  ],
  "backends": [ ... as above ... ]
}
```

### HAProxy version

The rendered config needs **HAProxy 2.4 or newer** (`default-path config`).

Distribution packages (checked 2026-12-08):

| Distribution | HAProxy | Enough? |
|---|---|---|
| Amazon Linux 2023 (2023.12) | 3.0.x ([package list](https://docs.aws.amazon.com/linux/al2023/release-notes/all-packages-AL2023.12.html)) | yes |
| Ubuntu 24.04 | 2.8.x | yes |
| Debian 12 | 2.6.x | yes |
| Debian 13 | 3.0.x | yes |
| AlmaLinux / Rocky / RHEL 9 | 2.8.x | yes |
| AlmaLinux / Rocky / RHEL 10 | 3.0.x | yes |
| AlmaLinux / Rocky / RHEL 8 | **1.8.x** | **no** |

On the RHEL 8 family, move the proxy hosts to AL2023 or an EL9/EL10 image (they hold no state, so
this is just a new launch template), or install a newer HAProxy from a third-party RPM build or
from source. For a newer branch on Debian/Ubuntu, the community
packages at [haproxy.debian.net](https://haproxy.debian.net/) (for example `ppa:vbernat/haproxy-3.2`
on Ubuntu) follow the upstream LTS branches. Upstream LTS branches as of this writing are 3.4
(June 2026), 3.2 and 3.0 ([haproxy.org](https://www.haproxy.org/)); nfsync's renderer is tested
against 3.2.

## IAM and the S3 source

The S3 source only calls `GetObject` (conditional, with `If-None-Match`). `ListBucket` is optional:
without it S3 answers a missing object with `403` instead of `404`, which makes `/status` less clear
([s3.md](sources/s3.md#iam-policy-agents)). Instance role:

```hcl
resource "aws_iam_role" "proxy" {
  name = "nfsync-proxy"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "ec2.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "proxy_config" {
  role = aws_iam_role.proxy.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = "s3:GetObject"
        Resource = [
          "arn:aws:s3:::${var.config_bucket}/prod-proxy/*",
          "arn:aws:s3:::${var.config_bucket}/releases/*",
        ]
      },
      {
        Effect    = "Allow"
        Action    = "s3:ListBucket"
        Resource  = "arn:aws:s3:::${var.config_bucket}"
        Condition = { StringLike = { "s3:prefix" = ["prod-proxy/*"] } }
      },
    ]
  })
}

# Session Manager instead of SSH (optional).
resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.proxy.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "proxy" {
  name = "nfsync-proxy"
  role = aws_iam_role.proxy.name
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = var.vpc_id
  service_name      = "com.amazonaws.us-east-1.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = var.private_route_table_ids
}
```

Add `kms:Decrypt` on the key if the bucket uses SSE-KMS. Never give the hosts `PutObject`: only
CI publishes, with its own credentials. A bucket policy that denies `GetObject` unless
`aws:SourceVpce` is the endpoint keeps the manifest readable only from inside the VPC (CI then needs
its own allow).

Session Manager without a NAT gateway needs interface endpoints (`ssm`, `ssmmessages`, `ec2messages`)
in the proxy subnets, which are billed per hour and AZ; leave them out if you don't need shell
access, and debug through `/status`.

## Sizing

HAProxy in TCP mode does very little per byte: it splices data between two sockets. On the instance
sizes below, CPU is rarely the first limit. These are:

1. **Network bandwidth.** Every byte crosses the proxy host twice (client side and service side).
   Small instances have a low **baseline** bandwidth and burst above it on network credits for a
   limited time.
2. **Tracked connections.** Each proxied connection is two kernel conntrack entries (client → proxy,
   proxy → service), plus entries in TIME_WAIT for a while after close. EC2 also tracks every
   NLB connection at the hypervisor, with a per-instance-type maximum.
3. **Memory per connection.** HAProxy allocates buffers per active connection (up to two
   `tune.bufsize` buffers, 16 KB each by default, while data is in flight), plus kernel socket
   buffers. Plan roughly 50-100 KB per busy connection, much less for idle ones.

Instance types to start from (us-east-1 on-demand Linux, example prices checked 2026-12-08;
bandwidth from the
[general purpose](https://docs.aws.amazon.com/ec2/latest/instancetypes/gp.html) and
[compute optimized](https://docs.aws.amazon.com/ec2/latest/instancetypes/co.html) specifications):

| Tier | Graviton (arm64) | x86 equivalent | vCPU / GiB | Baseline / burst Gbit/s | $/hour (Graviton / x86) |
|---|---|---|---|---|---|
| Small: low steady traffic, bursts | `t4g.small` | `t3.small` | 2 / 2 | 0.128 / 5 | 0.0168 / 0.0208 |
| Small, more connections | `t4g.medium` | `t3.medium` | 2 / 4 | 0.256 / 5 | 0.0336 / - |
| Medium: steady traffic | `c7g.large`, `c8g.large` | `c7i.large` | 2 / 4 | 0.937 / 12.5 (c7i: 0.781) | 0.0725, 0.07976 / 0.08925 |
| Medium, many idle connections | `m7g.large` | `m7i.large` | 2 / 8 | 0.937 / 12.5 (m7i: 0.781) | 0.0816 / 0.1008 |
| High bandwidth | `c7gn.large` and up | `c7i`/`c6in` larger sizes | 2 / 4 | 6.25 / 30 | 0.1248 / - |

How to read it:

- Size on **baseline** bandwidth, not "up to". Burst lasts minutes, not hours, and then the
  instance drops to the baseline. Since every byte passes the host twice, keep the service's
  sustained throughput well below the baseline (around half is a reasonable target).
- t4g/t3 suit a proxy tier with modest steady traffic (a database for internal or partner clients,
  an admin endpoint). Steady traffic of more than a few tens of Mbit/s per host belongs on
  c7g/c8g.
- Memory decides only with very many concurrent connections; m7g doubles it at a small premium.
- Scale **out** (more hosts per AZ) before scaling up when connection counts are the limit; scale
  up when bandwidth is.

### CPU credits on t4g

Burstable instances earn CPU credits below their baseline and spend them above it. In **standard**
mode a host that runs out is throttled to the baseline; in **unlimited** mode (the default for T4g
launched without a credit specification) it keeps running and you pay for the surplus credits
(example: $0.04 per vCPU-hour for T4g in us-east-1,
[EC2 on-demand pricing](https://aws.amazon.com/ec2/pricing/on-demand/)).
For a proxy tier, prefer standard mode plus a `CPUCreditBalance` alarm: a sustained spike then
shows up as an alarm, not as a bill. If the balance keeps draining, move to c7g/c8g. Network
bursting is separate from CPU credits and can't be bought: when the network burst is used up, the
instance drops to its baseline bandwidth.

### Connection tracking and file descriptors

- **Kernel conntrack.** Check `sysctl net.netfilter.nf_conntrack_max` and
  `net.netfilter.nf_conntrack_count`. Size the maximum for at least 2 × peak concurrent connections
  plus TIME_WAIT churn (connections per second × 120 s, the default TIME_WAIT conntrack timeout),
  with headroom. Each entry costs a few hundred bytes of kernel memory, so 262,144 entries is well under
  100 MB. A full table drops new connections (`nf_conntrack: table full` in the kernel log).
- **nfsync revocation** skips a policy's kills when they would exceed `max_conntrack_percent` of the
  table (default 20%), so a much larger table than needed does no harm.
- **EC2 connection tracking.** Watch the ENA counters `conntrack_allowance_available` and
  `conntrack_allowance_exceeded` (`ethtool -S eth0`); exceeding the allowance drops packets. Scale
  out or up when the available count gets low
  ([connection tracking allowances](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html#connection-tracking-throttling)).
  `bw_in_allowance_exceeded`, `bw_out_allowance_exceeded` and `pps_allowance_exceeded` show when the
  instance's bandwidth or packet rate was the limit
  ([ENA metrics](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitoring-network-performance-ena.html)).
- **HAProxy `maxconn` and file descriptors.** The rendered config sets no `maxconn`, so HAProxy
  derives the global limit from its file descriptor limit (`ulimit -n`) and frontends have no limit
  of their own. Raise `LimitNOFILE` in the HAProxy unit drop-in (as in the user data above) so the
  file descriptor limit, not a low default, decides; every proxied connection uses two descriptors.
  To set an explicit limit, pass `-n <maxconn>` on HAProxy's command line through the unit's extra
  options variable (typically `OPTIONS` in `/etc/sysconfig/haproxy` on the RHEL family and AL2023,
  `EXTRAOPTS` in `/etc/default/haproxy` on Debian/Ubuntu; check `systemctl cat haproxy`); there is
  no nfsync setting for it.

### Load test before choosing

1. Deploy two proxy hosts of the candidate type behind the NLB, with a test backend that behaves
   like the real service (an `iperf3 -s` for throughput; a small TCP or HTTP echo server for
   connection rate).
2. From a few client instances (outside the target group, to avoid hairpinning) drive the expected
   peak and then double it: `iperf3 -c <nlb> -p <port> -P 16 -t 600` for bandwidth (run longer than
   the burst lasts: 10 minutes or more on t4g), and a connection-rate tool such as `wrk` with
   `Connection: close` or `tcpkali` for new connections per second and concurrent connections.
3. While it runs, watch on the hosts: CPU and `CPUCreditBalance`, `ethtool -S eth0 | grep
   allowance`, `nf_conntrack_count`, HAProxy's memory, and on the NLB: `ActiveFlowCount`,
   `NewFlowCount`, `ProcessedBytes`, `TCP_Target_Reset_Count`.
4. Pick the smallest type that holds twice the expected peak with **one AZ's hosts gone** (with two
   hosts: one host carries everything).

## Keeping costs down

- **Graviton.** t4g, c7g/c8g and m7g cost less per hour than the comparable x86 types and nfsync
  ships an `arm64` build.
- **Right-size, then commit.** Proxy hosts run around the clock at a steady size: once the load test
  has settled the type, cover them with a Compute Savings Plan or EC2 Instance Savings Plan
  (or Reserved Instances). Compute Savings Plans give up to 66% off on-demand and also cover a
  later change of instance family; EC2 Instance Savings Plans up to 72% for one family in one Region
  ([plan types](https://docs.aws.amazon.com/savingsplans/latest/userguide/plan-types.html)).
- **Spot is not recommended for this tier.** A Spot host gets a two-minute interruption notice; the
  connections it carries (often long-lived: databases, streams) are cut when it goes, and with two
  hosts one interruption halves capacity while the replacement boots, applies its config and passes
  the health check. Spot can be acceptable for a large group of short-lived connections, as a
  minority of capacity in a mixed-instances group with an on-demand base of at least one host per
  AZ, and with capacity rebalancing turned on.
- **Keep cross-zone load balancing off** (the NLB default) and run hosts in every AZ the NLB is in.
  With it on, traffic the NLB sends to another AZ incurs EC2 inter-AZ data transfer charges
  ([attributes](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-load-balancer-attributes.html)).
  For clients inside the VPC, `dns_record.client_routing_policy = availability_zone_affinity` keeps
  them on their own AZ's NLB node too (Route 53 Resolver clients only). The proxy → service hop can
  still cross AZs (an RDS writer lives in one AZ); that traffic is billed whatever the NLB does.
- **No NAT gateway for config fetches.** The S3 gateway endpoint is free and carries both the
  manifest fetches and the AL2023 package repositories. A NAT gateway costs per hour and per GB
  processed. Example: $0.045 per hour per NAT gateway plus $0.045 per GB processed, so two (one
  per AZ) cost about $66 per month before any traffic
  ([VPC pricing](https://aws.amazon.com/vpc/pricing/)).
- **No public IPv4 on proxy hosts.** Public IPv4 addresses are billed per hour, in use or not.
  Example: $0.005 per address-hour, about $3.65 per month each
  ([VPC pricing](https://aws.amazon.com/vpc/pricing/)).
- **Small gp3 root volumes.** 8 GB is enough: nfsync's state is small and HAProxy writes no logs
  with the rendered config. Example: gp3 at $0.08 per GB-month is $0.64 per host
  ([EBS pricing](https://aws.amazon.com/ebs/pricing/)).
- **CloudWatch.** Basic EC2 and NLB metrics are free. Every custom metric costs per month, and in an
  ASG each replaced instance with a per-instance dimension creates new metrics; publish only what
  you alert on (for example `nfsync_configured`, `nfsync_stale_seconds`, `nfsync_proxy_applied`,
  `nfsync_rollbacks_total`), aggregated by ASG rather than by instance. Logs are billed per GB
  ingested. Example: $0.30 per custom metric-month (first 10,000), $0.50 per GB of standard logs
  ingested ([CloudWatch pricing](https://aws.amazon.com/cloudwatch/pricing/)).

### NLB pricing

An NLB is billed per hour plus per **NLCU-hour**; for each hour you pay for the dimension with
the highest usage ([ELB pricing](https://aws.amazon.com/elasticloadbalancing/pricing/); example
us-east-1 prices checked 2026-12-08):

| | Price (example) |
|---|---|
| NLB-hour | $0.0225 |
| NLCU-hour | $0.006 |

| One NLCU per hour is | TCP | TLS | UDP |
|---|---|---|---|
| New connections per second | 800 | 50 | 400 |
| Active connections | 100,000 | 3,000 | 50,000 |
| Processed bytes | 1 GB | 1 GB | 1 GB |

For most TCP proxies the processed bytes dominate. A TLS listener is much more expensive per
connection (and its idle timeout is fixed at 350 s), another reason to pass TLS through on a TCP
listener. One NLB can carry several listeners (ports) for the same proxy hosts: you pay its hourly
charge once.

### Example: small 2-AZ deployment

Assumptions: us-east-1, on-demand, 730 hours per month, prices as of 2026-12-08; two `t4g.small`
proxy hosts (one per AZ) with 8 GB gp3 roots, one internet-facing NLB in two AZs, cross-zone off,
500 GB per month through the NLB, S3 gateway endpoint (no NAT), no public IPs on the hosts, no
Session Manager endpoints, a handful of CloudWatch alarms on free metrics.

| Item | Calculation | Per month |
|---|---|---|
| EC2 | 2 × $0.0168 × 730 | $24.53 |
| EBS gp3 | 2 × 8 GB × $0.08 | $1.28 |
| NLB hours | $0.0225 × 730 | $16.43 |
| NLCUs | 500 GB / 730 h ≈ 0.68 NLCU × $0.006 × 730 | $3.00 |
| NLB public IPv4 (one per AZ) | 2 × $0.005 × 730, if billed for the NLB's addresses | $7.30 |
| S3 requests | 2 hosts × one conditional GET per minute | cents |
| **Total** | | **about $53** |

Not included: data transfer out to the internet and between AZs (proxy → service), which depend
on the traffic and are the same with any front end, and CPU surplus credits (none in standard mode).
With `c7g.large` instead of `t4g.small` the EC2 line is about $106 and the total about $134. A
Savings Plan reduces the EC2 line. For comparison: NAT gateways in both AZs would add about $66,
public IPs on the two hosts about $7, and AWS Network Firewall endpoints in two AZs about $577
(2 × $0.395 × 730) plus $0.065 per GB processed
([Network Firewall pricing](https://aws.amazon.com/network-firewall/pricing/)).

## AWS WAF, Shield and Network Firewall

**AWS WAF does not support Network Load Balancers.** The resource types a WAF web ACL (protection
pack) can protect are CloudFront distributions and, regionally, Application Load Balancers, API
Gateway REST APIs, AppSync GraphQL APIs, Cognito user pools, App Runner services, Verified Access
instances, Amplify apps, Amazon Bedrock AgentCore Gateways and Elastic Load Balancing for Envoy
proxy ([resources AWS WAF can protect](https://docs.aws.amazon.com/waf/latest/developerguide/how-aws-waf-works-resources.html),
checked 2026-12-08). WAF inspects HTTP requests; an NLB forwards TCP and has nothing for it to
inspect.

What to use instead:

| Need | Use |
|---|---|
| HTTP/HTTPS service with L7 rules (IP sets, rate limiting, managed rules) | An **ALB with WAF** instead of the NLB, or in front of the service. nfsync's proxy mode is TCP only, so it doesn't add to this; nfsync in filter mode on the service hosts still can. |
| Public HTTP(S) with global clients | **CloudFront + WAF**, with the origin accepting only CloudFront (the AWS-managed CloudFront origin-facing prefix list in the origin's security group). |
| DDoS protection for the NLB | **Shield Standard** is automatic for all AWS customers at no extra charge ([docs](https://docs.aws.amazon.com/waf/latest/developerguide/ddos-standard-summary.html)). **Shield Advanced** protects an NLB only **through Elastic IP addresses** associated with it, not as an NLB resource ([protections by resource type](https://docs.aws.amazon.com/waf/latest/developerguide/ddos-protections-by-resource-type.html)): give the internet-facing NLB an Elastic IP per subnet (`subnet_mapping { allocation_id = ... }`) and protect those. Advanced is IPv4 only and has a monthly subscription fee. |
| Managed stateful inspection for a whole VPC | **AWS Network Firewall** in front of the NLB subnets (routed through firewall endpoints). Much more expensive than this setup (see the cost example) and managed through AWS APIs. |
| L3/L4 allow and deny lists, large, fast-changing, signed, shared with non-AWS hosts | **nfsync's lists** on the proxy hosts (this guide), optionally behind an NLB security group for the coarse rules. |

In short: for TCP services, the NLB's security group plus nfsync's lists are the IP-level control,
and Shield handles volumetric DDoS. For HTTP, put WAF on an ALB or CloudFront.

## Operations

### Changing the config

Manifest changes need no deployment: every host pulls within `trigger.interval` (60 s ± 20%),
applies nftables and HAProxy together, and reloads HAProxy only when the rendered config changed.
A reload is graceful: established connections stay on the old HAProxy workers until they close,
new ones go to the new workers. The NLB is not involved and its health checks keep passing.

### Rolling out new hosts (AMI, nfsync or HAProxy version)

Change the launch template and start an
[instance refresh](https://docs.aws.amazon.com/autoscaling/ec2/userguide/asg-instance-refresh.html)
with `min_healthy_percentage = 100` and `max_healthy_percentage = 200`: the ASG launches a
replacement first, waits until it passes the NLB health check (`/healthz` `200`: config enforced
and HAProxy serving it), then deregisters and terminates an old host. Use checkpoints for a
canary step if you like.

A new host fetches the **latest** published manifest. If that manifest is rejected on the new host
(bad signature, expired, `haproxy -c` fails because a backend name doesn't resolve), the host stays
in the baseline with `/healthz` `503` and never receives traffic. After
`health_check_grace_period` the ASG (with `health_check_type = "ELB"`) replaces it, the replacement
fails the same way, and the refresh makes no progress while the old hosts keep serving with their
last-known-good config. Set an alarm on `UnHealthyHostCount` or use the refresh's auto rollback,
fix the manifest, and the next replacement comes up. Keep the published manifest's `expires` well
ahead: a host can't come up with an expired manifest.

### Draining

When a host is deregistered (scale-in, instance refresh, unhealthy), the NLB stops sending it new
connections and lets existing ones continue for the **deregistration delay** (300 s by default; 120 s
in the example). After that they are closed if
`deregistration_delay.connection_termination.enabled` is set, otherwise they continue until they end
or the host is terminated. Set the delay to what your clients' longest connections need, or accept
that they reconnect. This is independent of HAProxy reloads, which never drain the host.

**Unhealthy targets.** By default the NLB closes a target's existing connections as soon as the
target turns unhealthy (`target_health_state.unhealthy.connection_termination.enabled`, default on;
[target group attributes](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-target-group-attributes.html)).
Here "unhealthy" means `/healthz` failed twice, which also happens when only the **agent** is down
(stopped for maintenance, an upgrade gone wrong) while HAProxy still forwards fine. To keep
connections over a short agent outage, turn the termination off and set
`target_health_state.unhealthy.draining_interval_seconds` (in Terraform, the target group's
`target_health_state` block) to how long existing connections may continue. `nfsync.service`
restarts the agent after 5 s and a restarted agent answers `200` at once from last-known-good, so a
crash alone rarely reaches two failed checks.

### Watching

- `/status` on each host (via Session Manager: `nfsync status`, or `curl` from inside the VPC):
  `config_version`, `stale_seconds`, `last_error`, `last_rollback`, and `proxy` (`applied`,
  `config_version`, `last_reload_result`, `last_error`).
- `/metrics`: alert on the [example alerts](agent-config.md#example-alerts) plus
  `nfsync_proxy_applied == 0` and `increase(nfsync_proxy_reload_total{result="error"}[1h]) > 0`.
- NLB metrics (free): `HealthyHostCount` and `UnHealthyHostCount` per target group and AZ. An
  unhealthy host means `/healthz` is `503`: never configured, or HAProxy is not serving the agent's
  config.

### When a manifest is rejected or rolled back

From [proxy-mode.md](proxy-mode.md#failure-behaviour) and decision D18:

| Situation | Effect on the NLB |
|---|---|
| Manifest fails validation, signature, expiry or `haproxy -c` | Nothing changes on any host. Hosts keep the previous config, stay healthy, report `last_error`. |
| Reload fails or a listener doesn't accept connections after it | The previous HAProxy config **and** the nftables change of the same manifest are rolled back; `nfsync_rollbacks_total` increases; the manifest isn't retried until a different one is published. Hosts stay healthy on the old config. |
| Rollback timer reverts a structural nftables change | The previous HAProxy config is restored too. |
| Config bucket or endpoint unreachable | Hosts keep last-known-good and stay healthy; `nfsync_stale_seconds` grows. New hosts can't start: they have nothing to apply and stay `503`. |
| A new host can't apply the proxy config (e.g. backend DNS not ready at boot) | nftables is applied, `/healthz` stays `503`, retried every pass; the host gets traffic once it succeeds. |

So a bad manifest never removes healthy hosts from the NLB; it shows up as errors in `/status` and
the metrics, and as stalled scale-outs or refreshes.

## Limitations

What this setup needs that nfsync doesn't provide (as of M6):

- **No HAProxy tuning in the manifest or agent config:** no `maxconn`, `nbthread`, `hard-stop-after`,
  buffer sizes or stats socket. Use HAProxy command-line options and the unit's limits.
- **No HAProxy logging** is rendered, so there are no connection logs from the proxy tier.
- **TCP only.** No HTTP mode (no `X-Forwarded-For`, no L7 rules) and no UDP proxying; see
  [UDP](proxy-mode.md#udp).
- **No AWS integration.** nfsync doesn't read the NLB's addresses or register targets: the NLB
  subnets in the safe list and in an `nlb-subnets` list are maintained by you.
- **No DNS re-resolution.** Backend server names are resolved when HAProxy loads the config (no
  `resolvers` section), so DNS changes such as an RDS failover need a manual reload.
- **`/healthz` doesn't reflect backend health.** A host whose HAProxy backend servers are all down
  still passes the NLB check (every host would be in the same state anyway).
