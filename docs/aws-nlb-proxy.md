# Proxy mode on AWS: NLB → proxy hosts → service

This guide puts a TCP service that can't run the agent (an RDS database, an appliance, a legacy
host, a service in another VPC) behind an AWS Network Load Balancer and an Auto Scaling group of
**proxy hosts**, each running nfsync in [proxy mode](proxy-mode.md): the agent (`nfsync.service`)
and the built-in proxy (`nfsync-proxy.service`). Read [proxy-mode.md](proxy-mode.md) first: this
page only adds what is specific to AWS. Setting names, defaults and failure behaviour are the ones
documented there and in the [agent configuration reference](agent-config.md).

AWS facts (defaults, quotas, prices) were checked against the AWS documentation on 2026-12-08 and
are linked where they matter. AWS changes them; check the linked pages before you rely on a number.
Prices are **examples** for us-east-1, on-demand, as of that date.

## Contents

- [Architecture](#architecture)
- [Deploying: AMI + Terraform module](#deploying-ami--terraform-module)
- [When to use this pattern](#when-to-use-this-pattern)
- [Client IP: preservation or PROXY protocol](#client-ip-preservation-or-proxy-protocol)
- [UDP listeners](#udp-listeners)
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
            ┌────────────────────────────────────────────────────────────────────────────┐
            │  public subnets (NLB nodes)      private subnets (proxy hosts, ASG)        │
 clients ──►│  NLB  :5432 TCP  ─────────────►  AZ a: nftables ─► nfsync proxy :5432 ─────┼──► service
 (internet  │  (one node per AZ,               AZ b: nftables ─► nfsync proxy :5432 ─────┼──► (RDS, appliance,
  or VPC)   │   cross-zone off)   HTTP check ──► proxy /healthz :9181                    │     other VPC ...)
            │                                  agent (nfsync run) :9180 loopback         │
            │                                     │                                      │
            │                  S3 gateway endpoint ◄┘ fetch signed manifest + lists      │
            └────────────────────────────────────────────────────────────────────────────┘
                                       ▲
                     CI: nfsync build / sign / publish  ──►  s3://acme-nfsync/prod-proxy/
```

- The NLB forwards TCP to the proxy hosts. It does not filter by client address itself (apart from
  its optional security group, see below).
- On each proxy host, the agent fetches and verifies the manifest, filters clients with nftables on
  the listener ports (the filter stanza's policies), and then hands the manifest's `proxy` stanza
  and the lists its listeners use to the proxy. The proxy applies it in place and acknowledges it;
  a config the proxy rejects is rolled back together with the nftables change.
- The proxy runs as its own unprivileged unit. It keeps serving its last config while the agent is
  stopped or restarted, so agent restarts and upgrades don't touch proxied connections.
- The NLB health check asks the **proxy's** `/healthz` on port 9181, which is `200` only when the
  proxy serves a config the agent handed over in this boot (so nftables is enforced) and every
  listener is bound. The agent's own status endpoint stays on `127.0.0.1:9180`.
- Proxy hosts have no public IP and no NAT: they reach the config bucket through an S3 gateway VPC
  endpoint.
- At least **two proxy hosts in two Availability Zones**, with the NLB enabled in the same AZs.

## Deploying: AMI + Terraform module

The repository ships the pieces this guide describes, ready to use:

| | What it is |
|---|---|
| [`packaging/packer`](../packaging/packer/README.md) | Packer template for an **AL2023 proxy AMI** (arm64 or amd64): nfsync (release verified with the release key, or a local dev build), the units and drop-ins from `packaging/systemd` including `nfsync-proxy.service` and its system user, the proxy's health endpoint on `0.0.0.0:9181` with a 25 s stop grace, the conntrack tuning from [Sizing](#sizing), IMDSv2 required, encrypted gp3 root. **No agent config** in the image. |
| [`deploy/terraform/modules/nfsync-proxy`](../deploy/terraform/modules/nfsync-proxy/README.md) | Terraform module: NLB with security group, one listener + target group per port (TCP, UDP or both), health check on the proxy's `/healthz` (port 9181), host security group, launch template, ASG with rolling instance refresh, least-privilege instance role for the S3 source, optional S3 gateway endpoint. Renders `agent.json` from its inputs. |
| [`deploy/terraform/examples/basic`](../deploy/terraform/examples/basic/README.md) | Runnable example: its own VPC (public NLB subnets, private host subnets, no NAT), config bucket, the module, a tiny test backend. |

The usual flow:

1. Build the AMI once per nfsync or AL2023 update:
   `packer build -var nfsync_version=0.3.0 packaging/packer` (see its README for regions, sharing
   and CI).
2. Use the module with the AMI id, your subnets, listeners, client IP mode and the agent settings
   (environment, bucket/prefix, signing keys). `terraform output -raw agent_config_json` is the
   agents' config; give it to `nfsync build`/`publish --agent-config` in CI.
3. Publish a signed manifest with a filter policy per listener port and a `proxy` stanza
   ([publishing.md](publishing.md)). The hosts turn healthy within a pull interval.
4. Roll out a new AMI or agent config by changing `ami_id` or the inputs: the launch template
   changes and the ASG's instance refresh replaces the hosts one at a time, each new host passing
   `/healthz` before an old one goes.

**A host without agent config does nothing.** The AMI's `nfsync-baseline.service`,
`nfsync.service` and `nfsync-proxy.service` only start once `/etc/nfsync/agent.json` exists
(`ConditionPathExists`). An instance launched from the AMI without user data boots like plain
AL2023 (no nftables table, reachable as its security groups allow, `/healthz` not served, so a load
balancer never uses it); it can't lock itself out with a drop-all baseline. The module's user data
runs `nfsync-configure`, which writes the config, sets the proxy's memory limit and starts the
units; on later boots the baseline restores last-known-good early, as usual. Details:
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
output for B). Both modes use the same health check: HTTP `/healthz` on port 9181.

**UDP.** A listener with `protocol = "UDP"` (or `"TCP_UDP"` for both on one port) in the module's
`listeners` forwards datagrams to the proxy's UDP listeners; see [UDP listeners](#udp-listeners).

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
| **NLB + nfsync proxy hosts** (this guide) | TCP and UDP services, large or fast-changing IP lists, lists shared with non-AWS hosts, revocation of established connections. | You run and size instances; no HTTP-level rules; UDP servers see the proxy's address. |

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
  receives plaintext, which the proxy forwards like anything else. A TLS listener rejects
  connections that arrive with a PROXY header from the client. Use a TCP listener (TLS passed
  through to the service) unless you want the NLB to hold the certificate.

nfsync settings for this option:

- a filter policy on each listener port (`allow_listed` with your client lists, or `deny_listed`
  with block lists);
- listeners **without** `accept_proxy` and **without** `allow`/`deny` (nftables already filters;
  proxy filtering on the TCP peer address would only repeat it);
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
  database connections are cut by the NLB first. Either raise the listener's idle timeout (the
  module's `listeners.<name>.idle_timeout`; and, on Nitro v6 instances, the ENI's
  `TcpEstablishedTimeout`, whose default is also 350 seconds
  ([connection tracking](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html#connection-tracking-timeouts))),
  or have clients send TCP keepalives more often than every 5 minutes.

### Option B: PROXY protocol v2

Use this when the source address is rewritten before it reaches the proxy host: IP targets with
preservation off, targets reached through a Transit Gateway or peering, a second load balancer in
front. Enable `proxy_protocol_v2` on the target group; the NLB then prepends a PROXY v2 header with
the client address to every connection.

On the nfsync side:

- the listener gets `accept_proxy: true` and `allow`/`deny` lists; the **proxy** enforces them on
  the address in the PROXY header, per connection (see
  [Source filtering](proxy-mode.md#source-filtering)). A connection whose header is missing,
  invalid or doesn't arrive within `timeouts.proxy_header` (3 s by default) is closed;
- the filter policy on the listener port admits **only the NLB's private addresses** (the subnets
  the NLB has nodes in). This is essential, not cosmetic: anything that can open a connection to the
  port can send a forged PROXY header with any client address it likes.

What changes between the two options:

| | Option A (preservation) | Option B (PROXY v2) |
|---|---|---|
| Who filters clients | nftables, every packet | the proxy, per connection, on the address in the PROXY header |
| Revocation of established connections | yes (rules, conntrack, sockets) | yes: the proxy closes connections of clients a list change denies (the listener's `revocation`; the agent's `revocation.methods` must include `proxy`, the default) |
| `max_staleness` / `on_failure` | on the filter policies | on the listeners |
| nftables policy on the listener port | the client lists | only the NLB's subnets |
| Health check | HTTP `/healthz` on 9181, NLB subnets in the safe list | same |

Put the NLB in **dedicated small subnets** (a /28 per AZ) so "the NLB's subnets" contains nothing
else. Internet-facing NLBs take their private node addresses from the subnet; internal NLBs can be
given fixed private IPv4 addresses per subnet (`subnet_mapping.private_ipv4_address`).

**Health checks carry the PROXY header too.** AWS documents that "after you enable proxy protocol,
the proxy protocol header is also included in health check connections from the load balancer"
(without client information)
([target group attributes](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-target-group-attributes.html)),
and a test on 2026-12-09 (us-east-1, instance targets) showed it for an HTTP check on a port other
than the listener port as well: each check connection started with a 23-byte PROXY v2 header
(`LOCAL` command) followed by `GET /healthz`. The proxy's endpoint on 9181 accepts an optional
PROXY v1 or v2 header in front of the request and ignores its addresses, so the same HTTP check
works in both options. A forged header on that port gains nothing.

If the service itself needs the client address, set `send_proxy_v2: true` on the backend (the
service must accept PROXY v2 on that port). This is independent of options A and B.

## UDP listeners

The proxy forwards UDP too ([UDP](proxy-mode.md#udp)): a manifest listener with `"mode": "udp"`
behind an NLB listener of protocol `UDP`, or `TCP_UDP` where the same port carries TCP as well (an
NLB can't have a TCP and a UDP listener on one port; the manifest then has two listeners on it,
one TCP and one UDP).

- **Client address: always option A.** UDP and `TCP_UDP` target groups preserve the client address,
  and AWS can't turn that off
  ([client IP preservation](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-target-group-attributes.html#client-ip-preservation)).
  The proxy accepts no PROXY header on UDP, so leave `proxy_protocol_v2` off on these target
  groups. nftables filters UDP clients with an ordinary filter policy on the port (`ports.udp`, and
  `ports.tcp` too for `TCP_UDP`), with revocation and staleness as in [option A](#option-a-client-ip-preservation-recommended).
  A deployment whose TCP listeners use option B therefore has two kinds of policy: TCP ports admit
  only the NLB subnets, UDP and `TCP_UDP` ports list clients. The module sets the target groups
  this way whatever its `client_ip_mode`.
- **What the backend servers see:** the proxy's address (or, with `send_proxy_v2`, a PROXY v2
  header in front of every datagram). Where the servers need the client's address and can run the
  agent themselves, an NLB UDP listener straight to them with filter mode is simpler and cheaper.
- **Health checks.** An NLB checks UDP target groups over TCP, HTTP or HTTPS only, so the check
  stays HTTP `/healthz` on 9181 and says whether the proxy is up, not whether a UDP backend answers.
  The proxy's own `udp` checks ([Health checks](proxy-mode.md#health-checks)) take dead servers out
  of rotation.
- **Flow timeouts.** The NLB keeps a UDP flow on the same host until 120 s pass without a packet
  (fixed; `tcp_idle_timeout_seconds` is for TCP listeners only); the proxy's own flow timeout,
  `timeouts.udp`, is 30 s by default. A client's next datagram after either timeout may go
  elsewhere, which suits request/response protocols such as DNS, syslog or RADIUS; a protocol that
  keeps state on the server between datagrams needs stickiness the NLB can't guarantee for longer
  than 120 s.
- **Security groups** need a UDP rule on the port in both groups (NLB clients in, NLB to hosts),
  next to the TCP rules on the health port. The module creates them.
- **Throughput.** One event loop serves each UDP listener (at most one CPU); see
  [UDP](proxy-mode.md#udp) and spread heavy traffic over several ports.

## Security groups

NLBs support security groups since August 2023
([docs](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/load-balancer-security-groups.html)).
Decide at creation: **an NLB created without a security group can never get one**; one created with
at least one can have its groups changed later. Facts from that page that matter here:

- The NLB's inbound rules filter clients before anything reaches the proxy hosts.
- Health checks are subject to the NLB group's **outbound** rules, so it needs an egress rule to the
  hosts on 9181 as well as on the listener port.
- A target's security group can reference the NLB's security group as its source, and "your
  targets accept traffic from your Network Load Balancer even if you enable client IP preservation".
  So the proxy hosts don't need client CIDRs in their own group.
- Without an NLB security group and with preservation on, the proxy hosts' group must admit the
  client addresses themselves (often `0.0.0.0/0` on the listener port, leaving the filtering to
  nftables).

Recommended split (what the module creates):

- **NLB security group** (optional but useful): coarse limits that rarely change, for example
  "only these countries' partner ranges" or "only 0.0.0.0/0 on 5432". It filters before traffic is
  even forwarded and is free.
- **Proxy host security group**: the listener ports (with their protocols: TCP, UDP or both) and
  the health check port 9181 (TCP) from the NLB security group (this works with and without
  preservation), nothing else inbound. No SSH: use
  Systems Manager Session Manager (outbound only).
- **nftables (nfsync)**: the fine-grained, frequently changing lists, signed and versioned.

Connections through an NLB are always tracked by the EC2 security-group connection tracker, even
with "allow all" rules, and each instance type has a maximum number of tracked connections
([connection tracking](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html#automatic-tracking)).
This is a sizing limit, see [Sizing](#sizing).

## Health checks

Point the target group's health check at the **proxy's** `/healthz` on port 9181, not at the
listener port and not at the agent. The proxy answers `200` when it serves a config the agent
handed over in this boot and every listener of that config is bound. The agent hands a config over
only after nftables enforces the same manifest, and the handoff lives on tmpfs (`/run`), so `200`
means "this host enforces a config and proxies it". Otherwise it answers `503` with a reason:

| Reason | When |
|---|---|
| `no config from the agent yet` | A fresh host, and every host after a reboot until the agent has applied the manifest (the proxy then binds no listeners at all). |
| `listener <name> not bound` | A listener of the served config has no socket. |
| `stopping` | The proxy got `SIGTERM` (`systemctl stop` or `restart`, shutdown); see [Upgrades, restarts and the stop grace](#upgrades-restarts-and-the-stop-grace). |

What does **not** make it `503`:

- a config source that is unreachable (healthy but stale), so a bucket or endpoint outage never
  takes the whole group out at once;
- all servers of a backend being down (every host would be in the same state);
- the agent being stopped, restarted or upgraded: the NLB checks the proxy, which keeps serving.

The proxy's endpoint listens on `127.0.0.1:9181` by default. The AMI sets
`NFSYNC_PROXY_LISTEN=0.0.0.0:9181` (drop-in `nfsync-proxy.service.d/20-nfsync-ami.conf`), and the
module's user data sets it to its `health_check.port`. The endpoint serves GET and HEAD only, on
`/healthz`, `/status` and `/metrics`; a PROXY v1 or v2 header in front of the request is optional.

nftables must admit the check: with `default_inbound: "drop"` only policies and the safe list let
anything in, so add the NLB's subnets on 9181 to the agent's safe list. The module does this
(`nlb-health` entry):

```json
"safe_list": [
  { "name": "nlb-health", "proto": "tcp", "ports": [9181], "sources": ["10.20.0.0/28", "10.20.0.16/28"] }
]
```

The NLB's health checks come from its nodes' private addresses in the NLB subnets. Use those
subnets' CIDRs (or the VPC CIDR if the NLB shares subnets with other things). The safe list and the
security group also decide who else can read `/status` and `/metrics` on 9181.

The agent's status endpoint (`listen`, default `127.0.0.1:9180`) stays on the loopback address;
the module renders it that way. Its `/healthz` keeps its meaning ("configured, and the proxy has
acknowledged the current config") for `nfsync status` and `nfsync healthcheck` on the host.

Target group health check settings
([health checks](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/target-group-health-checks.html)):

| Setting | NLB default | Allowed | Recommended here (module default) |
|---|---|---|---|
| Protocol | TCP | TCP, HTTP, HTTPS | `HTTP` |
| Port | traffic port | any | `9181` (the proxy's endpoint) |
| Path | `/` | | `/healthz` |
| Success codes | 200-399 | 200-599 | `200` |
| Interval | 30 s | 5-300 s | `10` s |
| Timeout | 6 s (HTTP) | 2-120 s | `5` s |
| Healthy threshold | 5 | 2-10 | `2` |
| Unhealthy threshold | 2 | 2-10 | `2` |

With these values a new host gets traffic about 20 s after its proxy serves the config, and a host
is taken out about 20 s (interval × unhealthy threshold) after it starts answering `503`. The AMI's
stop grace of 25 s is sized from that number; change both together. Each NLB node checks every
target, so a host sees more requests than the interval suggests; `/healthz` is cheap.

Don't use a TCP health check (the module's `health_check.protocol = "TCP"`): the proxy's endpoint
accepts connections as soon as the process runs, with or without a config, so a TCP check passes
on a host that serves nothing.

If **every** target is unhealthy, the NLB fails open and sends traffic to all of them. That stays
safe here: a host that answers `503` is either without a config from the agent (it binds no
listeners, so connections are refused; nftables is in the baseline or enforces the manifest) or
stopping (nftables still filters, and the proxy still enforces its lists).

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
  from_port                    = 9181
  to_port                      = 9181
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
    port                = "9181"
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

For option B, set `preserve_client_ip = false` and `proxy_protocol_v2 = true` (instance targets
work, as in the module), keep the same health check, and set `accept_proxy` on the listener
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
  from_port                    = 9181
  to_port                      = 9181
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
    nfsync_version = "0.3.0"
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
rel="s3://${bucket}/releases/v$${v}"

dnf install -y unzip

# nfsync release, mirrored to S3; verify the signature and the checksum (as in the README).
for f in "nfsync_$${v}_linux_$${arch}.zip" "nfsync_$${v}_SHA256SUMS" "nfsync_$${v}_SHA256SUMS.sig" release-signing-key.asc; do
  aws s3 cp --only-show-errors "$rel/$f" .
done
export GNUPGHOME="$dir/gnupg" && install -d -m 0700 "$GNUPGHOME"
# --no-autostart: AL2023's gnupg2-minimal has no gpg-agent; without it --import exits 2.
gpg --batch --no-autostart --import release-signing-key.asc
status=$(gpg --batch --no-autostart --status-fd 1 --verify "nfsync_$${v}_SHA256SUMS.sig" "nfsync_$${v}_SHA256SUMS")
grep -Eq '^\[GNUPG:\] VALIDSIG .*997F4330460FBB04B967FF0E5F4050088E1457E9' <<<"$status"  # README's key
sha256sum --ignore-missing -c "nfsync_$${v}_SHA256SUMS"
unzip -o "nfsync_$${v}_linux_$${arch}.zip" nfsync && install -m 0755 nfsync /usr/bin/nfsync

# Units (nfsync, nfsync-baseline, nfsync-proxy, nfsync.service.d/proxy.conf) and the proxy's
# system user.
aws s3 cp --only-show-errors --recursive "$rel/systemd/" /etc/systemd/system/
aws s3 cp --only-show-errors "$rel/sysusers.d/nfsync-proxy.conf" /usr/lib/sysusers.d/nfsync-proxy.conf
systemd-sysusers /usr/lib/sysusers.d/nfsync-proxy.conf

# Agent config.
install -d -m 0700 /etc/nfsync
cat > /etc/nfsync/agent.json <<'EOF'
${agent_json}
EOF
chmod 0600 /etc/nfsync/agent.json

# The proxy: health endpoint for the NLB, stop grace (see Operations), Go heap at 75% of memory.
mem_mib=$(( $(awk '/^MemTotal:/ {print $2}' /proc/meminfo) * 3 / 4 / 1024 ))
install -d /etc/systemd/system/nfsync-proxy.service.d
cat > /etc/systemd/system/nfsync-proxy.service.d/20-nlb.conf <<EOF
[Service]
Environment=NFSYNC_PROXY_LISTEN=0.0.0.0:9181
Environment=NFSYNC_PROXY_STOP_GRACE=25s
Environment=GOMEMLIMIT=$${mem_mib}MiB
EOF

# Connection tracking table for the proxied connections (see Sizing).
echo nf_conntrack > /etc/modules-load.d/nfsync-proxy.conf
echo 'net.netfilter.nf_conntrack_max = 262144' > /etc/sysctl.d/90-nfsync-proxy.conf
modprobe nf_conntrack && sysctl --system >/dev/null

systemctl daemon-reload
systemctl enable --now nfsync-baseline.service nfsync.service nfsync-proxy.service
```

(`$${...}` is Terraform's escape for a literal `${...}`; `${bucket}`, `${nfsync_version}` and
`${agent_json}` are template variables. The `grep` makes the script fail unless the checksums
were signed by the release key whose fingerprint the README lists, whatever else is in the keyring.
CI runs the same verification before mirroring the files, and mirrors `nfsync.service`,
`nfsync-baseline.service`, `nfsync-proxy.service` and `nfsync.service.d/proxy.conf` from
`packaging/systemd/` into `systemd/`, and `packaging/sysusers.d/nfsync-proxy.conf` into
`sysusers.d/`, at the release tag.)

The start order doesn't matter: the proxy answers `503` and binds nothing until the agent has
applied the manifest and handed the config over. The agent's drop-in
(`nfsync.service.d/proxy.conf`) creates the handoff directory `/run/nfsync/proxy`. The proxy runs
as the `nfsync-proxy` user with only `CAP_NET_BIND_SERVICE` (for listener ports below 1024, see
[proxy-mode.md](proxy-mode.md#ports-below-1024)); it needs no SELinux boolean or other host
changes. Setup without AWS: [proxy-mode.md](proxy-mode.md#install).

### Agent config (`agent.json`)

```json
{
  "environment": "prod-proxy",
  "mode": "proxy",
  "source": { "url": "s3://acme-nfsync/prod-proxy/", "region": "us-east-1" },
  "trigger": { "type": "pull", "interval": "60s", "jitter_percent": 20 },
  "signing": { "public_keys": [ { "key_id": "prod-2026", "public_key": "<printed by nfsync keygen>" } ] },
  "safe_list": [
    { "name": "nlb-health", "proto": "tcp", "ports": [9181], "sources": ["10.20.0.0/28", "10.20.0.16/28"] }
  ],
  "default_inbound": "drop",
  "proxy": { "check_timeout": "10s" }
}
```

No `listen`: the agent's endpoint stays on `127.0.0.1:9180`. No SSH entry: Session Manager
connects outbound. Other `proxy` settings (connection limit, connection logging):
[proxy-mode.md](proxy-mode.md#agent-settings). Scraping metrics: see [Watching](#watching).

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
[Idle timeout](#option-a-client-ip-preservation-recommended)). The RDS endpoint is a DNS name: the
proxy resolves it when it loads the config and again every `resolve_interval` (default 30 s). After
an RDS failover new connections go to the new writer within that interval; established connections
stay on the old address until they close. A name that doesn't resolve marks the server down (it
doesn't reject the manifest), and the last good address is kept when a later lookup fails. Details:
[proxy-mode.md](proxy-mode.md#the-proxy-stanza).

Option B variant (target group with PROXY v2): the nftables policy admits only the NLB subnets, and
the proxy filters clients. `max_staleness` and `on_failure` work on such a listener as on a filter
policy, and a list change closes established connections of clients that become denied.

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
      "allow": ["partners"], "deny": ["abuse"], "max_staleness": "24h" }
  ],
  "backends": [ ... as above ... ]
}
```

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
access, and debug through the proxy's `/status` on 9181.

## Sizing

The proxy copies data between two sockets through a small userspace buffer and does very little
per byte. On the instance sizes below, CPU is rarely the first limit for long-lived connections;
it is for very high rates of new connections (item 4). The limits are:

1. **Network bandwidth.** Every byte crosses the proxy host twice (client side and service side).
   Small instances have a low **baseline** bandwidth and burst above it on network credits for a
   limited time.
2. **Tracked connections.** Each proxied connection is two kernel conntrack entries (client → proxy,
   proxy → service), plus entries in TIME_WAIT for a while after close. EC2 also tracks every
   NLB connection at the hypervisor, with a per-instance-type maximum.
3. **Memory per connection.** No userspace buffers while a connection is idle. Measured on
   `c7g.large`: about 200 MB of proxy RSS with 50,000 connections held (about 4 KB each; HAProxy
   about 470 MB), plus about 330 MB of kernel socket memory for the 100,000 sockets (the same for
   any proxy), and 2 file descriptors per connection. The AMI's
   `nfsync-configure` caps the proxy's Go heap at 75% of the instance's memory (`GOMEMLIMIT`, drop-in
   `nfsync-proxy.service.d/30-memory.conf`).
4. **New connections per second.** Each new connection costs the proxy about 50 µs of CPU on
   `c7g.large`, so a 2-vCPU host sustains about 32,000 new connections per second (measured with
   64-byte request/response connections; HAProxy 3.2 managed 30,000-32,500 on the same host,
   with the same CPU per connection and the same p99 latency). Hosts that mostly carry
   long-lived connections are far from this; for short connections at high rates, scale out. The
   measurements are in
   [the design note](design/builtin-proxy.md#841-results-2026-12-10).
5. **Source ports per server address.** Every proxied connection to one server address and port
   uses one local port from `net.ipv4.ip_local_port_range` (default `32768 60999`, about 28,000
   ports). Linux prefers even ports for `connect()`; once about half the range towards one server
   is in use, every new connection searches for a free port and CPU use climbs sharply. Above
   roughly 10,000 concurrent connections (or connections in TIME_WAIT) to a single server
   address, widen the range (for example `1024 65535`) or spread the backend over more server
   addresses or ports.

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
- **Proxy connection limits.** The agent's `proxy.max_connections` is the proxy's global limit
  (`0`, the default, is automatic: (`LimitNOFILE` − 512) ÷ 2, about 524,000 with the unit's limit); a listener's `max_connections` in the
  manifest limits that listener. At a limit the listener stops accepting and new connections wait
  in the kernel's accept queue; each hit counts in `nfsync_proxy_limit_reached_total`. The unit's
  `LimitNOFILE=1048576` is far above what these limits need. See
  [proxy-mode.md](proxy-mode.md#agent-settings).

### Load test before choosing

1. Deploy two proxy hosts of the candidate type behind the NLB, with a test backend that behaves
   like the real service (an `iperf3 -s` for throughput; a small TCP or HTTP echo server for
   connection rate).
2. From a few client instances (outside the target group, to avoid hairpinning) drive the expected
   peak and then double it: `iperf3 -c <nlb> -p <port> -P 16 -t 600` for bandwidth (run longer than
   the burst lasts: 10 minutes or more on t4g), and a connection-rate tool such as `wrk` with
   `Connection: close` or `tcpkali` for new connections per second and concurrent connections.
3. While it runs, watch on the hosts: CPU and `CPUCreditBalance`, `ethtool -S eth0 | grep
   allowance`, `nf_conntrack_count`, the proxy's memory (`systemctl status nfsync-proxy`) and
   `nfsync_proxy_active_connections`, and on the NLB: `ActiveFlowCount`, `NewFlowCount`,
   `ProcessedBytes`, `TCP_Target_Reset_Count`.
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
- **Small gp3 root volumes.** 8 GB is enough: nfsync's state is small, and the proxy's connection
  events go to the journal, which limits its own disk use. Example: gp3 at $0.08 per GB-month is
  $0.64 per host ([EBS pricing](https://aws.amazon.com/ebs/pricing/)).
- **CloudWatch.** Basic EC2 and NLB metrics are free. Every custom metric costs per month, and in an
  ASG each replaced instance with a per-instance dimension creates new metrics; publish only what
  you alert on (for example `nfsync_configured`, `nfsync_stale_seconds`, `nfsync_proxy_applied`,
  `nfsync_rollbacks_total`), aggregated by ASG rather than by instance. Logs are billed per GB
  ingested: the proxy logs one event per connection by default (`proxy.log_connections: all`);
  if you ship the journal to CloudWatch Logs, consider `denied` there. Example: $0.30 per custom
  metric-month (first 10,000), $0.50 per GB of standard logs ingested
  ([CloudWatch pricing](https://aws.amazon.com/cloudwatch/pricing/)).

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
| HTTP/HTTPS service with L7 rules (IP sets, rate limiting, managed rules) | An **ALB with WAF** instead of the NLB, or in front of the service. nfsync's proxy mode works at layer 4 (TCP, UDP, TLS server names), so it doesn't add to this; nfsync in filter mode on the service hosts still can. |
| Public HTTP(S) with global clients | **CloudFront + WAF**, with the origin accepting only CloudFront (the AWS-managed CloudFront origin-facing prefix list in the origin's security group). |
| DDoS protection for the NLB | **Shield Standard** is automatic for all AWS customers at no extra charge ([docs](https://docs.aws.amazon.com/waf/latest/developerguide/ddos-standard-summary.html)). **Shield Advanced** protects an NLB only **through Elastic IP addresses** associated with it, not as an NLB resource ([protections by resource type](https://docs.aws.amazon.com/waf/latest/developerguide/ddos-protections-by-resource-type.html)): give the internet-facing NLB an Elastic IP per subnet (`subnet_mapping { allocation_id = ... }`) and protect those. Advanced is IPv4 only and has a monthly subscription fee. |
| Managed stateful inspection for a whole VPC | **AWS Network Firewall** in front of the NLB subnets (routed through firewall endpoints). Much more expensive than this setup (see the cost example) and managed through AWS APIs. |
| L3/L4 allow and deny lists, large, fast-changing, signed, shared with non-AWS hosts | **nfsync's lists** on the proxy hosts (this guide), optionally behind an NLB security group for the coarse rules. |

In short: for TCP services, the NLB's security group plus nfsync's lists are the IP-level control,
and Shield handles volumetric DDoS. For HTTP, put WAF on an ALB or CloudFront.

## Operations

### Changing the config

Manifest changes need no deployment: every host pulls within `trigger.interval` (60 s ± 20%),
applies nftables, then hands the proxy stanza and its lists to the proxy, which applies them in
place. Listeners that stay are not re-bound and established connections continue; a list change
closes established connections of clients that become denied (nftables revocation on filter
policies, the proxy's on listeners with `allow`/`deny`). The NLB is not involved and its health
checks keep passing.

### Rolling out new hosts (AMI or nfsync version)

Change the launch template and start an
[instance refresh](https://docs.aws.amazon.com/autoscaling/ec2/userguide/asg-instance-refresh.html)
with `min_healthy_percentage = 100` and `max_healthy_percentage = 200`: the ASG launches a
replacement first, waits until it passes the NLB health check (`/healthz` `200`: the proxy serves
the config the agent handed over), then deregisters and terminates an old host. Use checkpoints
for a canary step if you like.

A new host fetches the **latest** published manifest. If that manifest is rejected on the new host
(bad signature, expired, a listener port the proxy can't bind), the host stays in the baseline,
its proxy has no config, `/healthz` is `503` and it never receives traffic. After
`health_check_grace_period` the ASG (with `health_check_type = "ELB"`) replaces it, the replacement
fails the same way, and the refresh makes no progress while the old hosts keep serving with their
last-known-good config. Set an alarm on `UnHealthyHostCount` or use the refresh's auto rollback,
fix the manifest, and the next replacement comes up. Keep the published manifest's `expires` well
ahead: a host can't come up with an expired manifest.

### Upgrades, restarts and the stop grace

On AWS the usual upgrade is a new AMI and an instance refresh (above). On a running host (through
Session Manager), what happens depends on which unit you touch:

| Action | Effect on traffic |
|---|---|
| `systemctl restart nfsync` (agent upgrade or restart) | None. The proxy keeps serving its config, `/healthz` on 9181 stays `200`. |
| `systemctl reload nfsync-proxy` (proxy binary upgrade) | None: zero downtime. The new process inherits the listening sockets, so the ports never close and `/healthz` stays `200`. The old process stops accepting and drains its connections for up to `--upgrade-drain-timeout` (1 h). If the new process fails, the old one keeps serving and the reload fails. |
| `systemctl restart nfsync-proxy` | A drained restart: `/healthz` turns `503`, the proxy keeps accepting for the stop grace (25 s in the AMI), then closes its listeners and drains established connections for up to `--drain-timeout` (120 s) before the new process starts. |
| Reboot | Like a restart, then no traffic until the agent has applied the manifest again after boot (`/healthz` `503`, no listeners bound). |

Established connections never move between processes. Details: [proxy-mode.md](proxy-mode.md#upgrades).

**Stop grace versus the health check.** During a restart the ports close after the stop grace, so
the NLB must have marked the host unhealthy before that, or it keeps sending new connections to a
closed port. That takes about interval × unhealthy threshold: 10 s × 2 = 20 s with the module's
defaults. The AMI's `NFSYNC_PROXY_STOP_GRACE=25s` leaves 5 s of margin. If you raise the
health check's `interval` or `unhealthy_threshold`, raise the stop grace with a drop-in in
`nfsync-proxy.service.d/` too, and keep stop grace plus drain timeout below the unit's
`TimeoutStopSec=180s` (25 s + 120 s by default). A second `SIGTERM` skips the drain.

**The NLB may cut the drain short.** When the host turns unhealthy, the NLB closes its existing
connections by default (`unhealthy_connection_termination = true` in the module, see
[Draining](#draining)), so with a plain restart clients lose their connections after about 20 s
regardless of the proxy's drain. Prefer `systemctl reload nfsync-proxy`, which never makes the host
unhealthy. If you rely on restarts and have long connections, set
`unhealthy_connection_termination = false`.

### Draining

When a host is deregistered (scale-in, instance refresh, unhealthy), the NLB stops sending it new
connections and lets existing ones continue for the **deregistration delay** (300 s by default; 120 s
in the module and the example). After that they are closed if
`deregistration_delay.connection_termination.enabled` is set (module:
`deregistration_connection_termination`, default `false`), otherwise they continue until they end
or the host is terminated. Set the delay to what your clients' longest connections need, or accept
that they reconnect. When the host is finally shut down, the proxy drains as on a restart (stop
grace, then up to 120 s), as far as the shutdown leaves it time.

**Unhealthy targets.** By default the NLB closes a target's existing connections as soon as the
target turns unhealthy (`target_health_state.unhealthy.connection_termination.enabled`, default on;
[target group attributes](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-target-group-attributes.html)).
Here "unhealthy" means the proxy's `/healthz` failed twice: the proxy is stopping, crashed (its
connections are gone anyway), or has no config. The agent being down doesn't count. To keep
connections over a proxy restart, turn the termination off (module:
`unhealthy_connection_termination = false`, which sets
`target_health_state.unhealthy.draining_interval_seconds` to `deregistration_delay`), so existing
connections may continue for that long.

### Watching

- The proxy's `/status` on 9181 (from inside the VPC, or `curl http://127.0.0.1:9181/status` on
  the host): the served config, listeners and their state, backend servers.
- The agent's `/status` on the host (`nfsync status` through Session Manager): `config_version`,
  `stale_seconds`, `last_error`, `last_rollback`, and `proxy` (`applied`, `config_version`,
  `last_handoff_result`, `last_error`, `process.running`).
- Connection events in the journal: `journalctl -u nfsync-proxy` (`proxy_conn`, `proxy_revoke`,
  `proxy_limit`, ...; see [proxy-mode.md](proxy-mode.md#events)).
- Metrics. The proxy's `/metrics` is on 9181: to scrape it from Prometheus, add the server to the
  safe list on 9181 (module: `safe_list_extra`) and admit it in the hosts' security group (an
  `aws_vpc_security_group_ingress_rule` on the module's `proxy_security_group_id` output). The
  agent's `/metrics` is on `127.0.0.1:9180` only: scrape it with an agent on the host, or set
  `listen` through `agent_config_overrides` and admit the scraper on 9180 the same way.
- Alerts: the agent's [example alerts](agent-config.md#example-alerts) plus
  `nfsync_proxy_applied == 0` and `increase(nfsync_proxy_handoff_total{result="rejected"}[1h]) > 0`
  (agent), and `nfsync_proxy_listener_state{state!="enforcing"} == 1`,
  `nfsync_proxy_server_up == 0` and `increase(nfsync_proxy_limit_reached_total[15m]) > 0` (proxy).
  Metric list: [proxy-mode.md](proxy-mode.md#health-status-and-metrics).
- NLB metrics (free): `HealthyHostCount` and `UnHealthyHostCount` per target group and AZ. An
  unhealthy host means the proxy's `/healthz` is `503`: no config from the agent yet, a listener
  not bound, or stopping.

### When a manifest is rejected or rolled back

From [proxy-mode.md](proxy-mode.md#failure-behaviour) and decision D18:

| Situation | Effect on the NLB |
|---|---|
| Manifest fails validation, signature, expiry or proxy stanza validation | Nothing changes on any host. Hosts keep the previous config, stay healthy, report `last_error`. |
| The proxy rejects the config (for example a listener port it can't bind) or doesn't acknowledge it within `proxy.check_timeout` | The previous proxy config **and** the nftables change of the same manifest are rolled back; `nfsync_rollbacks_total` increases; the manifest isn't retried until a different one is published. Hosts stay healthy on the old config. |
| Rollback timer reverts a structural nftables change | The previous proxy config is restored too. |
| Config bucket or endpoint unreachable | Hosts keep last-known-good and stay healthy; `nfsync_stale_seconds` grows. Listeners with `max_staleness` reach their `on_failure` state when it passes, without changing `/healthz`. New hosts can't start: they have nothing to apply and stay `503`. |
| The proxy is not running when the agent applies | nftables is applied and the config is left for the proxy, no rollback; the agent's `/healthz` is `503`. The host is unhealthy until the proxy runs and picks the config up. |

So a bad manifest never removes healthy hosts from the NLB; it shows up as errors in `/status` and
the metrics, and as stalled scale-outs or refreshes.

## Limitations

What this setup needs that nfsync doesn't provide:

- **No HTTP mode** (no `X-Forwarded-For`, no L7 rules).
- **UDP servers see the proxy's address**, not the client's (unless they accept PROXY v2 per
  datagram); filtering by client works on the proxy host. See [UDP listeners](#udp-listeners).
- **No AWS integration.** nfsync doesn't read the NLB's addresses or register targets: the NLB
  subnets in the safe list and in an `nlb-subnets` list are maintained by you (the module derives
  the safe-list entry from its subnets).
- **`/healthz` doesn't reflect backend health.** A host whose backend servers are all down still
  passes the NLB check (every host would be in the same state anyway).
- **Connections don't survive a proxy crash or restart.** A crash closes every proxied connection
  on the host; a restart drains them for a bounded time. Only `systemctl reload nfsync-proxy`
  keeps them, and only until `--upgrade-drain-timeout`.
- **One address per backend server name.** When a DNS name resolves to several addresses, the
  proxy uses one of them; a changed address affects new connections only.
