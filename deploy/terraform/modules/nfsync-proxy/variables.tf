# ---------------------------------------------------------------------------
# Naming and network
# ---------------------------------------------------------------------------

variable "name" {
  type        = string
  default     = "nfsync-proxy"
  description = "Name prefix for every resource. At most 20 characters (target group names are limited to 32)."
  validation {
    condition     = length(var.name) <= 20 && can(regex("^[a-zA-Z0-9-]+$", var.name))
    error_message = "The name must be at most 20 characters of letters, digits and hyphens."
  }
}

variable "vpc_id" {
  type = string
}

variable "nlb_subnet_ids" {
  type        = list(string)
  description = "Subnets for the NLB, one per AZ, at least two AZs. Public subnets for an internet-facing NLB. Dedicated small subnets (a /28 each) keep the health-check safe-list entry tight."
  validation {
    condition     = length(var.nlb_subnet_ids) >= 2
    error_message = "Give at least two NLB subnets (two Availability Zones)."
  }
}

variable "proxy_subnet_ids" {
  type        = list(string)
  description = "Private subnets for the proxy hosts, in the same AZs as the NLB subnets (cross-zone load balancing is off by default)."
  validation {
    condition     = length(var.proxy_subnet_ids) >= 2
    error_message = "Give at least two proxy subnets (two Availability Zones)."
  }
}

variable "internal" {
  type        = bool
  default     = false
  description = "true: internal NLB (clients inside the VPC or connected networks). false: internet-facing."
}

# ---------------------------------------------------------------------------
# Listeners and the NLB
# ---------------------------------------------------------------------------

variable "listeners" {
  type = map(object({
    port         = number
    protocol     = optional(string, "TCP")
    idle_timeout = optional(number, 350)
  }))
  description = <<-EOT
    NLB listeners, keyed by a short name (used in the target group name). Each forwards to the
    same port on the proxy hosts. Where the proxy sends the traffic is in the signed manifest's proxy
    stanza, not here. protocol: "TCP" (default), "UDP", or "TCP_UDP" (both on one port, for a
    manifest with a TCP and a UDP listener on that port). UDP and TCP_UDP target groups always
    preserve the client address and never add a PROXY header, whatever client_ip_mode says.
    idle_timeout is the NLB's TCP idle timeout (60-6000 s), TCP listeners only; UDP flows idle out
    after 120 s, fixed by AWS.
  EOT
  validation {
    condition     = length(var.listeners) > 0 && alltrue([for k, l in var.listeners : l.port >= 1 && l.port <= 65535 && l.port != 9180 && l.port != 9181 && can(regex("^[a-z0-9-]{1,11}$", k))])
    error_message = "Need at least one listener; names: 1-11 of [a-z0-9-]; ports 1-65535 and not the status ports 9180 and 9181."
  }
  validation {
    condition     = alltrue([for l in var.listeners : contains(["TCP", "UDP", "TCP_UDP"], l.protocol)])
    error_message = "A listener's protocol must be TCP, UDP or TCP_UDP."
  }
  validation {
    condition     = length(distinct([for l in var.listeners : l.port])) == length(var.listeners)
    error_message = "Each listener needs its own port; for TCP and UDP on one port use a single listener with protocol = \"TCP_UDP\"."
  }
}

variable "client_ip_mode" {
  type        = string
  default     = "preserve"
  description = <<-EOT
    How the proxy hosts learn the client address.
    "preserve" (recommended): client IP preservation; nftables filters real clients with the
    manifest's filter policies on the listener ports.
    "proxy_protocol_v2": preservation off, the NLB prepends a PROXY v2 header; the manifest's
    listeners need accept_proxy = true plus allow/deny lists (the proxy filters), and the filter
    policy on the listener ports must admit only the NLB subnets (output nlb_subnet_cidrs).
  EOT
  validation {
    condition     = contains(["preserve", "proxy_protocol_v2"], var.client_ip_mode)
    error_message = "The client_ip_mode must be preserve or proxy_protocol_v2."
  }
}

variable "allowed_client_cidrs" {
  type        = list(string)
  default     = ["0.0.0.0/0"]
  description = "IPv4 ranges the NLB security group admits on the listener ports. Coarse filter; nfsync does the fine-grained one."
}

variable "allowed_client_ipv6_cidrs" {
  type        = list(string)
  default     = []
  description = "IPv6 ranges for the NLB security group (only useful with a dual-stack NLB, which this module doesn't create)."
}

variable "cross_zone_load_balancing" {
  type        = bool
  default     = false
  description = "Off by default: no inter-AZ data charges; run hosts in every NLB AZ."
}

variable "deregistration_delay" {
  type        = number
  default     = 120
  description = "Seconds the NLB lets existing connections continue on a deregistered host."
}

variable "deregistration_connection_termination" {
  type        = bool
  default     = false
  description = "Close remaining connections when the deregistration delay ends."
}

variable "unhealthy_connection_termination" {
  type        = bool
  default     = true
  description = "Close a target's connections as soon as it turns unhealthy (NLB default). false lets them continue for deregistration_delay, e.g. while a host drains on `systemctl restart nfsync-proxy` (a reload keeps the host healthy). The agent being down does not make a host unhealthy."
}

variable "health_check" {
  type = object({
    port                = optional(number, 9181)
    path                = optional(string, "/healthz")
    protocol            = optional(string, "HTTP")
    matcher             = optional(string, "200")
    interval            = optional(number, 10)
    timeout             = optional(number, 5)
    healthy_threshold   = optional(number, 2)
    unhealthy_threshold = optional(number, 2)
  })
  default     = {}
  description = <<-EOT
    Target group health check. Defaults: HTTP GET /healthz on the nfsync proxy's port 9181, which
    is 200 only when the proxy serves a config the agent handed over in this boot and every
    listener is bound. It accepts the PROXY v2 header the NLB sends with
    client_ip_mode = "proxy_protocol_v2", so the same check works in both modes. port is also
    where the proxy listens and what the safe list admits (from the NLB subnets). protocol = "TCP"
    checks only that the port accepts connections (then matcher/path are ignored).
  EOT
}

variable "health_check_grace_period" {
  type        = number
  default     = 300
  description = "Seconds after launch before the ASG acts on the NLB health check."
}

# ---------------------------------------------------------------------------
# Proxy hosts
# ---------------------------------------------------------------------------

variable "ami_id" {
  type        = string
  description = "AMI built from packaging/packer (nfsync agent and proxy + units, no agent config). Its architecture must match instance_type."
}

variable "instance_type" {
  type    = string
  default = "t4g.small"
}

variable "cpu_credits" {
  type        = string
  default     = "standard"
  description = "For burstable types (t3/t4g): standard (throttle at the baseline, no surplus charges) or unlimited. Ignored (set to null) for other families."
}

variable "min_size" {
  type    = number
  default = 2
}

variable "max_size" {
  type    = number
  default = 4
}

variable "desired_capacity" {
  type    = number
  default = 2
}

variable "root_volume_size" {
  type    = number
  default = 8
}

variable "root_volume_kms_key_id" {
  type        = string
  default     = null
  description = "KMS key ARN for the root volume. null: the account's default EBS key."
}

variable "proxy_egress_cidrs" {
  type        = list(string)
  default     = ["0.0.0.0/0"]
  description = "Where proxy hosts may connect: the backends, the S3 endpoint (S3 prefix-list ranges), DNS. Narrow it to the backend ranges plus S3 if you like."
}

variable "instance_refresh" {
  type = object({
    enabled                = optional(bool, true)
    min_healthy_percentage = optional(number, 100)
    max_healthy_percentage = optional(number, 200)
    instance_warmup        = optional(number, 60)
    auto_rollback          = optional(bool, false)
  })
  default     = {}
  description = "Rolling instance refresh when the launch template changes (new AMI, new agent config). 100/200: launch the replacement first, wait for it to be healthy, then terminate an old host."
}

variable "wait_for_elb_capacity" {
  type        = number
  default     = null
  description = "If set, terraform apply waits until this many instances are healthy in the target groups. Leave null when no manifest is published yet."
}

variable "enable_ssm_session_manager" {
  type        = bool
  default     = false
  description = "Attach AmazonSSMManagedInstanceCore. Without a NAT gateway, Session Manager also needs the ssm, ssmmessages and ec2messages interface endpoints (not created here)."
}

# ---------------------------------------------------------------------------
# Agent config (rendered into /etc/nfsync/agent.json)
# ---------------------------------------------------------------------------

variable "environment" {
  type        = string
  description = "Agent environment; must equal the published manifest's environment."
}

variable "source_bucket" {
  type        = string
  description = "S3 bucket holding the signed manifest and lists."
}

variable "source_prefix" {
  type        = string
  default     = ""
  description = "Key prefix inside the bucket, e.g. \"prod-proxy/\" (trailing slash added if missing). Empty: bucket root."
}

variable "source_region" {
  type        = string
  default     = null
  description = "The bucket's region. null: the provider's region."
}

variable "source_kms_key_arns" {
  type        = list(string)
  default     = []
  description = "KMS keys to allow kms:Decrypt on (SSE-KMS buckets)."
}

variable "extra_s3_read_arns" {
  type        = list(string)
  default     = []
  description = "More object ARNs the hosts may GetObject, for lists with a per-list s3 source (e.g. arn:aws:s3:::shared-feeds/nfsync/*)."
}

variable "signing_public_keys" {
  type = list(object({
    key_id     = string
    public_key = string
  }))
  description = "Trusted ed25519 keys (nfsync keygen prints the public key). List two to rotate."
  validation {
    condition     = length(var.signing_public_keys) > 0
    error_message = "At least one signing key is required."
  }
}

variable "trigger_interval" {
  type        = string
  default     = "60s"
  description = "Time between pulls (Go duration)."
}

variable "trigger_jitter_percent" {
  type    = number
  default = 20
}

variable "safe_list_extra" {
  type = list(object({
    name    = string
    proto   = string
    ports   = list(number)
    sources = list(string)
  }))
  default     = []
  description = "Safe-list entries in addition to the NLB health check entry the module adds (NLB subnets → health check port). Example: a Prometheus server on the status port."
}

variable "agent_config_overrides" {
  type        = any
  default     = {}
  description = "Top-level agent.json keys merged over the rendered config (e.g. { rollback = { window = \"60s\" } }). See docs/agent-config.md."
}

variable "agent_config_delivery" {
  type        = string
  default     = "user_data"
  description = <<-EOT
    How agent.json reaches the hosts. "user_data": inline in the launch template's user data
    (changing it changes the launch template and starts an instance refresh). "ssm_parameter":
    stored in an SSM parameter the hosts read at boot (needs an ssm interface endpoint or NAT; see
    create_ssm_endpoint). Changing the parameter affects only hosts launched afterwards.
  EOT
  validation {
    condition     = contains(["user_data", "ssm_parameter"], var.agent_config_delivery)
    error_message = "The agent_config_delivery must be user_data or ssm_parameter."
  }
}

variable "create_ssm_endpoint" {
  type        = bool
  default     = false
  description = "With agent_config_delivery = ssm_parameter and no NAT: create an ssm interface endpoint in the proxy subnets (billed per hour and AZ). Its private DNS applies VPC-wide but its security group admits only the proxy hosts: other SSM users in the VPC need a 443 rule on output ssm_endpoint_security_group_id."
}

# ---------------------------------------------------------------------------
# Optional VPC plumbing
# ---------------------------------------------------------------------------

variable "create_s3_gateway_endpoint" {
  type        = bool
  default     = false
  description = "Create an S3 gateway endpoint (free) on s3_endpoint_route_table_ids so hosts without NAT reach the config bucket."
}

variable "s3_endpoint_route_table_ids" {
  type        = list(string)
  default     = []
  description = "Route tables of the proxy subnets, for create_s3_gateway_endpoint."
}

variable "tags" {
  type    = map(string)
  default = {}
}
