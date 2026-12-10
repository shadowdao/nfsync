data "aws_region" "current" {}
data "aws_partition" "current" {}

data "aws_subnet" "nlb" {
  for_each = toset(var.nlb_subnet_ids)
  id       = each.value
}

locals {
  tags = merge(var.tags, { "nfsync:proxy" = var.name })

  preserve_client_ip = var.client_ip_mode == "preserve"
  health_port        = var.health_check.port
  health_protocol    = var.health_check.protocol

  # The protocols each listener carries (TCP_UDP is both), for the security groups.
  listener_protos = { for k, l in var.listeners : k => l.protocol == "TCP_UDP" ? ["tcp", "udp"] : [lower(l.protocol)] }
  # A UDP or TCP_UDP target group always preserves the client address (AWS can't turn it off)
  # and gets no PROXY header: the proxy doesn't accept one on UDP.
  tg_preserve = { for k, l in var.listeners : k => l.protocol == "TCP" ? local.preserve_client_ip : true }
  # Target group names hash the protocol only when it isn't TCP, so TCP target groups keep the
  # names they had before listeners had a protocol (no replacement on upgrade).
  tg_hash_proto = { for k, l in var.listeners : k => l.protocol == "TCP" ? [] : [l.protocol] }

  # Where the NLB's health checks (and, with PROXY v2, all proxied
  # connections) come from: its nodes' private addresses in these subnets.
  nlb_subnet_cidrs = sort([for s in data.aws_subnet.nlb : s.cidr_block])

  source_region = coalesce(var.source_region, data.aws_region.current.region)
  source_prefix = var.source_prefix == "" ? "" : (endswith(var.source_prefix, "/") ? var.source_prefix : "${var.source_prefix}/")

  # /etc/nfsync/agent.json (docs/agent-config.md, docs/proxy-mode.md).
  agent_config = merge({
    environment = var.environment
    mode        = "proxy"
    source = {
      url    = "s3://${var.source_bucket}/${local.source_prefix}"
      region = local.source_region
    }
    trigger = {
      type           = "pull"
      interval       = var.trigger_interval
      jitter_percent = var.trigger_jitter_percent
    }
    signing = { public_keys = var.signing_public_keys }
    # The agent's own status endpoint stays local; the load balancer checks
    # the proxy's endpoint (health_check.port), which accepts the PROXY v2
    # header the NLB sends with client_ip_mode = "proxy_protocol_v2".
    listen = "127.0.0.1:9180"
    safe_list = concat([{
      name    = "nlb-health"
      proto   = "tcp"
      ports   = [local.health_port]
      sources = local.nlb_subnet_cidrs
    }], var.safe_list_extra)
    default_inbound = "drop"
    proxy = {
      check_timeout = "10s"
    }
  }, var.agent_config_overrides)

  agent_config_json = jsonencode(local.agent_config)
}

# ---------------------------------------------------------------------------
# Network Load Balancer
# ---------------------------------------------------------------------------

resource "aws_lb" "this" {
  name               = var.name
  load_balancer_type = "network"
  internal           = var.internal
  subnets            = var.nlb_subnet_ids
  # Always created with a security group: an NLB created without one can never get one.
  security_groups                  = [aws_security_group.nlb.id]
  enable_cross_zone_load_balancing = var.cross_zone_load_balancing
  tags                             = merge(local.tags, { Name = var.name })
}

# One target group per listener, of the listener's protocol. Health checks are
# always TCP or HTTP on the proxy's health port, also for UDP target groups.
# HTTP and TCP health checks live in two
# resources: the AWS provider can't switch an existing target group's check
# between HTTP and TCP (it keeps the old matcher and rejects the plan), so a
# switch replaces the target groups instead.
resource "aws_lb_target_group" "this" {
  for_each = local.health_protocol == "TCP" ? {} : var.listeners

  # <name>-<listener>-<hash>, at most 32 characters; the hash makes
  # create_before_destroy possible when the port changes.
  name                   = "${substr("${var.name}-${each.key}", 0, 27)}-${substr(sha1(jsonencode(concat([each.key, each.value.port, "http"], local.tg_hash_proto[each.key]))), 0, 4)}"
  port                   = each.value.port
  protocol               = each.value.protocol
  target_type            = "instance"
  vpc_id                 = var.vpc_id
  preserve_client_ip     = local.tg_preserve[each.key]
  proxy_protocol_v2      = !local.tg_preserve[each.key]
  deregistration_delay   = var.deregistration_delay
  connection_termination = var.deregistration_connection_termination

  health_check {
    protocol            = local.health_protocol
    port                = tostring(local.health_port)
    path                = var.health_check.path
    matcher             = var.health_check.matcher
    interval            = var.health_check.interval
    timeout             = var.health_check.timeout
    healthy_threshold   = var.health_check.healthy_threshold
    unhealthy_threshold = var.health_check.unhealthy_threshold
  }

  target_health_state {
    enable_unhealthy_connection_termination = var.unhealthy_connection_termination
    unhealthy_draining_interval             = var.unhealthy_connection_termination ? null : var.deregistration_delay
  }

  tags = merge(local.tags, { Name = "${var.name}-${each.key}" })

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_lb_target_group" "tcp_check" {
  for_each = local.health_protocol == "TCP" ? var.listeners : {}

  name                   = "${substr("${var.name}-${each.key}", 0, 27)}-${substr(sha1(jsonencode(concat([each.key, each.value.port, "tcp"], local.tg_hash_proto[each.key]))), 0, 4)}"
  port                   = each.value.port
  protocol               = each.value.protocol
  target_type            = "instance"
  vpc_id                 = var.vpc_id
  preserve_client_ip     = local.tg_preserve[each.key]
  proxy_protocol_v2      = !local.tg_preserve[each.key]
  deregistration_delay   = var.deregistration_delay
  connection_termination = var.deregistration_connection_termination

  health_check {
    protocol            = "TCP"
    port                = tostring(local.health_port)
    interval            = var.health_check.interval
    timeout             = var.health_check.timeout
    healthy_threshold   = var.health_check.healthy_threshold
    unhealthy_threshold = var.health_check.unhealthy_threshold
  }

  target_health_state {
    enable_unhealthy_connection_termination = var.unhealthy_connection_termination
    unhealthy_draining_interval             = var.unhealthy_connection_termination ? null : var.deregistration_delay
  }

  tags = merge(local.tags, { Name = "${var.name}-${each.key}" })

  lifecycle {
    create_before_destroy = true
  }
}

locals {
  target_groups = merge(aws_lb_target_group.this, aws_lb_target_group.tcp_check)
}

resource "aws_lb_listener" "this" {
  for_each = var.listeners

  load_balancer_arn        = aws_lb.this.arn
  port                     = each.value.port
  protocol                 = each.value.protocol
  tcp_idle_timeout_seconds = each.value.protocol == "TCP" ? each.value.idle_timeout : null

  default_action {
    type             = "forward"
    target_group_arn = local.target_groups[each.key].arn
  }

  tags = local.tags
}

# ---------------------------------------------------------------------------
# Optional VPC endpoints
# ---------------------------------------------------------------------------

resource "aws_vpc_endpoint" "s3" {
  count             = var.create_s3_gateway_endpoint ? 1 : 0
  vpc_id            = var.vpc_id
  service_name      = "com.amazonaws.${data.aws_region.current.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = var.s3_endpoint_route_table_ids
  tags              = merge(local.tags, { Name = "${var.name}-s3" })
}

resource "aws_security_group" "ssm_endpoint" {
  count       = var.create_ssm_endpoint ? 1 : 0
  name        = "${var.name}-ssm-endpoint"
  description = "nfsync proxy hosts to the SSM interface endpoint"
  vpc_id      = var.vpc_id
  tags        = merge(local.tags, { Name = "${var.name}-ssm-endpoint" })
}

resource "aws_vpc_security_group_ingress_rule" "ssm_endpoint" {
  count                        = var.create_ssm_endpoint ? 1 : 0
  security_group_id            = aws_security_group.ssm_endpoint[0].id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
  referenced_security_group_id = aws_security_group.proxy.id
  tags                         = local.tags
}

resource "aws_vpc_endpoint" "ssm" {
  count               = var.create_ssm_endpoint ? 1 : 0
  vpc_id              = var.vpc_id
  service_name        = "com.amazonaws.${data.aws_region.current.region}.ssm"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = var.proxy_subnet_ids
  security_group_ids  = [aws_security_group.ssm_endpoint[0].id]
  private_dns_enabled = true
  tags                = merge(local.tags, { Name = "${var.name}-ssm" })
}
