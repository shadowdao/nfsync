# Security groups (docs/aws-nlb-proxy.md, "Security groups"):
# - NLB group: coarse client filter on the listener ports; egress only to the
#   proxy hosts (listener ports + health check port; health checks follow the
#   NLB group's outbound rules).
# - Proxy group: listener ports and the health check port from the NLB group
#   only. Referencing the NLB group admits client traffic even with client IP
#   preservation, so client CIDRs never appear here. No SSH.
# - nftables (nfsync) does the fine-grained filtering on the hosts.

resource "aws_security_group" "nlb" {
  name        = "${var.name}-nlb"
  description = "nfsync proxy NLB"
  vpc_id      = var.vpc_id
  tags        = merge(local.tags, { Name = "${var.name}-nlb" })
}

resource "aws_security_group" "proxy" {
  name        = "${var.name}-hosts"
  description = "nfsync proxy hosts"
  vpc_id      = var.vpc_id
  tags        = merge(local.tags, { Name = "${var.name}-hosts" })
}

locals {
  # (port, protocol) of every listener; TCP keys stay "<port>" and "<port>|<cidr>" as before
  # UDP existed, so upgrading doesn't replace the existing rules.
  listener_port_protos = flatten([for k, l in var.listeners : [for pr in local.listener_protos[k] : {
    key = pr == "tcp" ? tostring(l.port) : "${l.port}/${pr}", port = l.port, proto = pr
  }]])
  client_rules = merge(
    { for p in setproduct(local.listener_port_protos, var.allowed_client_cidrs) : "${p[0].key}|${p[1]}" => { port = p[0].port, proto = p[0].proto, v4 = p[1], v6 = null } },
    { for p in setproduct(local.listener_port_protos, var.allowed_client_ipv6_cidrs) : "${p[0].key}|${p[1]}" => { port = p[0].port, proto = p[0].proto, v4 = null, v6 = p[1] } },
  )
  # Listener ports plus the health check port (always TCP).
  host_ports = merge(
    { for p in local.listener_port_protos : p.key => { port = p.port, proto = p.proto, health = false } },
    { (tostring(local.health_port)) = { port = local.health_port, proto = "tcp", health = true } },
  )
}

resource "aws_vpc_security_group_ingress_rule" "nlb_clients" {
  for_each          = local.client_rules
  security_group_id = aws_security_group.nlb.id
  description       = "clients"
  ip_protocol       = each.value.proto
  from_port         = each.value.port
  to_port           = each.value.port
  cidr_ipv4         = each.value.v4
  cidr_ipv6         = each.value.v6
  tags              = local.tags
}

resource "aws_vpc_security_group_egress_rule" "nlb_to_hosts" {
  for_each                     = local.host_ports
  security_group_id            = aws_security_group.nlb.id
  description                  = each.value.health ? "health check" : "to proxy hosts"
  ip_protocol                  = each.value.proto
  from_port                    = each.value.port
  to_port                      = each.value.port
  referenced_security_group_id = aws_security_group.proxy.id
  tags                         = local.tags
}

resource "aws_vpc_security_group_ingress_rule" "hosts_from_nlb" {
  for_each                     = local.host_ports
  security_group_id            = aws_security_group.proxy.id
  description                  = each.value.health ? "NLB health check" : "from NLB"
  ip_protocol                  = each.value.proto
  from_port                    = each.value.port
  to_port                      = each.value.port
  referenced_security_group_id = aws_security_group.nlb.id
  tags                         = local.tags
}

resource "aws_vpc_security_group_egress_rule" "hosts_out" {
  for_each          = toset(var.proxy_egress_cidrs)
  security_group_id = aws_security_group.proxy.id
  description       = "backends, S3, DNS"
  ip_protocol       = "-1"
  cidr_ipv4         = each.value
  tags              = local.tags
}
