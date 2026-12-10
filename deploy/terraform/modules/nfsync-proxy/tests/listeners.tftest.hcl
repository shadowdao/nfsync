# Plan-only checks of the listener protocols against a mocked AWS provider:
# `terraform test` in this directory (no AWS account needed).

mock_provider "aws" {
  mock_data "aws_subnet" {
    defaults = { cidr_block = "10.0.0.0/24" }
  }
  mock_data "aws_region" {
    defaults = { region = "us-east-1" }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }
}

variables {
  name                = "nfs"
  vpc_id              = "vpc-0123456789abcdef0"
  nlb_subnet_ids      = ["subnet-0123456789abcdef0", "subnet-0123456789abcdef2"]
  proxy_subnet_ids    = ["subnet-0123456789abcdef1", "subnet-0123456789abcdef3"]
  ami_id              = "ami-0123456789abcdef0"
  environment         = "test"
  source_bucket       = "bucket"
  signing_public_keys = [{ key_id = "k1", public_key = "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=" }]
  client_ip_mode      = "proxy_protocol_v2"
  listeners = {
    web    = { port = 443 }
    dns    = { port = 53, protocol = "TCP_UDP" }
    syslog = { port = 514, protocol = "UDP" }
  }
}

run "protocols" {
  command = plan

  assert {
    condition     = aws_lb_listener.this["web"].protocol == "TCP" && aws_lb_listener.this["web"].tcp_idle_timeout_seconds == 350
    error_message = "TCP listener"
  }
  assert {
    condition     = aws_lb_listener.this["syslog"].protocol == "UDP" && aws_lb_listener.this["dns"].protocol == "TCP_UDP"
    error_message = "UDP and TCP_UDP listeners"
  }
  assert {
    condition     = aws_lb_target_group.this["web"].proxy_protocol_v2 && aws_lb_target_group.this["web"].preserve_client_ip == "false"
    error_message = "TCP target group follows client_ip_mode"
  }
  assert {
    condition = alltrue([for k in ["dns", "syslog"] :
      !aws_lb_target_group.this[k].proxy_protocol_v2 && aws_lb_target_group.this[k].preserve_client_ip == "true"
      && aws_lb_target_group.this[k].protocol == var.listeners[k].protocol
    && aws_lb_target_group.this[k].health_check[0].port == "9181"])
    error_message = "UDP target groups preserve the client address, no PROXY header, TCP-side health check"
  }
  assert {
    condition = (
      aws_vpc_security_group_ingress_rule.hosts_from_nlb["53"].ip_protocol == "tcp" &&
      aws_vpc_security_group_ingress_rule.hosts_from_nlb["53/udp"].ip_protocol == "udp" &&
      aws_vpc_security_group_ingress_rule.hosts_from_nlb["514/udp"].ip_protocol == "udp" &&
      aws_vpc_security_group_ingress_rule.hosts_from_nlb["9181"].ip_protocol == "tcp" &&
      length(aws_vpc_security_group_ingress_rule.hosts_from_nlb) == 5 &&
      aws_vpc_security_group_ingress_rule.nlb_clients["514/udp|0.0.0.0/0"].ip_protocol == "udp" &&
      length(aws_vpc_security_group_egress_rule.nlb_to_hosts) == 5
    )
    error_message = "security group rules per protocol"
  }
}

run "tcp_names_unchanged" {
  command = plan
  variables {
    listeners = { web = { port = 443 } }
  }
  # The names target groups had before listeners had a protocol.
  assert {
    condition     = aws_lb_target_group.this["web"].name == "nfs-web-${substr(sha1(jsonencode(["web", 443, "http"])), 0, 4)}"
    error_message = "TCP target group name changed"
  }
}

run "duplicate_port" {
  command = plan
  variables {
    listeners = { a = { port = 53 }, b = { port = 53, protocol = "UDP" } }
  }
  expect_failures = [var.listeners]
}
