output "nlb_dns_name" {
  value = aws_lb.this.dns_name
}

output "nlb_arn" {
  value = aws_lb.this.arn
}

output "nlb_zone_id" {
  description = "For a Route 53 alias record."
  value       = aws_lb.this.zone_id
}

output "nlb_security_group_id" {
  value = aws_security_group.nlb.id
}

output "proxy_security_group_id" {
  value = aws_security_group.proxy.id
}

output "nlb_subnet_cidrs" {
  description = "The NLB subnets: the health check safe-list entry, and with client_ip_mode = proxy_protocol_v2 the only sources the manifest's filter policy may admit on the listener ports."
  value       = local.nlb_subnet_cidrs
}

output "target_group_arns" {
  value = { for k, tg in local.target_groups : k => tg.arn }
}

output "asg_name" {
  value = aws_autoscaling_group.proxy.name
}

output "launch_template_id" {
  value = aws_launch_template.proxy.id
}

output "iam_role_arn" {
  value = aws_iam_role.proxy.arn
}

output "iam_role_name" {
  value = aws_iam_role.proxy.name
}

output "agent_config_json" {
  description = "The rendered agent.json. Pass it to nfsync build/publish --agent-config in CI."
  value       = local.agent_config_json
}

output "agent_config_ssm_parameter" {
  value = var.agent_config_delivery == "ssm_parameter" ? aws_ssm_parameter.agent_config[0].name : null
}

output "s3_gateway_endpoint_id" {
  value = var.create_s3_gateway_endpoint ? aws_vpc_endpoint.s3[0].id : null
}

output "ssm_endpoint_security_group_id" {
  description = "Security group of the ssm interface endpoint (create_ssm_endpoint). It admits only the proxy hosts; its private DNS name applies to the whole VPC, so add ingress rules (443) for any other instance in the VPC that uses SSM."
  value       = var.create_ssm_endpoint ? aws_security_group.ssm_endpoint[0].id : null
}
