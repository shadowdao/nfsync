output "nlb_dns_name" {
  value = module.proxy.nlb_dns_name
}

output "config_bucket" {
  value = aws_s3_bucket.config.id
}

output "source_url" {
  value = "s3://${aws_s3_bucket.config.id}/${var.environment}/"
}

output "backend_private_ip" {
  value = var.create_test_backend ? aws_instance.backend[0].private_ip : null
}

output "nlb_subnet_cidrs" {
  value = module.proxy.nlb_subnet_cidrs
}

output "asg_name" {
  value = module.proxy.asg_name
}

output "agent_config_json" {
  value = module.proxy.agent_config_json
}

output "public_subnet_ids" {
  description = "Also usable for the Packer build instance (subnet_id)."
  value       = aws_subnet.public[*].id
}

output "vpc_id" {
  value = aws_vpc.this.id
}
