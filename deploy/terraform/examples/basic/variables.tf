variable "region" {
  type    = string
  default = "us-east-1"
}

variable "name" {
  type    = string
  default = "nfsync-example"
}

variable "tags" {
  type        = map(string)
  default     = { Project = "nfsync-example" }
  description = "Tags on every resource (provider default_tags)."
}

variable "vpc_cidr" {
  type    = string
  default = "10.42.0.0/16"
}

variable "ami_id" {
  type        = string
  description = "Proxy AMI built with packaging/packer (arm64 for the default t4g.small)."
}

variable "instance_type" {
  type    = string
  default = "t4g.small"
}

variable "allowed_client_cidrs" {
  type        = list(string)
  description = "Who may reach the NLB at all (security group). Use your own address for a test: [\"203.0.113.7/32\"]."
}

variable "environment" {
  type    = string
  default = "example-proxy"
}

variable "signing_public_keys" {
  type = list(object({
    key_id     = string
    public_key = string
  }))
  description = "From nfsync keygen."
}

variable "client_ip_mode" {
  type    = string
  default = "preserve"
}

variable "listeners" {
  type = map(object({
    port         = number
    protocol     = optional(string, "TCP")
    idle_timeout = optional(number, 350)
  }))
  default = { web = { port = 80 } }
}

variable "health_check" {
  type    = any
  default = {}
}

variable "agent_config_delivery" {
  type    = string
  default = "user_data"
}

variable "create_test_backend" {
  type        = bool
  default     = true
  description = "A t4g.nano in a private subnet serving HTTP on 8080 (plain) and 8081 (expects PROXY v2, echoes the client address). Example only."
}

variable "create_debug_endpoints" {
  type        = bool
  default     = false
  description = "Interface endpoints for Session Manager / Run Command (ssm, ssmmessages, ec2messages) so you can inspect the hosts without NAT. Billed per hour and AZ."
}
