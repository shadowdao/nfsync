# Config bucket for the signed manifest. Example settings: force_destroy lets
# terraform destroy delete a bucket that still holds published objects.
resource "aws_s3_bucket" "config" {
  bucket_prefix = "${var.name}-config-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "config" {
  bucket                  = aws_s3_bucket.config.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

module "proxy" {
  source = "../../modules/nfsync-proxy"

  name             = var.name
  vpc_id           = aws_vpc.this.id
  nlb_subnet_ids   = aws_subnet.public[*].id
  proxy_subnet_ids = aws_subnet.private[*].id
  internal         = false

  ami_id        = var.ami_id
  instance_type = var.instance_type
  min_size      = 2
  max_size      = 4

  listeners            = var.listeners
  client_ip_mode       = var.client_ip_mode
  allowed_client_cidrs = var.allowed_client_cidrs
  health_check         = var.health_check

  environment                = var.environment
  source_bucket              = aws_s3_bucket.config.id
  source_prefix              = "${var.environment}/"
  signing_public_keys        = var.signing_public_keys
  trigger_interval           = "20s" # quick for a demo; 60s is a sensible default
  agent_config_delivery      = var.agent_config_delivery
  create_ssm_endpoint        = var.agent_config_delivery == "ssm_parameter" && !var.create_debug_endpoints
  enable_ssm_session_manager = var.create_debug_endpoints

  create_s3_gateway_endpoint  = true
  s3_endpoint_route_table_ids = [aws_route_table.private.id]

  tags = var.tags
}
