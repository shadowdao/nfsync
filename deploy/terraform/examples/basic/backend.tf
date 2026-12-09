# Test backend (example only): stock AL2023 on a t4g.nano in a private subnet.
#   :8080  python3 http.server (plain HTTP)
#   :8081  tiny HTTP server that expects a PROXY v2 header (HAProxy backend
#          option send_proxy_v2) and answers with the client address in it.
# No internet access needed: python3 is part of the AMI.

data "aws_ssm_parameter" "al2023_arm64" {
  count = var.create_test_backend ? 1 : 0
  name  = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
}

resource "aws_security_group" "backend" {
  count  = var.create_test_backend ? 1 : 0
  name   = "${var.name}-backend"
  vpc_id = aws_vpc.this.id
  ingress {
    description     = "from the proxy hosts"
    protocol        = "tcp"
    from_port       = 8080
    to_port         = 8081
    security_groups = [module.proxy.proxy_security_group_id]
  }
  egress {
    protocol    = "-1"
    from_port   = 0
    to_port     = 0
    cidr_blocks = [var.vpc_cidr]
  }
  tags = { Name = "${var.name}-backend" }
}

resource "aws_instance" "backend" {
  count                  = var.create_test_backend ? 1 : 0
  ami                    = data.aws_ssm_parameter.al2023_arm64[0].value
  instance_type          = "t4g.nano"
  subnet_id              = aws_subnet.private[0].id
  vpc_security_group_ids = [aws_security_group.backend[0].id]

  metadata_options {
    http_tokens = "required"
  }
  root_block_device {
    volume_type = "gp3"
    encrypted   = true
  }

  user_data = file("${path.module}/backend-user-data.sh")
  tags      = { Name = "${var.name}-backend" }
}
