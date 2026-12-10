# Load-test rig for the built-in proxy against HAProxy (design note section 8.4).
# Disposable: run.sh applies it, runs the scenarios through SSM and destroys it.
#
# Per stack (one per proxy instance type):
#   loadgen  --(direct or via the NLB)-->  proxy  -->  backend (loadgen echo, iperf3 -s)
# All hosts sit in one AZ, in one cluster placement group per stack (except
# burstable types), behind an NLB in that AZ only. No inbound access from the
# internet: everything is driven through SSM.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.0" }
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { Project = "nfsync-loadtest", RunID = var.run_id }
  }
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "run_id" {
  type        = string
  description = "Short id, part of every name."
}

variable "stacks" {
  description = "Proxy instance type per stack, and the sizes of its helpers."
  type = map(object({
    proxy   = string
    loadgen = string
    backend = string
  }))
  default = {
    c7g = { proxy = "c7g.large", loadgen = "c7g.4xlarge", backend = "c7g.2xlarge" }
    t4g = { proxy = "t4g.small", loadgen = "c7g.2xlarge", backend = "c7g.xlarge" }
  }
}

variable "haproxy_version" {
  type    = string
  default = "3.2.28"
}

data "aws_availability_zones" "az" {
  state = "available"
  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
}

data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
}

locals {
  name = "nfsync-lt-${var.run_id}"
  azs  = slice(data.aws_availability_zones.az.names, 0, 2)
}

# ---- network ----

resource "aws_vpc" "this" {
  cidr_block           = "10.77.0.0/16"
  enable_dns_hostnames = true
  tags                 = { Name = local.name }
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
}

resource "aws_subnet" "this" {
  count                   = 2
  vpc_id                  = aws_vpc.this.id
  cidr_block              = cidrsubnet(aws_vpc.this.cidr_block, 4, count.index)
  availability_zone       = local.azs[count.index]
  map_public_ip_on_launch = true # outbound only (dnf, S3, SSM); the SG admits nothing from outside
  tags                    = { Name = "${local.name}-${count.index}" }
}

resource "aws_route_table" "this" {
  vpc_id = aws_vpc.this.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this.id
  }
}

resource "aws_route_table_association" "this" {
  count          = 2
  subnet_id      = aws_subnet.this[count.index].id
  route_table_id = aws_route_table.this.id
}

resource "aws_security_group" "this" {
  name   = local.name
  vpc_id = aws_vpc.this.id
  ingress {
    description = "everything inside the VPC (the NLB and the test hosts)"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = [aws_vpc.this.cidr_block]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ---- artifacts and results ----

resource "aws_s3_bucket" "this" {
  bucket_prefix = "${local.name}-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "this" {
  bucket                  = aws_s3_bucket.this.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ---- IAM: SSM plus the bucket ----

resource "aws_iam_role" "this" {
  name_prefix = "nfsync-lt-"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.this.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_role_policy" "bucket" {
  role = aws_iam_role.this.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject"], Resource = "${aws_s3_bucket.this.arn}/*" },
      { Effect = "Allow", Action = ["s3:ListBucket"], Resource = aws_s3_bucket.this.arn },
    ]
  })
}

# run.sh remote drives a stack from its load generator: SendCommand to the
# rig's own instances only.
resource "aws_iam_role_policy" "controller" {
  name = "lt-controller"
  role = aws_iam_role.this.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "ssm:SendCommand"
        Resource = concat([for i in aws_instance.this : i.arn], ["arn:aws:ssm:*::document/AWS-RunShellScript"])
      },
      { Effect = "Allow", Action = ["ssm:GetCommandInvocation", "ssm:ListCommandInvocations"], Resource = "*" },
    ]
  })
}

resource "aws_iam_instance_profile" "this" {
  name_prefix = "nfsync-lt-"
  role        = aws_iam_role.this.name
}

# ---- hosts ----

# Burstable types (t4g) cannot join a cluster placement group: those stacks
# go without one, in the same subnet.
resource "aws_placement_group" "this" {
  for_each = { for k, v in var.stacks : k => v if !startswith(v.proxy, "t") }
  name     = "${local.name}-${each.key}"
  strategy = "cluster"
}

locals {
  hosts = merge([
    for s, t in var.stacks : {
      "${s}-proxy"   = { stack = s, role = "proxy", type = t.proxy }
      "${s}-loadgen" = { stack = s, role = "loadgen", type = t.loadgen }
      "${s}-backend" = { stack = s, role = "backend", type = t.backend }
    }
  ]...)
}

resource "aws_instance" "this" {
  for_each                    = local.hosts
  ami                         = data.aws_ssm_parameter.al2023.value
  instance_type               = each.value.type
  subnet_id                   = aws_subnet.this[0].id
  vpc_security_group_ids      = [aws_security_group.this.id]
  iam_instance_profile        = aws_iam_instance_profile.this.name
  placement_group             = try(aws_placement_group.this[each.value.stack].name, null)
  associate_public_ip_address = true
  # t4g in "standard" mode would throttle to its baseline once the burst
  # credits are spent, which is what a small production proxy sees too; keep
  # unlimited so the scenarios compare the engines, not the credit balance.
  dynamic "credit_specification" {
    for_each = startswith(each.value.type, "t") ? [1] : []
    content {
      cpu_credits = "unlimited"
    }
  }
  metadata_options {
    http_tokens = "required"
  }
  root_block_device {
    volume_size = 20
    volume_type = "gp3"
  }
  user_data = templatefile("${path.module}/user-data.sh.tftpl", {
    role            = each.value.role
    haproxy_version = var.haproxy_version
  })
  tags = { Name = "${local.name}-${each.key}", Stack = each.value.stack, Role = each.value.role }
}

# ---- NLB in front of each stack's proxy (port 8443, plain TCP) ----

resource "aws_lb" "this" {
  for_each           = var.stacks
  name               = substr("${local.name}-${each.key}", 0, 32)
  load_balancer_type = "network"
  internal           = true
  # Only the hosts' subnet: a node in an AZ without a target would time out
  # the connections DNS sends to it (cross-zone off, as recommended in
  # docs/aws-nlb-proxy.md, where every AZ has proxies).
  subnets                          = [aws_subnet.this[0].id]
  enable_cross_zone_load_balancing = false
}

resource "aws_lb_target_group" "this" {
  for_each    = var.stacks
  name        = substr("${local.name}-${each.key}", 0, 32)
  port        = 8443
  protocol    = "TCP"
  target_type = "instance"
  vpc_id      = aws_vpc.this.id
  # With client IP preservation, L1 through the NLB failed for both engines
  # (about half of the dials timed out at 2000/s, while the same ramp went
  # direct to 30k): one load generator address reuses its source ports
  # within the NLB's flow lifetime. Without it the NLB connects from its own
  # addresses and ports, as in a real deployment with many clients.
  # (Explanation not yet confirmed by a rerun.)
  preserve_client_ip = false
  health_check {
    protocol            = "TCP"
    interval            = 10
    healthy_threshold   = 2
    unhealthy_threshold = 2
  }
}

resource "aws_lb_target_group_attachment" "this" {
  for_each         = var.stacks
  target_group_arn = aws_lb_target_group.this[each.key].arn
  target_id        = aws_instance.this["${each.key}-proxy"].id
}

resource "aws_lb_listener" "this" {
  for_each          = var.stacks
  load_balancer_arn = aws_lb.this[each.key].arn
  port              = 8443
  protocol          = "TCP"
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.this[each.key].arn
  }
}

output "bucket" {
  value = aws_s3_bucket.this.id
}

output "hosts" {
  value = { for k, i in aws_instance.this : k => { id = i.id, ip = i.private_ip, type = i.instance_type } }
}

output "nlb" {
  value = { for k, l in aws_lb.this : k => l.dns_name }
}
