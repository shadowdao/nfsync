# Agent config delivery. The AMI has no agent.json and its nfsync units only
# start once the file exists (packaging/packer/files/require-config.conf);
# nfsync-configure (in the AMI) writes it and starts the agent.

resource "aws_ssm_parameter" "agent_config" {
  count       = var.agent_config_delivery == "ssm_parameter" ? 1 : 0
  name        = "/${var.name}/agent.json"
  description = "nfsync agent config for the ${var.name} proxy hosts (read at boot)"
  type        = "String" # public keys and addresses only; no secrets
  tier        = length(local.agent_config_json) > 4096 ? "Advanced" : "Standard"
  value       = local.agent_config_json
  tags        = local.tags
}

locals {
  # The proxy's /healthz port (the AMI defaults to 9181).
  proxy_listen = join("\n", [
    "install -d -m 0755 /etc/systemd/system/nfsync-proxy.service.d",
    "printf '[Service]\\nEnvironment=NFSYNC_PROXY_LISTEN=0.0.0.0:${local.health_port}\\n' >/etc/systemd/system/nfsync-proxy.service.d/25-listen.conf",
  ])
  user_data = var.agent_config_delivery == "user_data" ? join("\n", [
    "#!/bin/bash",
    "set -euo pipefail",
    local.proxy_listen,
    "/usr/local/sbin/nfsync-configure --stdin <<'NFSYNC_AGENT_JSON'",
    local.agent_config_json,
    "NFSYNC_AGENT_JSON",
    ""
    ]) : join("\n", [
    "#!/bin/bash",
    "set -euo pipefail",
    local.proxy_listen,
    "/usr/local/sbin/nfsync-configure --ssm-parameter '${aws_ssm_parameter.agent_config[0].name}' --region '${data.aws_region.current.region}'",
    "# agent config version: ${sha256(local.agent_config_json)}",
    ""
  ])
  burstable = can(regex("^t[0-9]", var.instance_type))
}

resource "aws_launch_template" "proxy" {
  name_prefix            = "${var.name}-"
  image_id               = var.ami_id
  instance_type          = var.instance_type
  update_default_version = true
  user_data              = base64encode(local.user_data)

  iam_instance_profile {
    arn = aws_iam_instance_profile.proxy.arn
  }

  network_interfaces {
    associate_public_ip_address = false
    delete_on_termination       = true
    security_groups             = [aws_security_group.proxy.id]
  }

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required" # IMDSv2 only
    http_put_response_hop_limit = 1
    instance_metadata_tags      = "disabled"
  }

  block_device_mappings {
    device_name = "/dev/xvda"
    ebs {
      volume_size           = var.root_volume_size
      volume_type           = "gp3"
      encrypted             = true
      kms_key_id            = var.root_volume_kms_key_id
      delete_on_termination = true
    }
  }

  dynamic "credit_specification" {
    for_each = local.burstable ? [1] : []
    content {
      cpu_credits = var.cpu_credits
    }
  }

  tag_specifications {
    resource_type = "instance"
    tags          = merge(local.tags, { Name = "${var.name}-host" })
  }
  tag_specifications {
    resource_type = "volume"
    tags          = merge(local.tags, { Name = "${var.name}-host" })
  }

  tags = local.tags
}

resource "aws_autoscaling_group" "proxy" {
  name                      = var.name
  min_size                  = var.min_size
  max_size                  = var.max_size
  desired_capacity          = var.desired_capacity
  vpc_zone_identifier       = var.proxy_subnet_ids
  target_group_arns         = [for tg in local.target_groups : tg.arn]
  health_check_type         = "ELB"
  health_check_grace_period = var.health_check_grace_period
  wait_for_elb_capacity     = var.wait_for_elb_capacity

  launch_template {
    id      = aws_launch_template.proxy.id
    version = aws_launch_template.proxy.latest_version
  }

  dynamic "instance_refresh" {
    for_each = var.instance_refresh.enabled ? [1] : []
    content {
      strategy = "Rolling"
      preferences {
        min_healthy_percentage = var.instance_refresh.min_healthy_percentage
        max_healthy_percentage = var.instance_refresh.max_healthy_percentage
        instance_warmup        = var.instance_refresh.instance_warmup
        auto_rollback          = var.instance_refresh.auto_rollback
      }
    }
  }

  dynamic "tag" {
    for_each = merge(local.tags, { Name = "${var.name}-host" })
    content {
      key                 = tag.key
      value               = tag.value
      propagate_at_launch = false # the launch template tags instances and volumes
    }
  }
}
