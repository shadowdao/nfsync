# Instance role: read-only access to the config source. The s3 source only
# calls GetObject (conditional, If-None-Match; internal/source/s3src).
# ListBucket on the prefix is optional: it turns a missing object's 403 into
# a clearer 404 in /status. Hosts never get PutObject.

data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "proxy" {
  name               = "${var.name}-hosts"
  assume_role_policy = data.aws_iam_policy_document.assume.json
  tags               = local.tags
}

data "aws_iam_policy_document" "proxy" {
  statement {
    sid       = "ReadConfig"
    actions   = ["s3:GetObject"]
    resources = concat(["arn:${data.aws_partition.current.partition}:s3:::${var.source_bucket}/${local.source_prefix}*"], var.extra_s3_read_arns)
  }
  statement {
    sid       = "ListConfigPrefix"
    actions   = ["s3:ListBucket"]
    resources = ["arn:${data.aws_partition.current.partition}:s3:::${var.source_bucket}"]
    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["${local.source_prefix}*"]
    }
  }
  dynamic "statement" {
    for_each = length(var.source_kms_key_arns) > 0 ? [1] : []
    content {
      sid       = "DecryptConfig"
      actions   = ["kms:Decrypt"]
      resources = var.source_kms_key_arns
      # Only for S3 reads (SSE-KMS), not direct Decrypt calls with the key.
      condition {
        test     = "StringLike"
        variable = "kms:ViaService"
        values   = ["s3.*"] # s3.<region>.amazonaws.com[.cn]
      }
    }
  }
  dynamic "statement" {
    for_each = var.agent_config_delivery == "ssm_parameter" ? [1] : []
    content {
      sid       = "ReadAgentConfig"
      actions   = ["ssm:GetParameter"]
      resources = [aws_ssm_parameter.agent_config[0].arn]
    }
  }
}

resource "aws_iam_role_policy" "proxy" {
  name   = "nfsync-config-read"
  role   = aws_iam_role.proxy.id
  policy = data.aws_iam_policy_document.proxy.json
}

resource "aws_iam_role_policy_attachment" "ssm_core" {
  count      = var.enable_ssm_session_manager ? 1 : 0
  role       = aws_iam_role.proxy.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "proxy" {
  name = "${var.name}-hosts"
  role = aws_iam_role.proxy.name
  tags = local.tags
}
