# nfsync proxy-host AMI: Amazon Linux 2023 + nfsync + HAProxy + systemd units.
# See README.md in this directory for build commands and variables.

packer {
  required_version = ">= 1.10.0"
  required_plugins {
    amazon = {
      source  = "github.com/hashicorp/amazon"
      version = ">= 1.3.0"
    }
  }
}

# ---------------------------------------------------------------------------
# Variables
# ---------------------------------------------------------------------------

variable "region" {
  type        = string
  default     = "us-east-1"
  description = "Region to build in (the AMI is created here; copy it elsewhere with ami_regions)."
}

variable "arch" {
  type        = string
  default     = "arm64"
  description = "arm64 (Graviton) or amd64."
  validation {
    condition     = contains(["arm64", "amd64"], var.arch)
    error_message = "The arch must be arm64 or amd64."
  }
}

variable "instance_type" {
  type        = string
  default     = ""
  description = "Build instance type. Default: t4g.small (arm64) or t3.small (amd64)."
}

variable "nfsync_version" {
  type        = string
  description = "nfsync version without a leading v, e.g. 0.1.0. With nfsync_zip it must equal the version the binary reports."
}

variable "nfsync_zip" {
  type        = string
  default     = ""
  description = "Local release zip (dev builds: scripts/dist.sh output). Empty: download v<nfsync_version> from GitHub releases."
}

variable "nfsync_sha256sums" {
  type        = string
  default     = ""
  description = "Local nfsync_<v>_SHA256SUMS to check nfsync_zip against (optional)."
}

variable "nfsync_sha256sums_sig" {
  type        = string
  default     = ""
  description = "Local detached GPG signature of nfsync_sha256sums (optional; needs nfsync_sha256sums)."
}

variable "github_repo" {
  type        = string
  default     = "shadowdao/nfsync"
  description = "GitHub owner/repo to download releases from."
}

variable "signing_key_file" {
  type        = string
  default     = ""
  description = "Armored public key the SHA256SUMS signature must verify against. Default: docs/release-signing-key.asc."
}

variable "signing_key_fingerprint" {
  type        = string
  default     = "997F4330460FBB04B967FF0E5F4050088E1457E9"
  description = "Full fingerprint the signature must be made by (the release key in README.md)."
}

variable "haproxy_version" {
  type        = string
  default     = "3.0.30"
  description = "Exact HAProxy package version from the AL2023 repositories (dnf --showduplicates list haproxy). Pinned so the AMI tag is truthful."
}

variable "conntrack_max" {
  type        = number
  default     = 262144
  description = "net.netfilter.nf_conntrack_max baked into /etc/sysctl.d."
}

variable "haproxy_nofile" {
  type        = number
  default     = 1048576
  description = "LimitNOFILE for haproxy.service."
}

variable "root_volume_size" {
  type        = number
  default     = 8
  description = "Root volume size in GiB (gp3, encrypted)."
}

variable "kms_key_id" {
  type        = string
  default     = ""
  description = "KMS key for the root snapshot. Empty: the account's default EBS key (aws/ebs), which can't be shared with other accounts."
}

variable "vpc_id" {
  type        = string
  default     = ""
  description = "VPC for the build instance (empty: the default VPC)."
}

variable "subnet_id" {
  type        = string
  default     = ""
  description = "Subnet for the build instance. It needs a route to the internet (public IP + internet gateway) for SSH and, without nfsync_zip, for GitHub."
}

variable "ami_name_prefix" {
  type    = string
  default = "nfsync-proxy-al2023"
}

variable "ami_regions" {
  type        = list(string)
  default     = []
  description = "Extra regions to copy the AMI to."
}

variable "ami_users" {
  type        = list(string)
  default     = []
  description = "Account IDs to share the AMI with (needs a customer managed kms_key_id they can use)."
}

variable "ami_org_arns" {
  type    = list(string)
  default = []
}

variable "ami_ou_arns" {
  type    = list(string)
  default = []
}

variable "tags" {
  type        = map(string)
  default     = {}
  description = "Extra tags for the AMI, its snapshots and the build instance."
}

# ---------------------------------------------------------------------------

locals {
  al2023_arch   = var.arch == "arm64" ? "arm64" : "x86_64"
  instance_type = var.instance_type != "" ? var.instance_type : (var.arch == "arm64" ? "t4g.small" : "t3.small")
  stamp         = formatdate("YYYYMMDDhhmmss", timestamp())
  signing_key   = var.signing_key_file != "" ? var.signing_key_file : "${path.root}/../../docs/release-signing-key.asc"
  source_mode   = var.nfsync_zip != "" ? "local" : "github"

  # Files uploaded to /tmp/nfsync-build. Local release files are optional.
  uploads = compact([
    local.signing_key,
    var.nfsync_zip,
    var.nfsync_sha256sums,
    var.nfsync_sha256sums_sig,
  ])

  tags = merge(var.tags, {
    Name           = "${var.ami_name_prefix}-${var.arch}"
    nfsync_version = var.nfsync_version
    nfsync_source  = local.source_mode
    haproxy        = var.haproxy_version
    os             = "al2023"
    arch           = var.arch
  })
}

# Latest AL2023 for the architecture (kernel-default track).
data "amazon-parameterstore" "al2023" {
  name   = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-${local.al2023_arch}"
  region = var.region
}

source "amazon-ebs" "al2023" {
  region          = var.region
  source_ami      = data.amazon-parameterstore.al2023.value
  instance_type   = local.instance_type
  ami_name        = "${var.ami_name_prefix}-${var.arch}-nfsync-${var.nfsync_version}-${local.stamp}"
  ami_description = "nfsync ${var.nfsync_version} proxy host (HAProxy ${var.haproxy_version}) on AL2023 ${var.arch}; agent config not included"

  vpc_id                                    = var.vpc_id
  subnet_id                                 = var.subnet_id
  associate_public_ip_address               = true
  temporary_security_group_source_public_ip = true
  temporary_key_pair_type                   = "ed25519"

  communicator              = "ssh"
  ssh_username              = "ec2-user"
  ssh_interface             = "public_ip"
  ssh_clear_authorized_keys = true

  # The build instance and every instance launched from the AMI: IMDSv2 only.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }
  imds_support = "v2.0"
  ena_support  = true

  launch_block_device_mappings {
    device_name           = "/dev/xvda"
    volume_type           = "gp3"
    volume_size           = var.root_volume_size
    encrypted             = true
    kms_key_id            = var.kms_key_id
    delete_on_termination = true
  }

  ami_regions    = var.ami_regions
  ami_users      = var.ami_users
  ami_org_arns   = var.ami_org_arns
  ami_ou_arns    = var.ami_ou_arns
  snapshot_users = var.ami_users

  tags = merge(local.tags, {
    base_ami      = "{{ .SourceAMI }}"
    base_ami_name = "{{ .SourceAMIName }}"
  })
  snapshot_tags   = local.tags
  run_tags        = merge(local.tags, { Name = "packer-${var.ami_name_prefix}-${var.arch}" })
  run_volume_tags = local.tags
}

build {
  sources = ["source.amazon-ebs.al2023"]

  provisioner "shell" {
    inline = ["install -d -m 0700 /tmp/nfsync-build"]
  }

  # Unit files from packaging/systemd plus the AMI's own drop-ins and tuning.
  provisioner "file" {
    sources     = ["${path.root}/../systemd", "${path.root}/files"]
    destination = "/tmp/nfsync-build/"
  }

  provisioner "file" {
    sources     = local.uploads
    destination = "/tmp/nfsync-build/"
  }

  provisioner "shell" {
    execute_command = "sudo env {{ .Vars }} bash '{{ .Path }}'"
    environment_vars = [
      "NFSYNC_VERSION=${var.nfsync_version}",
      "NFSYNC_SOURCE=${local.source_mode}",
      "NFSYNC_ZIP=${basename(var.nfsync_zip)}",
      "NFSYNC_SUMS=${var.nfsync_sha256sums == "" ? "" : basename(var.nfsync_sha256sums)}",
      "NFSYNC_SIG=${var.nfsync_sha256sums_sig == "" ? "" : basename(var.nfsync_sha256sums_sig)}",
      "SIGNING_KEY=${basename(local.signing_key)}",
      "SIGNING_KEY_FPR=${var.signing_key_fingerprint}",
      "GITHUB_REPO=${var.github_repo}",
      "ARCH=${var.arch}",
      "HAPROXY_VERSION=${var.haproxy_version}",
      "CONNTRACK_MAX=${var.conntrack_max}",
      "HAPROXY_NOFILE=${var.haproxy_nofile}",
    ]
    script = "${path.root}/scripts/install.sh"
  }

  provisioner "shell" {
    execute_command = "sudo env {{ .Vars }} bash '{{ .Path }}'"
    script          = "${path.root}/scripts/cleanup.sh"
  }

  post-processor "manifest" {
    output     = "packer-manifest.json"
    strip_path = true
    custom_data = {
      nfsync_version = var.nfsync_version
      haproxy        = var.haproxy_version
      arch           = var.arch
    }
  }
}
