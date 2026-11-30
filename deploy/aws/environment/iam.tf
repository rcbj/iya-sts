# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# ---------------------------------------------------------------------------
# THE TWO ROLES A NODE'S TASK RUNS WITH, EACH WITH THE LEAST IT NEEDS.
#
# TASK ROLE — what the iya-sts CONTAINER can do with its credentials: read
# the database password, and the key-encryption key where it is a secret
# (kek.tf), with GetSecretValue at startup and DescribeSecret for the
# /admin/secrets report, and decrypt them with the project key, only through
# Secrets Manager; and, where the key-encryption key is the foundation's KMS
# key (the default since #391), wrap and unwrap the data encryption keys with
# it directly. Nothing else of the stores: no S3, no RDS API, no other
# secret, no other key. And, since #323, this environment's SPIFFE target
# groups: register and deregister targets there, and read the running tasks
# of this cluster. The schema-init container shares the role and uses none
# of it. The SPIFFE statement is useless without the matching one in the
# foundation's WORKLOAD BOUNDARY, which an administrator applies — the same
# ceiling as the certificate export above.
#
# AND, WHERE THERE IS A PUBLIC NAME, ONE MORE THING — `acm:ExportCertificate`
# on THAT ONE CERTIFICATE, which the `cert-init` container uses and the other
# two never call (2026-09-17). It is scoped to the certificate's own ARN
# rather than `*`, so the credential cannot be turned on any other certificate
# in the account, and it is absent entirely in `dev` and `ci`, which request
# none. The statement is useless without the matching one in the foundation's
# WORKLOAD BOUNDARY, which an administrator applies — a permissions boundary
# is a ceiling, and a role policy cannot rise above it.
#
# EXECUTION ROLE — what ECS itself does on the task's behalf before a container
# runs: pull the images, write to the log group, and inject the three
# secrets that arrive as environment variables (the admin API client secret
# into iya-sts; the master and application passwords into schema-init).
#
# Both carry the foundation's permissions boundary; the deployer cannot create
# a role without it.
#
# A THIRD ROLE, AT THE END OF THIS FILE, IS NOT A TASK'S (#214): the ECS
# infrastructure role, with which ECS itself manages each node's upload volume.
# It carries a boundary of its own.
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "ecs_tasks_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "task" {
  name                 = "${local.role_prefix}-task"
  description          = "iya-sts ${var.environment}: the container reads its key and database password"
  assume_role_policy   = data.aws_iam_policy_document.ecs_tasks_trust.json
  permissions_boundary = data.aws_iam_policy.workload_boundary.arn
}

data "aws_iam_policy_document" "task" {
  statement {
    sid     = "ReadTheKeyAndTheDatabasePassword"
    actions = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
    # In a cell (#98) the key is the global/ stack's replica here, and the
    # node also reads its CELL key-encryption key and the global database's
    # password. `compact`, because a cell's `base` phase has no global
    # secrets yet and runs no node to read them.
    #
    # THE `kek` SECRET ONLY WHERE A NODE READS IT (kek.tf, #391): as the KEK
    # with `kek_provider = "secret"`, as the previous KEK while migrating.
    # With a KMS KEK the node never asks for it, so it may not.
    resources = compact(concat([
      local.kek_reads_secret ? local.shared_secret_arns["kek"] : "",
      aws_secretsmanager_secret.main["db-app-password"].arn,
      ], local.multi ? [
      aws_secretsmanager_secret.main["cell-kek"].arn,
      lookup(local.global_secret_arns, "global-db-app-password", ""),
    ] : []))
  }
  statement {
    sid       = "DecryptThemThroughSecretsManager"
    actions   = ["kms:Decrypt"]
    resources = compact([local.kms_key_arn, local.global_kms_key_arn])
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["secretsmanager.${local.region}.amazonaws.com"]
    }
  }

  # THE KEY-ENCRYPTION KEY IN KMS (kek.tf, #391), called directly by the
  # node: DescribeKey at start (the service checks the key is enabled,
  # ENCRYPT_DECRYPT and SYMMETRIC_DEFAULT), Encrypt and Decrypt to wrap and
  # unwrap each data encryption key, and GetKeyRotationStatus for the
  # /admin/secrets report. On the key's primary and replica ARNs and nothing
  # else; no `kms:ViaService`, because no AWS service is between the node and
  # the key. Absent with `kek_provider = "secret"`. The foundation's
  # workload boundary carries the same four on the same key.
  dynamic "statement" {
    for_each = local.kek_in_kms ? [1] : []
    content {
      sid = "WrapAndUnwrapWithTheKeyEncryptionKey"
      actions = [
        "kms:DescribeKey", "kms:Encrypt", "kms:Decrypt",
        "kms:GetKeyRotationStatus",
      ]
      resources = local.kek_key_arns
    }
  }

  # AND ITS ROTATION (`kek_rotation_grant`, kek.tf). The service's
  # `keys.kek-age` job and the console's *Rotate the key-encryption key*
  # call keystore.rotateKek(), which for `aws-kms` is ONE call,
  # RotateKeyOnDemand on the key ID (common/secrets.js). KMS keeps every
  # earlier backing key behind the same ID, so nothing is re-wrapped and no
  # other action is needed. On the PRIMARY's ARN only: a multi-region key is
  # rotated through its primary and the replicas follow, so the service, on a
  # node in a REPLICA's region, describes its replica, reads the primary's ARN
  # and region from it, and rotates the primary with a client for that region
  # (common/secrets.js, `aws-kms`'s primaryOf()). One statement serves every
  # cell. Rotation is not deletion, a key-policy change or a disable: old
  # material still decrypts, so the worst a compromised task does with it is
  # spend the key's on-demand rotations (AWS caps them per key). The workload
  # boundary carries the same action on the same key.
  dynamic "statement" {
    for_each = local.kek_in_kms && var.kek_rotation_grant ? [1] : []
    content {
      sid       = "RotateTheKeyEncryptionKey"
      actions   = ["kms:RotateKeyOnDemand"]
      resources = [local.kek_primary_arn]
    }
  }

  # AND WHEN IT WAS LAST ROTATED, on the primary — whatever the grant above:
  # before the `keys.kek-age` job rotates, it asks ListKeyRotations (through
  # the primary, from a replica's region) for the newest rotation by anybody —
  # another cell, KMS's own yearly rotation, an operator — and restarts its
  # clock from that instead of rotating twice or logging STS-KEYS-0219. A
  # read: it lists dates and key ids, never material. DescribeKey on the
  # primary is already in WrapAndUnwrapWithTheKeyEncryptionKey.
  dynamic "statement" {
    for_each = local.kek_in_kms ? [1] : []
    content {
      sid       = "ReadTheKeyEncryptionKeyRotations"
      actions   = ["kms:ListKeyRotations"]
      resources = [local.kek_primary_arn]
    }
  }

  # cert-init, and only where there is a certificate to export. ACM encrypts
  # the key under a passphrase the caller supplies, so this action alone does
  # not hand anybody a usable key — but it is the whole of what it takes to
  # get one, so it names the certificate.
  dynamic "statement" {
    for_each = local.public_name ? [1] : []
    content {
      sid       = "ExportThePublicCertificateForTheNodeToServe"
      actions   = ["acm:ExportCertificate"]
      resources = [local.public_certificate_arn]
    }
  }

  # The mail channel's SES transport (#311, mail.tf), and only FROM this
  # environment's own address. SCOPED BY `ses:FromAddress`, NOT BY THE
  # IDENTITY'S ARN: while the account is in the SES sandbox, SES authorizes a
  # send against EVERY identity it involves — the recipient's verified
  # identity as well as the sender's — so a policy naming only
  # `identity/<domain>` was refused on `identity/tester1@iyasec.io` (the first
  # testidp send, 2026-09-28, STS-MAIL-0008). The condition is what keeps it
  # narrow: any identity, only this From address. The transport always sets
  # `FromEmailAddress` (common/mail_transports.ts), which is what the key reads.
  dynamic "statement" {
    for_each = local.mail_ses ? [1] : []
    content {
      sid       = "SendMailFromTheEnvironmentsOwnAddress"
      actions   = ["ses:SendEmail", "ses:SendRawEmail"]
      resources = ["arn:${local.partition}:ses:${local.region}:${local.account_id}:identity/*"]
      condition {
        test     = "StringEquals"
        variable = "ses:FromAddress"
        values   = [local.mail_from]
      }
      # AND ONLY TO THESE RECIPIENTS, where the environment names any
      # (`mail_allowed_recipients`, 2026-09-28). The suite creates people
      # with addresses like `x@suite.example.test`, and every one of them is
      # sent a security notice: in the SES sandbox SES rejects those, and out
      # of it SES would try to deliver them and each would hard-bounce against
      # the account's reputation. Refused here, IAM answers AccessDenied before
      # SES sees the message — no quota, no bounce — and the service
      # dead-letters it (STS-MAIL-0008) with that reason on Monitoring → Mail.
      dynamic "condition" {
        for_each = length(var.mail_allowed_recipients) > 0 ? [1] : []
        content {
          test     = "ForAllValues:StringLike"
          variable = "ses:Recipients"
          values   = var.mail_allowed_recipients
        }
      }
    }
  }

  # THE SPIFFE TARGET GROUPS (#323). ECS allows five target groups on a
  # service and published_ports uses all five, so these groups are not on a
  # load_balancer block. The node registers and deregisters its address in
  # the groups named <prefix>-sp-<port> (and a cell's <prefix>-s<port>), and
  # reads the RUNNING tasks of this cluster to drop an address that is gone.
  # DescribeTargetGroups cannot be scoped to an ARN. The code then keeps
  # only this cluster's names, so another environment's groups are not
  # changed. Inert until an administrator re-applies foundation/: the
  # workload boundary is the ceiling.
  statement {
    sid = "ReconcileSpiffeTargetGroups"
    actions = [
      "elasticloadbalancing:RegisterTargets",
      "elasticloadbalancing:DeregisterTargets",
      "elasticloadbalancing:DescribeTargetHealth",
    ]
    resources = [
      "arn:${local.partition}:elasticloadbalancing:${local.region}:${local.account_id}:targetgroup/${local.prefix}-sp-*/*",
      "arn:${local.partition}:elasticloadbalancing:${local.region}:${local.account_id}:targetgroup/${local.prefix}-s??/*",
      "arn:${local.partition}:elasticloadbalancing:${local.region}:${local.account_id}:targetgroup/${local.prefix}-s???/*",
      "arn:${local.partition}:elasticloadbalancing:${local.region}:${local.account_id}:targetgroup/${local.prefix}-s????/*",
      "arn:${local.partition}:elasticloadbalancing:${local.region}:${local.account_id}:targetgroup/${local.prefix}-s?????/*",
    ]
  }
  statement {
    sid       = "ListSpiffeTargetGroups"
    actions   = ["elasticloadbalancing:DescribeTargetGroups"]
    resources = ["*"]
  }
  statement {
    sid     = "ReadRunningNodeTasks"
    actions = ["ecs:ListTasks", "ecs:DescribeTasks"]
    resources = [
      "arn:${local.partition}:ecs:${local.region}:${local.account_id}:cluster/${local.prefix}",
      "arn:${local.partition}:ecs:${local.region}:${local.account_id}:task/${local.prefix}/*",
    ]
  }
}

resource "aws_iam_role_policy" "task" {
  name   = "read-secrets"
  role   = aws_iam_role.task.id
  policy = data.aws_iam_policy_document.task.json
}

resource "aws_iam_role" "execution" {
  name                 = "${local.role_prefix}-exec"
  description          = "iya-sts ${var.environment}: ECS pulls images, writes logs, injects secrets"
  assume_role_policy   = data.aws_iam_policy_document.ecs_tasks_trust.json
  permissions_boundary = data.aws_iam_policy.workload_boundary.arn
}

data "aws_iam_policy_document" "execution" {
  statement {
    sid       = "EcrLogin"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }
  statement {
    sid       = "PullTheProjectImages"
    actions   = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"]
    resources = [data.aws_ecr_repository.main.arn]
  }
  statement {
    sid       = "WriteContainerLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${data.aws_cloudwatch_log_group.containers.arn}:*"]
  }
  statement {
    sid     = "InjectTheThreeEnvironmentSecrets"
    actions = ["secretsmanager:GetSecretValue"]
    # The first is the global/ stack's replica in a cell (#98); `compact`
    # for a cell's `base` phase, as in the task role.
    resources = compact([
      local.shared_secret_arns["admin-api-client-secret"],
      aws_secretsmanager_secret.main["db-master-password"].arn,
      aws_secretsmanager_secret.main["db-app-password"].arn,
      local.edge_secret_arn,
    ])
  }

  # THE GLOBAL SCHEMA'S TWO (#98), in the primary cell only: its
  # `global-schema-init` container runs as the global database's master user
  # and sets the `sts_app` role's password there (ecs.tf).
  dynamic "statement" {
    for_each = local.global_schema_init ? [1] : []
    content {
      sid     = "InjectTheGlobalSchemaSecrets"
      actions = ["secretsmanager:GetSecretValue"]
      resources = [
        local.global.master_secret_arn,
        lookup(local.global_secret_arns, "global-db-app-password", ""),
      ]
    }
  }

  # THE PRODUCT-MODE THREE (2026-09-17, the KDC's two 2026-09-18): the
  # bootstrap administrator's password, injected into iya-sts so that the
  # only way into a fresh deployment is in Secrets Manager rather than in a
  # log, and the krbtgt and service account passwords without which a product
  # KDC issues nothing (secrets.tf).
  #
  # A statement of its own rather than a fourth ARN in the one above, so that
  # the policy `dev` and `ci` render is the policy they rendered before —
  # their whole job is to be the unchanged standard, and even a sid that says
  # "three" when it means four is a diff on their next apply.
  #
  # In a cell (#98) they are the global/ stack's replicas here, and absent in
  # a cell's `base` phase, which runs no node.
  dynamic "statement" {
    for_each = local.product && local.full ? [1] : []
    content {
      sid     = "InjectTheProductModeSecrets"
      actions = ["secretsmanager:GetSecretValue"]
      resources = [
        local.shared_secret_arns["bootstrap-admin-password"],
        local.shared_secret_arns["bootstrap-admin-username"],
        local.shared_secret_arns["krb5-krbtgt-password"],
        local.shared_secret_arns["krb5-service-password"],
      ]
    }
  }
  statement {
    sid       = "DecryptThemThroughSecretsManager"
    actions   = ["kms:Decrypt"]
    resources = compact([local.kms_key_arn, local.global_kms_key_arn])
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["secretsmanager.${local.region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role_policy" "execution" {
  name   = "pull-log-inject"
  role   = aws_iam_role.execution.id
  policy = data.aws_iam_policy_document.execution.json
}

# ---------------------------------------------------------------------------
# THE ECS INFRASTRUCTURE ROLE: ECS CREATES, ATTACHES AND DELETES EACH NODE'S
# RISK DATASET UPLOAD VOLUME WITH IT (#214).
#
# Not a task role and never one: it is assumed by `ecs.amazonaws.com` (the
# service scheduler), not `ecs-tasks.amazonaws.com`, and no container ever
# holds its credentials. It carries a boundary of its OWN,
# `iya-sts-ecs-infrastructure-boundary`, rather than the workload boundary,
# so that nothing a container may do was widened to make room for it; and the
# deployer may pass a role of this name to ECS itself and to nothing else
# (foundation/iam_deployer.tf).
#
# LEAST PRIVILEGE, BY TAG. AWS's managed `AmazonECSInfrastructureRolePolicy-
# ForVolumes` is the model, narrowed to this environment:
#   * a volume is created only with the two tags ECS puts on one it manages,
#     `AmazonECSManaged = true` and `AmazonECSCreated = <the task's ARN>`, and
#     the task must be in THIS environment's cluster;
#   * a volume is attached, detached and deleted only if it carries those
#     tags — so the role cannot touch any other volume in the account;
#   * no snapshot statement: the volume starts empty, from no snapshot.
# THE INSTANCE side of an attach is Fargate's, in an account that is not this
# one, which is why that resource names no account (as the managed policy's
# does not).
#
# THE KEY: EBS encrypts under the project key on the caller's behalf, which is
# a data key made without plaintext and a GRANT the volume uses for as long as
# it is attached. Both are asked only through EC2 (`kms:ViaService`), only for
# an EBS volume's encryption context, and the grant only for an AWS resource.
# The key policy delegates to IAM (foundation/kms.tf), so this is the whole of
# it — no key policy edit.
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "ecs_infrastructure_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "ecs_infrastructure" {
  name                 = "${local.role_prefix}-ecs-infra"
  description          = "iya-sts ${var.environment}: ECS creates, attaches and deletes each node's upload volume"
  assume_role_policy   = data.aws_iam_policy_document.ecs_infrastructure_trust.json
  permissions_boundary = data.aws_iam_policy.ecs_infrastructure_boundary.arn
}

locals {
  # The ARN a task of THIS environment's cluster has, which ECS writes into
  # the `AmazonECSCreated` tag of every volume it creates for one.
  ecs_task_arns = "arn:${local.partition}:ecs:${local.region}:${local.account_id}:task/${local.prefix}/*"
  ec2_volumes   = "arn:${local.partition}:ec2:${local.region}:${local.account_id}:volume/*"
}

data "aws_iam_policy_document" "ecs_infrastructure" {
  statement {
    sid       = "CreateOnlyEcsManagedVolumesForThisCluster"
    actions   = ["ec2:CreateVolume"]
    resources = [local.ec2_volumes]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestTag/AmazonECSManaged"
      values   = ["true"]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:RequestTag/AmazonECSCreated"
      values   = [local.ecs_task_arns]
    }
  }
  statement {
    sid       = "TagThemOnlyWhileCreating"
    actions   = ["ec2:CreateTags"]
    resources = [local.ec2_volumes]
    condition {
      test     = "StringEquals"
      variable = "ec2:CreateAction"
      values   = ["CreateVolume"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:RequestTag/AmazonECSManaged"
      values   = ["true"]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:RequestTag/AmazonECSCreated"
      values   = [local.ecs_task_arns]
    }
  }
  statement {
    sid       = "FollowTheirState"
    actions   = ["ec2:DescribeVolumes", "ec2:DescribeAvailabilityZones"]
    resources = ["*"]
  }
  statement {
    sid       = "AttachAndDetachOnlyThem"
    actions   = ["ec2:AttachVolume", "ec2:DetachVolume"]
    resources = [local.ec2_volumes]
    condition {
      test     = "StringEquals"
      variable = "aws:ResourceTag/AmazonECSManaged"
      values   = ["true"]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:ResourceTag/AmazonECSCreated"
      values   = [local.ecs_task_arns]
    }
  }
  statement {
    sid       = "ToTheFargateHost"
    actions   = ["ec2:AttachVolume", "ec2:DetachVolume"]
    resources = ["arn:${local.partition}:ec2:${local.region}:*:instance/*"]
  }
  statement {
    sid       = "DeleteOnlyThem"
    actions   = ["ec2:DeleteVolume"]
    resources = [local.ec2_volumes]
    condition {
      test     = "StringEquals"
      variable = "aws:ResourceTag/AmazonECSManaged"
      values   = ["true"]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:ResourceTag/AmazonECSCreated"
      values   = [local.ecs_task_arns]
    }
  }

  statement {
    sid       = "DescribeTheProjectKey"
    actions   = ["kms:DescribeKey"]
    resources = [local.kms_key_arn]
  }
  statement {
    sid       = "EncryptTheVolumeThroughEc2"
    actions   = ["kms:GenerateDataKeyWithoutPlaintext"]
    resources = [local.kms_key_arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["ec2.${local.region}.amazonaws.com"]
    }
    condition {
      test     = "ForAnyValue:StringEquals"
      variable = "kms:EncryptionContextKeys"
      values   = ["aws:ebs:id"]
    }
  }
  statement {
    sid       = "GrantTheKeyToTheVolumeThroughEc2"
    actions   = ["kms:CreateGrant"]
    resources = [local.kms_key_arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["ec2.${local.region}.amazonaws.com"]
    }
    condition {
      test     = "Bool"
      variable = "kms:GrantIsForAWSResource"
      values   = ["true"]
    }
    condition {
      test     = "ForAnyValue:StringEquals"
      variable = "kms:EncryptionContextKeys"
      values   = ["aws:ebs:id"]
    }
  }
}

resource "aws_iam_role_policy" "ecs_infrastructure" {
  name   = "manage-upload-volumes"
  role   = aws_iam_role.ecs_infrastructure.id
  policy = data.aws_iam_policy_document.ecs_infrastructure.json
}
