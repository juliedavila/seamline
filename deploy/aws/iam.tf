data "aws_iam_policy_document" "ecs_tasks" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

# Used by Fargate itself to pull images, write logs and inject secrets.
# Containers cannot use it.
resource "aws_iam_role" "execution" {
  name_prefix        = "${var.name}-exec-"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks.json
}

resource "aws_iam_role_policy_attachment" "execution" {
  role       = aws_iam_role.execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

data "aws_iam_policy_document" "execution_secrets" {
  statement {
    actions = ["secretsmanager:GetSecretValue"]
    resources = compact(concat([
      aws_secretsmanager_secret.registry.arn,
      aws_secretsmanager_secret.proxy_config.arn,
      var.ticket_private_key_secret_arn,
      var.broker_token_secret_arn,
    ], [for s in var.services : s.secret_arn]))
  }
}

resource "aws_iam_role_policy" "execution_secrets" {
  name   = "secrets"
  role   = aws_iam_role.execution.id
  policy = data.aws_iam_policy_document.execution_secrets.json
}

# The proxy's role, when it proves itself to the broker by role. It grants
# nothing: it exists so AWS can say which workload is asking.
resource "aws_iam_role" "proxy" {
  count              = var.broker_audience == "" ? 0 : 1
  name_prefix        = "${var.name}-proxy-"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks.json
}

# The harness service's own role: start, watch and stop plugin tasks, and
# move job files through the transit bucket. Nothing else.
resource "aws_iam_role" "harness" {
  name_prefix        = "${var.name}-harness-"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks.json
}

data "aws_iam_policy_document" "harness" {
  statement {
    sid       = "RunPluginTasks"
    actions   = ["ecs:RunTask"]
    resources = [for name, _ in var.plugins : "arn:aws:ecs:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:task-definition/${aws_ecs_task_definition.plugin[name].family}:*"]

    condition {
      test     = "ArnEquals"
      variable = "ecs:cluster"
      values   = [aws_ecs_cluster.this.arn]
    }
  }

  statement {
    sid       = "WatchAndStopTasks"
    actions   = ["ecs:DescribeTasks", "ecs:StopTask"]
    resources = ["arn:aws:ecs:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:task/${aws_ecs_cluster.this.name}/*"]
  }

  statement {
    sid       = "PassExecutionRoleToPluginTasks"
    actions   = ["iam:PassRole"]
    resources = [aws_iam_role.execution.arn]

    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["ecs-tasks.amazonaws.com"]
    }
  }

  statement {
    sid       = "TransitBucket"
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = ["${aws_s3_bucket.transit.arn}/*"]
  }

  dynamic "statement" {
    for_each = var.findings_bucket_arn == "" ? [] : [var.findings_bucket_arn]

    content {
      sid       = "FindingsBucket"
      actions   = ["s3:PutObject"]
      resources = ["${statement.value}/*"]
    }
  }

  dynamic "statement" {
    for_each = var.findings_queue_arn == "" ? [] : [var.findings_queue_arn]

    content {
      sid       = "FindingsQueue"
      actions   = ["sqs:SendMessage"]
      resources = [statement.value]
    }
  }

  statement {
    sid       = "HarnessFileSystem"
    actions   = ["elasticfilesystem:ClientMount", "elasticfilesystem:ClientWrite"]
    resources = [aws_efs_file_system.harness.arn]

    condition {
      test     = "StringEquals"
      variable = "elasticfilesystem:AccessPointArn"
      values   = [aws_efs_access_point.harness.arn]
    }
  }
}

resource "aws_iam_role_policy" "harness" {
  name   = "harness"
  role   = aws_iam_role.harness.id
  policy = data.aws_iam_policy_document.harness.json
}

# Plugin tasks and the proxy have no task role at all.
