resource "aws_ecs_cluster" "this" {
  name = var.name

  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_cloudwatch_log_group" "this" {
  name              = "/${var.name}"
  retention_in_days = var.log_retention_days
}

resource "aws_service_discovery_private_dns_namespace" "this" {
  name = "${var.name}.internal"
  vpc  = aws_vpc.this.id
}

locals {
  logs = { for stream in ["proxy", "harness", "plugin"] : stream => {
    logDriver = "awslogs"
    options = {
      "awslogs-group"         = aws_cloudwatch_log_group.this.name
      "awslogs-region"        = data.aws_region.current.region
      "awslogs-stream-prefix" = stream
    }
  } }

  shared = [{ sourceVolume = "seamline", containerPath = "/seamline", readOnly = false }]

  # ECS fills these in when a container leaves them out, and Terraform then
  # sees a difference on every plan and replaces the task definition, which
  # restarts the proxy and the harness. Writing them out keeps a plan with
  # no changes empty.
  container_defaults = {
    environment    = []
    mountPoints    = []
    portMappings   = []
    systemControls = []
    volumesFrom    = []
  }
  drop_all = { capabilities = { add = [], drop = ["ALL"] } }
}

# --- Plugin tasks -------------------------------------------------------

# One task definition per plugin, with three containers on one scratch
# volume. No task role: the task holds no AWS credentials. The job ticket
# and the storage URLs arrive as per-run overrides from the harness.
resource "aws_ecs_task_definition" "plugin" {
  for_each = var.plugins

  family                   = "${var.name}-plugin-${each.key}"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = each.value.cpu
  memory                   = each.value.memory
  execution_role_arn       = aws_iam_role.execution.arn

  volume {
    name = "seamline"
  }

  container_definitions = jsonencode([for c in [
    {
      # Downloads the job file and installs the helper on the volume. Runs
      # as root so it can make the work directory writable for the plugin.
      name             = "fetch"
      image            = var.images.io
      command          = ["fetch"]
      user             = "0"
      essential        = false
      mountPoints      = local.shared
      logConfiguration = local.logs["plugin"]
    },
    {
      # The plugin image, unchanged. Its own command is started through the
      # helper, which records when it exits.
      name             = "plugin"
      image            = each.value.image
      entryPoint       = ["/seamline/bin/seamline-io", "run", "--"]
      command          = each.value.command
      essential        = false
      dependsOn        = [{ containerName = "fetch", condition = "SUCCESS" }]
      mountPoints      = local.shared
      linuxParameters  = local.drop_all
      logConfiguration = local.logs["plugin"]
    },
    {
      # Waits for the plugin to exit and uploads its output. When this
      # container exits, the task stops.
      name             = "collect"
      image            = var.images.io
      command          = ["collect"]
      user             = "0"
      essential        = true
      dependsOn        = [{ containerName = "fetch", condition = "SUCCESS" }]
      mountPoints      = local.shared
      logConfiguration = local.logs["plugin"]
    },
  ] : merge(local.container_defaults, c)])
}

# --- Scope proxy --------------------------------------------------------

resource "aws_ecs_task_definition" "proxy" {
  family                   = "${var.name}-proxy"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 512
  memory                   = 1024
  execution_role_arn       = aws_iam_role.execution.arn
  # No role unless the proxy proves itself to the broker by role.
  task_role_arn = one(aws_iam_role.proxy[*].arn)

  container_definitions = jsonencode([merge(local.container_defaults, {
    name                   = "proxy"
    image                  = var.images.proxy
    command                = ["-config", "env:SEAMLINE_PROXY_CONFIG"]
    essential              = true
    readonlyRootFilesystem = true
    portMappings           = [{ containerPort = 8080, hostPort = 8080, protocol = "tcp" }]
    linuxParameters        = local.drop_all
    environment = concat(
      [{ name = "SEAMLINE_TICKET_PUBLIC_KEY", value = var.ticket_public_key }],
      # A CA certificate is public, so it travels as a plain variable.
      var.upstream_ca_pem == "" ? [] : [{ name = "SEAMLINE_UPSTREAM_CA", value = var.upstream_ca_pem }],
    )
    secrets = concat(
      [{ name = "SEAMLINE_PROXY_CONFIG", valueFrom = aws_secretsmanager_secret.proxy_config.arn }],
      var.broker_token_secret_arn == "" ? [] : [{ name = "SEAMLINE_BROKER_TOKEN", valueFrom = var.broker_token_secret_arn }],
      [for name, s in var.services : { name = local.service_env[name], valueFrom = s.secret_arn }],
    )
    logConfiguration = local.logs["proxy"]
  })])
}

resource "aws_service_discovery_service" "proxy" {
  name = "proxy"

  dns_config {
    namespace_id = aws_service_discovery_private_dns_namespace.this.id

    dns_records {
      type = "A"
      ttl  = 10
    }
  }
}

resource "aws_ecs_service" "proxy" {
  name            = "proxy"
  cluster         = aws_ecs_cluster.this.id
  task_definition = aws_ecs_task_definition.proxy.arn
  launch_type     = "FARGATE"
  # One task: a job's request budget is counted in the proxy's memory.
  desired_count = 1

  network_configuration {
    subnets          = aws_subnet.private[*].id
    security_groups  = [aws_security_group.proxy.id]
    assign_public_ip = false
  }

  service_registries {
    registry_arn = aws_service_discovery_service.proxy.arn
  }

  depends_on = [aws_secretsmanager_secret_version.proxy_config]
}

# --- Harness service ----------------------------------------------------

resource "aws_ecs_task_definition" "harness" {
  family                   = "${var.name}-harness"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 512
  memory                   = 1024
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.harness.arn

  volume {
    name = "data"

    efs_volume_configuration {
      file_system_id     = aws_efs_file_system.harness.id
      transit_encryption = "ENABLED"

      authorization_config {
        access_point_id = aws_efs_access_point.harness.id
        iam             = "ENABLED"
      }
    }
  }

  container_definitions = jsonencode([merge(local.container_defaults, {
    name  = "harness"
    image = var.images.harness
    command = [
      "serve", "-listen", ":8070",
      "-registry", "env:SEAMLINE_REGISTRY", "-key", "env:SEAMLINE_TICKET_KEY",
      "-out", "/var/lib/seamline/runs", "-state", "/var/lib/seamline/state",
    ]
    user            = "65532:65532"
    essential       = true
    portMappings    = [{ containerPort = 8070, hostPort = 8070, protocol = "tcp" }]
    mountPoints     = [{ sourceVolume = "data", containerPath = "/var/lib/seamline", readOnly = false }]
    linuxParameters = local.drop_all
    secrets = [
      { name = "SEAMLINE_REGISTRY", valueFrom = aws_secretsmanager_secret.registry.arn },
      { name = "SEAMLINE_TICKET_KEY", valueFrom = var.ticket_private_key_secret_arn },
    ]
    logConfiguration = local.logs["harness"]
  })])
}

resource "aws_service_discovery_service" "harness" {
  name = "harness"

  dns_config {
    namespace_id = aws_service_discovery_private_dns_namespace.this.id

    dns_records {
      type = "A"
      ttl  = 10
    }

    # The public endpoint finds the harness here and needs its port too.
    dynamic "dns_records" {
      for_each = var.public_endpoint ? [1] : []

      content {
        type = "SRV"
        ttl  = 10
      }
    }
  }
}

resource "aws_ecs_service" "harness" {
  name            = "harness"
  cluster         = aws_ecs_cluster.this.id
  task_definition = aws_ecs_task_definition.harness.arn
  launch_type     = "FARGATE"
  # One task: runs in progress and used workload tokens are held in memory.
  desired_count    = 1
  platform_version = "1.4.0"

  network_configuration {
    subnets          = local.harness_subnets
    security_groups  = [aws_security_group.harness.id]
    assign_public_ip = false
  }

  service_registries {
    registry_arn   = aws_service_discovery_service.harness.arn
    container_name = var.public_endpoint ? "harness" : null
    container_port = var.public_endpoint ? 8070 : null
  }

  depends_on = [aws_efs_mount_target.harness, aws_secretsmanager_secret_version.registry]
}
