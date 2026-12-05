# The harness registry and the proxy configuration are built here and
# handed to the containers as environment variables from Secrets Manager.
# Neither holds a credential, but both decide what may be scanned, so they
# are kept where only the harness can read them.

locals {
  # The environment variable the proxy reads each service's key from.
  service_env = { for name, _ in var.services : name => "SEAMLINE_SERVICE_${upper(replace(name, "-", "_"))}" }

  proxy_url = "http://proxy.${aws_service_discovery_private_dns_namespace.this.name}:8080"

  registry = {
    proxy_url = local.proxy_url
    runner = {
      kind            = "ecs"
      region          = data.aws_region.current.region
      cluster         = aws_ecs_cluster.this.name
      subnets         = aws_subnet.private[*].id
      security_groups = [aws_security_group.plugins.id]
      bucket          = aws_s3_bucket.transit.bucket
    }
    canary = {
      task_definition = aws_ecs_task_definition.plugin[var.canary_plugin].family
      read_only       = true
    }
    plugins = {
      for name, p in var.plugins : name => merge(
        {
          task_definition = aws_ecs_task_definition.plugin[name].family
          read_only       = p.read_only
        },
        { for k, v in { services = p.services } : k => v if length(p.services) > 0 },
        { for k, v in { service_requests = p.service_requests } : k => v if length(p.services) > 0 },
        { for k, v in { env = p.env } : k => v if length(p.env) > 0 },
      ) if name != var.canary_plugin
    }
    apps  = var.apps
    sinks = var.sinks
  }

  proxy_config = merge(
    {
      listen = ":8080"
      tickets = merge(
        {
          public_key_files = ["env:SEAMLINE_TICKET_PUBLIC_KEY"]
          max_requests     = var.ticket_max_requests
          scopes           = var.ticket_scopes
        },
        { for k, v in { max_service_requests = var.ticket_max_service_requests } : k => v if var.ticket_max_service_requests > 0 },
      )
    },
    # Only present when a plugin may call a service.
    length(var.services) == 0 ? {} : {
      services = {
        for name, s in var.services : name => merge(
          { host = s.host, header = s.header, value_env = local.service_env[name], path_prefixes = s.path_prefixes, methods = s.methods },
          { for k, v in { prefix = s.prefix } : k => v if s.prefix != "" },
        )
      }
    },
    # Only present when the targets are signed by a private CA.
    var.upstream_ca_pem == "" ? {} : { upstream_ca_file = "env:SEAMLINE_UPSTREAM_CA" },
    # Only present when there is an identity broker.
    {
      for key, value in {
        # With broker_audience the proxy proves its task role to the broker
        # and no token exists. Without it, the shared token is used.
        broker = merge(
          { url = var.broker_url },
          { for k, v in { token_env = "SEAMLINE_BROKER_TOKEN" } : k => v if var.broker_audience == "" },
          { for k, v in { aws = { region = data.aws_region.current.region, audience = var.broker_audience } } : k => v if var.broker_audience != "" },
        )
        allowed_issuers = var.non_production_issuers
      } : key => value if var.broker_url != ""
    },
  )
}

resource "aws_secretsmanager_secret" "registry" {
  name_prefix = "${var.name}-registry-"
}

resource "aws_secretsmanager_secret_version" "registry" {
  secret_id     = aws_secretsmanager_secret.registry.id
  secret_string = jsonencode(local.registry)
}

resource "aws_secretsmanager_secret" "proxy_config" {
  name_prefix = "${var.name}-proxy-config-"
}

resource "aws_secretsmanager_secret_version" "proxy_config" {
  secret_id     = aws_secretsmanager_secret.proxy_config.id
  secret_string = jsonencode(local.proxy_config)
}
