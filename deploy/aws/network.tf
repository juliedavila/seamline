# One VPC with private subnets only. There is no internet gateway and no
# NAT gateway, so nothing here can reach the internet. AWS services are
# reached through VPC endpoints.

data "aws_region" "current" {}
data "aws_caller_identity" "current" {}

resource "aws_vpc" "this" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = var.name }
}

resource "aws_subnet" "private" {
  count = 2

  vpc_id            = aws_vpc.this.id
  availability_zone = var.availability_zones[count.index]
  cidr_block        = cidrsubnet(var.vpc_cidr, 4, count.index)

  tags = { Name = "${var.name}-private-${count.index}" }
}

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.this.id

  tags = { Name = "${var.name}-private" }
}

resource "aws_route_table_association" "private" {
  count = 2

  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private.id
}

# --- Security groups ---------------------------------------------------

# Plugin tasks. The only ways out are the scope proxy, S3 (job files in,
# output back, image layers) and the endpoints Fargate itself needs to pull
# the image and ship logs. The task has no IAM role, so reaching an AWS
# endpoint gets a plugin nothing.
resource "aws_security_group" "plugins" {
  name        = "${var.name}-plugins"
  description = "Seamline plugin tasks: the sandbox"
  vpc_id      = aws_vpc.this.id
}

resource "aws_security_group" "proxy" {
  name        = "${var.name}-proxy"
  description = "Seamline scope proxy"
  vpc_id      = aws_vpc.this.id
}

resource "aws_security_group" "harness" {
  name        = "${var.name}-harness"
  description = "Seamline harness service"
  vpc_id      = aws_vpc.this.id
}

resource "aws_security_group" "endpoints" {
  name        = "${var.name}-endpoints"
  description = "VPC interface endpoints"
  vpc_id      = aws_vpc.this.id
}

# The endpoints a plugin task needs to start and to log, and no others. A
# plugin has no business with Secrets Manager, ECS or SQS, so it cannot
# reach their endpoints at all.
resource "aws_security_group" "endpoints_plugins" {
  name        = "${var.name}-endpoints-plugins"
  description = "The interface endpoints plugin tasks may reach: image pull and logs"
  vpc_id      = aws_vpc.this.id
}

resource "aws_security_group" "efs" {
  name        = "${var.name}-efs"
  description = "Harness state file system"
  vpc_id      = aws_vpc.this.id
}

locals {
  # Everything that runs as a Fargate task needs S3.
  task_groups = {
    plugins = aws_security_group.plugins.id
    proxy   = aws_security_group.proxy.id
    harness = aws_security_group.harness.id
  }
  # Seamline's own tasks reach every interface endpoint. Plugins do not.
  trusted_groups = {
    proxy   = aws_security_group.proxy.id
    harness = aws_security_group.harness.id
  }
  # What Fargate needs on a plugin task's behalf: pull the image, ship logs.
  plugin_endpoints = ["ecr.api", "ecr.dkr", "logs"]
}

resource "aws_vpc_security_group_egress_rule" "plugins_to_endpoints" {
  security_group_id            = aws_security_group.plugins.id
  description                  = "Image pull and logs endpoints only"
  referenced_security_group_id = aws_security_group.endpoints_plugins.id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}

resource "aws_vpc_security_group_ingress_rule" "endpoints_from_plugins" {
  security_group_id            = aws_security_group.endpoints_plugins.id
  description                  = "HTTPS from plugin tasks"
  referenced_security_group_id = aws_security_group.plugins.id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}

resource "aws_vpc_security_group_egress_rule" "to_endpoints" {
  for_each = local.trusted_groups

  security_group_id            = each.value
  description                  = "AWS interface endpoints"
  referenced_security_group_id = aws_security_group.endpoints.id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}

resource "aws_vpc_security_group_egress_rule" "to_s3" {
  for_each = local.task_groups

  security_group_id = each.value
  description       = "S3 through the gateway endpoint"
  prefix_list_id    = aws_vpc_endpoint.s3.prefix_list_id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_ingress_rule" "endpoints_from_tasks" {
  for_each = local.trusted_groups

  security_group_id            = aws_security_group.endpoints.id
  description                  = "HTTPS from ${each.key}"
  referenced_security_group_id = each.value
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}

resource "aws_vpc_security_group_egress_rule" "plugins_to_proxy" {
  security_group_id            = aws_security_group.plugins.id
  description                  = "The scope proxy: the only way from a plugin to a target"
  referenced_security_group_id = aws_security_group.proxy.id
  ip_protocol                  = "tcp"
  from_port                    = 8080
  to_port                      = 8080
}

resource "aws_vpc_security_group_ingress_rule" "proxy_from_plugins" {
  security_group_id            = aws_security_group.proxy.id
  description                  = "Plugin tasks"
  referenced_security_group_id = aws_security_group.plugins.id
  ip_protocol                  = "tcp"
  from_port                    = 8080
  to_port                      = 8080
}

locals {
  target_rules = { for pair in setproduct(var.target_cidr_blocks, var.target_ports) : "${pair[0]}:${pair[1]}" => pair }
}

resource "aws_vpc_security_group_egress_rule" "proxy_to_targets" {
  for_each = local.target_rules

  security_group_id = aws_security_group.proxy.id
  description       = "Pre-production targets"
  cidr_ipv4         = each.value[0]
  ip_protocol       = "tcp"
  from_port         = each.value[1]
  to_port           = each.value[1]
}

locals {
  service_rules = merge([for name, s in var.services : {
    for cidr in s.cidr_blocks : "${name}:${cidr}" => { cidr = cidr, port = tonumber(element(split(":", s.host), length(split(":", s.host)) - 1)) }
  }]...)
}

resource "aws_vpc_security_group_egress_rule" "proxy_to_services" {
  for_each = local.service_rules

  security_group_id = aws_security_group.proxy.id
  description       = "A service plugins may call: ${split(":", each.key)[0]}"
  cidr_ipv4         = each.value.cidr
  ip_protocol       = "tcp"
  from_port         = each.value.port
  to_port           = each.value.port
}

resource "aws_vpc_security_group_egress_rule" "proxy_to_broker" {
  for_each = toset(var.broker_cidr_blocks)

  security_group_id = aws_security_group.proxy.id
  description       = "Identity broker"
  cidr_ipv4         = each.value
  ip_protocol       = "tcp"
  from_port         = var.broker_port
  to_port           = var.broker_port
}

resource "aws_vpc_security_group_ingress_rule" "harness_from_callers" {
  for_each = toset(var.harness_ingress_cidr_blocks)

  security_group_id = aws_security_group.harness.id
  description       = "Pipelines calling the harness service"
  cidr_ipv4         = each.value
  ip_protocol       = "tcp"
  from_port         = 8070
  to_port           = 8070
}

resource "aws_vpc_security_group_egress_rule" "harness_to_efs" {
  security_group_id            = aws_security_group.harness.id
  description                  = "Harness state file system"
  referenced_security_group_id = aws_security_group.efs.id
  ip_protocol                  = "tcp"
  from_port                    = 2049
  to_port                      = 2049
}

resource "aws_vpc_security_group_ingress_rule" "efs_from_harness" {
  security_group_id            = aws_security_group.efs.id
  description                  = "Harness service"
  referenced_security_group_id = aws_security_group.harness.id
  ip_protocol                  = "tcp"
  from_port                    = 2049
  to_port                      = 2049
}

# --- VPC endpoints ------------------------------------------------------

# S3 is reachable only for the transit bucket and the bucket ECR keeps
# image layers in.
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${data.aws_region.current.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = concat([aws_route_table.private.id], aws_route_table.harness[*].id)

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      {
        Sid       = "TransitBucket"
        Effect    = "Allow"
        Principal = "*"
        Action    = ["s3:GetObject", "s3:PutObject"]
        Resource  = "${aws_s3_bucket.transit.arn}/*"
      },
      {
        Sid       = "ImageLayers"
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "arn:aws:s3:::prod-${data.aws_region.current.region}-starport-layer-bucket/*"
      },
      ], var.findings_bucket_arn == "" ? [] : [
      {
        Sid       = "FindingsBucket"
        Effect    = "Allow"
        Principal = "*"
        Action    = ["s3:PutObject"]
        Resource  = "${var.findings_bucket_arn}/*"
      },
    ])
  })
}

resource "aws_vpc_endpoint" "interface" {
  for_each = toset(concat(["ecr.api", "ecr.dkr", "logs", "secretsmanager", "ecs"], var.findings_queue_arn == "" ? [] : ["sqs"]))

  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${data.aws_region.current.region}.${each.value}"
  vpc_endpoint_type = "Interface"
  subnet_ids        = aws_subnet.private[*].id
  security_group_ids = concat([aws_security_group.endpoints.id],
  contains(local.plugin_endpoints, each.value) ? [aws_security_group.endpoints_plugins.id] : [])
  private_dns_enabled = true

  # Only this account's principals may use the endpoint. Without a policy
  # an endpoint serves any AWS account, so a plugin carrying credentials
  # for someone else's account could send data out through it.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "ThisAccountOnly"
      Effect    = "Allow"
      Principal = "*"
      Action    = "*"
      Resource  = "*"
      Condition = {
        StringEquals = { "aws:PrincipalAccount" = data.aws_caller_identity.current.account_id }
      }
    }]
  })
}

# --- DNS ----------------------------------------------------------------

# Tasks find the proxy and the AWS endpoints by name, so the VPC resolver
# has to be on. Left alone it also answers for every public name, and a
# lookup is a way to carry data out: the question itself reaches whoever
# runs the name's servers. This firewall answers only for the names in use
# and returns nothing for the rest.
resource "aws_route53_resolver_firewall_domain_list" "allowed" {
  name = "${var.name}-allowed"
  domains = concat([
    "*.${aws_service_discovery_private_dns_namespace.this.name}.",
    "*.${data.aws_region.current.region}.amazonaws.com.",
  ], [for d in concat(var.resolvable_domains, var.harness_egress_domains) : "${trimsuffix(d, ".")}."])
}

resource "aws_route53_resolver_firewall_domain_list" "everything" {
  name    = "${var.name}-everything"
  domains = ["*."]
}

resource "aws_route53_resolver_firewall_rule_group" "this" {
  name = var.name
}

resource "aws_route53_resolver_firewall_rule" "allow" {
  name                    = "${var.name}-allow"
  action                  = "ALLOW"
  firewall_domain_list_id = aws_route53_resolver_firewall_domain_list.allowed.id
  firewall_rule_group_id  = aws_route53_resolver_firewall_rule_group.this.id
  priority                = 100

  # A listed name is often an alias for another (a CDN, a load balancer).
  # By default the firewall also checks every name in that chain against
  # the list, so the lookup of a listed alias returns nothing. Whoever owns
  # a listed name is trusted to say where it points.
  firewall_domain_redirection_action = "TRUST_REDIRECTION_DOMAIN"
}

resource "aws_route53_resolver_firewall_rule" "block" {
  name                    = "${var.name}-block"
  action                  = "BLOCK"
  block_response          = "NODATA"
  firewall_domain_list_id = aws_route53_resolver_firewall_domain_list.everything.id
  firewall_rule_group_id  = aws_route53_resolver_firewall_rule_group.this.id
  priority                = 200
}

resource "aws_route53_resolver_firewall_rule_group_association" "this" {
  name                   = var.name
  firewall_rule_group_id = aws_route53_resolver_firewall_rule_group.this.id
  priority               = 101
  vpc_id                 = aws_vpc.this.id
}

# If the firewall itself cannot answer, lookups fail. They are not let through.
resource "aws_route53_resolver_firewall_config" "this" {
  resource_id        = aws_vpc.this.id
  firewall_fail_open = "DISABLED"
}
