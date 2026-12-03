# Two optional additions for pipelines that run outside the VPC, such as
# hosted CI. Both are off unless asked for.
#
#   public_endpoint         an HTTPS address for the harness service
#   harness_egress_domains  a way out for the harness, and only the harness,
#                           to the names it must read: the CI system's token
#                           issuer, and the code host when openapi_source is used
#
# Plugin tasks are not touched by either. They stay in subnets with no
# route out, behind a security group whose only exits are the scope proxy,
# S3 and the image and log endpoints.

locals {
  harness_egress  = length(var.harness_egress_domains) > 0
  harness_subnets = local.harness_egress ? aws_subnet.harness[*].id : aws_subnet.private[*].id
}

# --- A way out for the harness -------------------------------------------

resource "aws_internet_gateway" "egress" {
  count = local.harness_egress ? 1 : 0

  vpc_id = aws_vpc.this.id

  tags = { Name = "${var.name}-egress" }
}

# Holds the NAT gateway and nothing else. No task runs here.
resource "aws_subnet" "nat" {
  count = local.harness_egress ? 1 : 0

  vpc_id            = aws_vpc.this.id
  availability_zone = var.availability_zones[0]
  cidr_block        = cidrsubnet(var.vpc_cidr, 4, 15)

  tags = { Name = "${var.name}-nat" }
}

resource "aws_route_table" "nat" {
  count = local.harness_egress ? 1 : 0

  vpc_id = aws_vpc.this.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.egress[0].id
  }

  tags = { Name = "${var.name}-nat" }
}

resource "aws_route_table_association" "nat" {
  count = local.harness_egress ? 1 : 0

  subnet_id      = aws_subnet.nat[0].id
  route_table_id = aws_route_table.nat[0].id
}

resource "aws_eip" "nat" {
  count = local.harness_egress ? 1 : 0

  domain = "vpc"

  tags = { Name = "${var.name}-nat" }
}

resource "aws_nat_gateway" "egress" {
  count = local.harness_egress ? 1 : 0

  allocation_id = aws_eip.nat[0].id
  subnet_id     = aws_subnet.nat[0].id

  tags = { Name = var.name }

  depends_on = [aws_internet_gateway.egress]
}

# The harness moves to subnets of its own, so the route out exists for it
# alone. The proxy and the plugins keep the route table with no way out.
resource "aws_subnet" "harness" {
  count = local.harness_egress ? 2 : 0

  vpc_id            = aws_vpc.this.id
  availability_zone = var.availability_zones[count.index]
  cidr_block        = cidrsubnet(var.vpc_cidr, 4, 8 + count.index)

  tags = { Name = "${var.name}-harness-${count.index}" }
}

resource "aws_route_table" "harness" {
  count = local.harness_egress ? 1 : 0

  vpc_id = aws_vpc.this.id

  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.egress[0].id
  }

  tags = { Name = "${var.name}-harness" }
}

resource "aws_route_table_association" "harness" {
  count = local.harness_egress ? 2 : 0

  subnet_id      = aws_subnet.harness[count.index].id
  route_table_id = aws_route_table.harness[0].id
}

# A security group cannot name a domain, so this rule allows HTTPS to any
# address. What holds the harness to the listed names is the DNS firewall:
# it can look up only those. A harness that already knew an address could
# still reach it; put a filtering firewall on this route if that matters.
resource "aws_vpc_security_group_egress_rule" "harness_to_internet" {
  count = local.harness_egress ? 1 : 0

  security_group_id = aws_security_group.harness.id
  description       = "HTTPS to the names in harness_egress_domains"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

# --- A public address for the harness -------------------------------------

# An API Gateway HTTP API: HTTPS with an AWS certificate, so no domain is
# needed. It reaches the harness through a VPC link and forwards the two
# routes pipelines use, nothing else. It does not authenticate anyone: the
# harness does, with the caller's workload token, exactly as it does inside
# the VPC.
resource "aws_security_group" "gateway" {
  count = var.public_endpoint ? 1 : 0

  name        = "${var.name}-gateway"
  description = "API Gateway VPC link to the Seamline harness"
  vpc_id      = aws_vpc.this.id
}

resource "aws_vpc_security_group_egress_rule" "gateway_to_harness" {
  count = var.public_endpoint ? 1 : 0

  security_group_id            = aws_security_group.gateway[0].id
  description                  = "Harness service"
  referenced_security_group_id = aws_security_group.harness.id
  ip_protocol                  = "tcp"
  from_port                    = 8070
  to_port                      = 8070
}

resource "aws_vpc_security_group_ingress_rule" "harness_from_gateway" {
  count = var.public_endpoint ? 1 : 0

  security_group_id            = aws_security_group.harness.id
  description                  = "API Gateway VPC link"
  referenced_security_group_id = aws_security_group.gateway[0].id
  ip_protocol                  = "tcp"
  from_port                    = 8070
  to_port                      = 8070
}

resource "aws_apigatewayv2_vpc_link" "harness" {
  count = var.public_endpoint ? 1 : 0

  name               = var.name
  subnet_ids         = aws_subnet.private[*].id
  security_group_ids = [aws_security_group.gateway[0].id]
}

resource "aws_apigatewayv2_api" "harness" {
  count = var.public_endpoint ? 1 : 0

  name          = var.name
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_integration" "harness" {
  count = var.public_endpoint ? 1 : 0

  api_id             = aws_apigatewayv2_api.harness[0].id
  integration_type   = "HTTP_PROXY"
  integration_method = "ANY"
  connection_type    = "VPC_LINK"
  connection_id      = aws_apigatewayv2_vpc_link.harness[0].id
  integration_uri    = aws_service_discovery_service.harness.arn
}

resource "aws_apigatewayv2_route" "harness" {
  for_each = var.public_endpoint ? toset(["POST /v1/runs", "GET /v1/runs/{id}"]) : toset([])

  api_id    = aws_apigatewayv2_api.harness[0].id
  route_key = each.value
  target    = "integrations/${aws_apigatewayv2_integration.harness[0].id}"
}

resource "aws_cloudwatch_log_group" "gateway" {
  count = var.public_endpoint ? 1 : 0

  name              = "/${var.name}/gateway"
  retention_in_days = var.log_retention_days
}

resource "aws_apigatewayv2_stage" "harness" {
  count = var.public_endpoint ? 1 : 0

  api_id      = aws_apigatewayv2_api.harness[0].id
  name        = "$default"
  auto_deploy = true

  # Anyone on the internet can send a request here. The harness refuses
  # those without a valid token; this keeps a flood from reaching it.
  default_route_settings {
    throttling_rate_limit  = var.public_endpoint_rate_limit
    throttling_burst_limit = var.public_endpoint_rate_limit * 2
  }

  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.gateway[0].arn
    format = jsonencode({
      id     = "$context.requestId"
      time   = "$context.requestTime"
      ip     = "$context.identity.sourceIp"
      route  = "$context.routeKey"
      status = "$context.status"
      error  = "$context.integrationErrorMessage"
    })
  }
}
