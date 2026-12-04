output "harness_address" {
  description = "Where pipelines reach the harness service inside the VPC. It speaks plain HTTP: put a TLS load balancer or gateway in front of it."
  value       = "http://harness.${aws_service_discovery_private_dns_namespace.this.name}:8070"
}

output "public_endpoint" {
  description = "The harness service's public HTTPS address, when public_endpoint is on. Give it to pipelines as the harness URL."
  value       = var.public_endpoint ? aws_apigatewayv2_api.harness[0].api_endpoint : ""
}

output "proxy_address" {
  description = "The scope proxy's address, as plugin tasks see it."
  value       = local.proxy_url
}

output "transit_bucket" {
  description = "Bucket that job files and plugin output pass through."
  value       = aws_s3_bucket.transit.bucket
}

output "plugin_security_group_id" {
  description = "Security group of plugin tasks. Its only ways out are the scope proxy, S3 and the AWS endpoints."
  value       = aws_security_group.plugins.id
}

output "proxy_security_group_id" {
  description = "Security group of the scope proxy. Allow it into your pre-production targets."
  value       = aws_security_group.proxy.id
}

output "vpc_id" {
  description = "The Seamline VPC. Peer or attach it to where your pre-production targets live."
  value       = aws_vpc.this.id
}

output "proxy_role_arn" {
  description = "The proxy's task role, to list in the identity broker's caller_aws.roles. Null unless broker_audience is set."
  value       = one(aws_iam_role.proxy[*].arn)
}
