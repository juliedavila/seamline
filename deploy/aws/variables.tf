variable "name" {
  description = "Prefix for every resource name."
  type        = string
  default     = "seamline"
}

variable "vpc_cidr" {
  description = "CIDR block for the Seamline VPC. It gets private subnets only: no internet gateway and no NAT."
  type        = string
  default     = "10.90.0.0/16"
}

variable "availability_zones" {
  description = "Two availability zones for the private subnets."
  type        = list(string)
}

variable "target_cidr_blocks" {
  description = "Where the pre-production apps under test live. Only the scope proxy may reach them. Routing to them (peering or a transit gateway) is yours to add. Never list a production range."
  type        = list(string)
}

variable "resolvable_domains" {
  description = "Names the VPC resolver may answer for, besides this stack's own namespace and this region's AWS endpoints. List your targets' and broker's host names here if the proxy reaches them by name, for example [\"*.staging.example.internal\"]. Every other lookup returns nothing."
  type        = list(string)
  default     = []
}

variable "public_endpoint" {
  description = "Give the harness service a public HTTPS address (an API Gateway HTTP API), for pipelines that run outside the VPC. It forwards only the two routes pipelines use. The harness still checks every caller's workload token."
  type        = bool
  default     = false
}

variable "public_endpoint_rate_limit" {
  description = "Requests per second the public endpoint lets through, across all callers."
  type        = number
  default     = 10
}

variable "harness_egress_domains" {
  description = "Names the harness, and only the harness, may reach on the internet over HTTPS: your CI system's token issuer (for GitHub, token.actions.githubusercontent.com) and, with openapi_source, your code host's API. Any entry adds a NAT gateway and moves the harness to subnets that route to it. Plugin tasks get no route."
  type        = list(string)
  default     = []
}

variable "target_ports" {
  description = "Ports the scope proxy may open to the targets."
  type        = list(number)
  default     = [443]
}

variable "harness_ingress_cidr_blocks" {
  description = "Who may call the harness service: your CI runners or the load balancer in front of it."
  type        = list(string)
}

variable "images" {
  description = "Container images for Seamline's own parts. harness must contain the AWS CLI (see Dockerfile.harness)."
  type = object({
    proxy   = string
    harness = string
    io      = string
  })

  validation {
    condition     = alltrue([for image in values(var.images) : can(regex("@sha256:[0-9a-f]{64}$", image))])
    error_message = "Name each image by digest (repository@sha256:...), not by tag. A tag can be moved to another image after you have reviewed this one."
  }
}

variable "plugins" {
  description = "Plugins to make runnable. command is the image's own entrypoint and arguments, because the task starts it through the seamline-io helper. Include the canary."
  type = map(object({
    image     = string
    command   = list(string)
    read_only = optional(bool, false)
    cpu       = optional(number, 512)
    memory    = optional(number, 1024)
    # For the agent plugin: the services it may call through the proxy,
    # its budget for those calls, and its settings.
    services         = optional(list(string), [])
    service_requests = optional(number, 0)
    env              = optional(map(string), {})
  }))
}

variable "services" {
  description = "Services, other than targets, that a plugin may call through the proxy, which attaches the credential. The one use is a model API for the agent plugin. Each needs the secret that holds its key and the network ranges it lives in. The stack gives the proxy no route to the internet: put a model gateway where the proxy can reach it, as for a target. A scope in ticket_scopes and an app in apps must each allow the service by name."
  type = map(object({
    host          = string # host:port
    header        = string
    prefix        = optional(string, "")
    path_prefixes = list(string)
    methods       = optional(list(string), ["POST"])
    secret_arn    = string
    cidr_blocks   = list(string)
  }))
  default = {}
}

variable "ticket_max_service_requests" {
  description = "Largest budget for service calls a job ticket may carry. Required when a scope allows a service."
  type        = number
  default     = 0
}

variable "canary_plugin" {
  description = "Key in var.plugins of the sign-in check."
  type        = string
  default     = "canary"
}

variable "apps" {
  description = "The apps section of the harness registry: environments, personas, profiles, gate and pipeline binding per app."
  type        = any
}

variable "ticket_scopes" {
  description = "The scope proxy's ceiling: per app and environment, the hosts and methods a job ticket may name."
  type        = any
}

variable "ticket_max_requests" {
  description = "Largest request budget a job ticket may carry."
  type        = number
  default     = 20000
}

variable "ticket_public_key" {
  description = "Contents of ticket.pub from `seamline keygen`."
  type        = string
}

variable "ticket_private_key_secret_arn" {
  description = "Secrets Manager secret holding the contents of ticket.key. Create it outside Terraform so the key never enters Terraform state."
  type        = string
}

variable "broker_url" {
  description = "Identity broker address as the proxy reaches it. Empty disables personas."
  type        = string
  default     = ""
}

variable "broker_cidr_blocks" {
  description = "Where the identity broker lives, so the proxy may reach it."
  type        = list(string)
  default     = []
}

variable "broker_port" {
  description = "Identity broker port."
  type        = number
  default     = 8090
}

variable "broker_audience" {
  description = "The identity broker's caller_aws.audience. When set, the proxy gets a task role with no permissions and proves that role to the broker, so no token is shared; list the proxy_role_arn output in the broker's caller_aws.roles. Leave empty to use broker_token_secret_arn."
  type        = string
  default     = ""
}

variable "broker_token_secret_arn" {
  description = "Secrets Manager secret holding the proxy's token for the identity broker. Required when broker_url is set and broker_audience is not."
  type        = string
  default     = ""
}

variable "upstream_ca_pem" {
  description = "PEM certificates of a private CA that signs your targets, so the proxy can verify them when it intercepts TLS. Empty if your targets use publicly trusted certificates."
  type        = string
  default     = ""
}

variable "non_production_issuers" {
  description = "Issuer allowlist the proxy applies to brokered sessions. Never list a production issuer."
  type        = list(string)
  default     = []
}

variable "sinks" {
  description = "Where finished runs are sent: the sinks section of the harness registry (s3, webhook, sqs)."
  type        = any
  default     = []
}

variable "findings_bucket_arn" {
  description = "ARN of the S3 bucket an s3 sink writes to, so the harness is allowed to. Empty if there is no s3 sink."
  type        = string
  default     = ""
}

variable "findings_queue_arn" {
  description = "ARN of the SQS queue an sqs sink sends to, so the harness is allowed to. Empty if there is no sqs sink."
  type        = string
  default     = ""
}

variable "transit_retention_days" {
  description = "Days before job files and plugin output are deleted from the transit bucket."
  type        = number
  default     = 7
}

variable "log_retention_days" {
  description = "Days to keep container logs."
  type        = number
  default     = 30
}
