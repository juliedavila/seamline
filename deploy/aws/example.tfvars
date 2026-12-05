# Example values. Every name, address, ID and digest here is a placeholder.
# Images are named by digest: take each from the release's digest list, or
# from `docker buildx imagetools inspect` on what you pushed.

availability_zones = ["eu-west-1a", "eu-west-1b"]

# Pre-production only. Never a production range.
target_cidr_blocks          = ["10.20.0.0/16"]
harness_ingress_cidr_blocks = ["10.30.0.0/24"]

images = {
  proxy   = "123456789012.dkr.ecr.eu-west-1.amazonaws.com/seamline-proxy@sha256:0000000000000000000000000000000000000000000000000000000000000000"
  harness = "123456789012.dkr.ecr.eu-west-1.amazonaws.com/seamline-harness@sha256:0000000000000000000000000000000000000000000000000000000000000000"
  io      = "123456789012.dkr.ecr.eu-west-1.amazonaws.com/seamline-io@sha256:0000000000000000000000000000000000000000000000000000000000000000"
}

plugins = {
  canary = {
    image     = "123456789012.dkr.ecr.eu-west-1.amazonaws.com/seamline-plugin-canary@sha256:0000000000000000000000000000000000000000000000000000000000000000"
    command   = ["/app"]
    read_only = true
    cpu       = 256
    memory    = 512
  }
  persona-swap = {
    image     = "123456789012.dkr.ecr.eu-west-1.amazonaws.com/seamline-plugin-persona-swap@sha256:0000000000000000000000000000000000000000000000000000000000000000"
    command   = ["/app"]
    read_only = true
  }
  schemathesis = {
    image   = "123456789012.dkr.ecr.eu-west-1.amazonaws.com/seamline-plugin-schemathesis@sha256:0000000000000000000000000000000000000000000000000000000000000000"
    command = ["/usr/local/bin/seamline-plugin"]
    memory  = 2048
  }
  nuclei = {
    image     = "123456789012.dkr.ecr.eu-west-1.amazonaws.com/seamline-plugin-nuclei@sha256:0000000000000000000000000000000000000000000000000000000000000000"
    command   = ["/usr/local/bin/seamline-plugin"]
    read_only = true
    memory    = 2048
  }
}

# For the agent plugin, add it to plugins, give the proxy the model service,
# and allow the service in the app's ticket scope (services = ["model"]) and
# in its apps entry (allow_services = ["model"]):
#
# plugins = {
#   agent = {
#     image            = "...seamline-plugin-agent@sha256:..."
#     command          = ["/app"]
#     read_only        = true
#     services         = ["model"]
#     service_requests = 60
#     env = {
#       SEAMLINE_MODEL_API = "anthropic"
#       SEAMLINE_MODEL_URL = "https://models.staging.example.test"
#       SEAMLINE_MODEL     = "<model name>"
#     }
#   }
# }
# services = {
#   model = {
#     host          = "models.staging.example.test:443"
#     header        = "x-api-key"
#     path_prefixes = ["/v1/messages"]
#     secret_arn    = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:seamline-model-key-AbCdEf"
#     cidr_blocks   = ["10.50.0.0/24"]
#   }
# }
# ticket_max_service_requests = 200

ticket_public_key             = "seamline-ticket-public AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
ticket_private_key_secret_arn = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:seamline-ticket-key-AbCdEf"

broker_url              = "http://broker.identity.internal:8090"
broker_cidr_blocks      = ["10.40.0.0/24"]
broker_token_secret_arn = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:seamline-broker-token-AbCdEf"
non_production_issuers  = ["https://id.example.test/realms/nonprod"]

ticket_scopes = [
  {
    app           = "orders-api"
    env           = "staging"
    hosts         = ["orders.staging.example.test:443"]
    methods       = ["GET", "HEAD", "OPTIONS", "POST"]
    deny_paths    = ["/logout"]
    intercept_tls = true
  },
]

apps = {
  orders-api = {
    environments = {
      staging = {
        base_url = "https://orders.staging.example.test"
        hosts    = ["orders.staging.example.test:443"]
      }
    }
    personas    = ["customer_basic", "customer_other", "admin"]
    canary_path = "/whoami"
    methods     = ["GET", "HEAD", "OPTIONS", "POST"]
    deny_paths  = ["/logout"]
    profiles = {
      release-fast = {
        plugins      = ["persona-swap", "schemathesis", "nuclei"]
        max_requests = 2000
        max_minutes  = 10
      }
    }
    gate = {
      mode           = "enforce"
      block_severity = 4
      floor          = [{ path_prefix = "/admin", only = ["admin"] }]
    }
    pipeline = {
      issuer   = "https://token.actions.githubusercontent.com"
      audience = "https://seamline.example.test"
      match = {
        repository_id = ["123456789"]
        ref           = ["refs/heads/main"]
      }
    }
  }
}
