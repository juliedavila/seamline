# Values for applying this Terraform to a local AWS emulator. Nothing here is real.

availability_zones = ["us-east-1a", "us-east-1b"]

# Pre-production only. Never a production range.
target_cidr_blocks          = ["10.20.0.0/16"]
harness_ingress_cidr_blocks = ["10.30.0.0/24"]

images = {
  proxy   = "000000000000.dkr.ecr.us-east-1.amazonaws.com/seamline-proxy@sha256:0000000000000000000000000000000000000000000000000000000000000000"
  harness = "000000000000.dkr.ecr.us-east-1.amazonaws.com/seamline-harness@sha256:0000000000000000000000000000000000000000000000000000000000000000"
  io      = "000000000000.dkr.ecr.us-east-1.amazonaws.com/seamline-io@sha256:0000000000000000000000000000000000000000000000000000000000000000"
}

plugins = {
  canary = {
    image     = "000000000000.dkr.ecr.us-east-1.amazonaws.com/seamline-plugin-canary@sha256:0000000000000000000000000000000000000000000000000000000000000000"
    command   = ["/app"]
    read_only = true
    cpu       = 256
    memory    = 512
  }
  persona-swap = {
    image     = "000000000000.dkr.ecr.us-east-1.amazonaws.com/seamline-plugin-persona-swap@sha256:0000000000000000000000000000000000000000000000000000000000000000"
    command   = ["/app"]
    read_only = true
  }
  schemathesis = {
    image   = "000000000000.dkr.ecr.us-east-1.amazonaws.com/seamline-plugin-schemathesis@sha256:0000000000000000000000000000000000000000000000000000000000000000"
    command = ["/usr/local/bin/seamline-plugin"]
    memory  = 2048
  }
  nuclei = {
    image     = "000000000000.dkr.ecr.us-east-1.amazonaws.com/seamline-plugin-nuclei@sha256:0000000000000000000000000000000000000000000000000000000000000000"
    command   = ["/usr/local/bin/seamline-plugin"]
    read_only = true
    memory    = 2048
  }
}

ticket_public_key             = "seamline-ticket-public AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

broker_url              = "http://broker.identity.internal:8090"
broker_cidr_blocks      = ["10.40.0.0/24"]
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
