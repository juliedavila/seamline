# Copied next to the Terraform only when it is applied to a local emulator.
# The endpoint, credentials and CA bundle come from the environment.
provider "aws" {
  region                      = "us-east-1"
  s3_use_path_style           = true # the emulator serves every service on one address
  skip_credentials_validation = true
  skip_metadata_api_check     = true
}
