# Job files and plugin output pass through this bucket. Plugin tasks reach
# single objects by presigned URL; they hold no credentials for it.
resource "aws_s3_bucket" "transit" {
  bucket_prefix = "${var.name}-transit-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "transit" {
  bucket = aws_s3_bucket.transit.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "transit" {
  bucket = aws_s3_bucket.transit.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "transit" {
  bucket = aws_s3_bucket.transit.id

  rule {
    id     = "expire"
    status = "Enabled"

    filter {}

    expiration {
      days = var.transit_retention_days
    }
  }
}

resource "aws_s3_bucket_policy" "transit" {
  bucket = aws_s3_bucket.transit.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "TLSOnly"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.transit.arn, "${aws_s3_bucket.transit.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        # Objects move only through this VPC's S3 endpoint. The signed
        # URLs handed to a task are recorded in CloudTrail and shown by
        # DescribeTasks; this makes one useless to anyone outside the VPC.
        Sid       = "ObjectsOnlyThroughTheVPCEndpoint"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["s3:GetObject", "s3:PutObject"]
        Resource  = "${aws_s3_bucket.transit.arn}/*"
        Condition = { StringNotEquals = { "aws:SourceVpce" = aws_vpc_endpoint.s3.id } }
    }]
  })
}

# Run records and the gate's baselines outlive any one harness task.
resource "aws_efs_file_system" "harness" {
  encrypted = true

  tags = { Name = "${var.name}-harness" }
}

resource "aws_efs_mount_target" "harness" {
  count = 2

  file_system_id  = aws_efs_file_system.harness.id
  subnet_id       = aws_subnet.private[count.index].id
  security_groups = [aws_security_group.efs.id]
}

resource "aws_efs_access_point" "harness" {
  file_system_id = aws_efs_file_system.harness.id

  posix_user {
    uid = 65532
    gid = 65532
  }

  root_directory {
    path = "/seamline"

    creation_info {
      owner_uid   = 65532
      owner_gid   = 65532
      permissions = "0700"
    }
  }
}
