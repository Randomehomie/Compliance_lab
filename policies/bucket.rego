package terraform.security

deny contains msg if {
    input.resource_type == "aws_s3_bucket"
    not input.encryption_enabled

    msg := "Encryption must be enabled"
}