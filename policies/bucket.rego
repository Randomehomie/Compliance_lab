package terraform.security

bucket_has_encryption(bucket_address) if {
    some encryption in input.configuration.root_module.resources

    encryption.type == "aws_s3_bucket_server_side_encryption_configuration"

    bucket_address in encryption.expressions.bucket.references

    some rule in encryption.expressions.rule
    some setting in rule.apply_server_side_encryption_by_default

    algorithm := setting.sse_algorithm.constant_value
    algorithm in {"AES256", "aws:kms"}
}

deny contains msg if {
    some bucket in input.planned_values.root_module.resources

    bucket.type == "aws_s3_bucket"

    not bucket_has_encryption(bucket.address)

    msg := sprintf("S3 bucket %s does not have an approved encryption configuration", [bucket.address])
}
