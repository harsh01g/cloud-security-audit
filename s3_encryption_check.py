import boto3


def check_s3_encryption(region):
    s3 = boto3.client("s3",region_name=region)
    findings = []

    buckets = s3.list_buckets()["Buckets"]

    for bucket in buckets:
        bucket_name = bucket["Name"]

        try:
            s3.get_bucket_encryption(Bucket=bucket_name)

        except:
            findings.append({
                "Type": "S3 Bucket",
                "Name": bucket_name,
                "Issue": "Encryption not enabled",
                "Severity": "MEDIUM",
                "Message": "Bucket does not have default encryption enabled.",
		"Remediation": "Enable default encryption for the s3 buket using SSS-S3 or SSE-KMS."
            })

    return findings
